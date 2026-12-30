package service

import (
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/web/websocket"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// updateMu serialises the full update transactions that replace
// Xray's binary, its geo files, or the live database and restart
// it: an Xray update, a geo update, and an import interleaved would
// overwrite each other's temporary files and backups and race the
// process they all restart.
var updateMu sync.Mutex

// importMu serialises database imports: two concurrent imports would
// interleave the file swap (live db -> fallback, temp -> live) and
// leave the panel on a half-swapped database.
var importMu sync.Mutex

// ImportDBMaxSize caps an imported database file (M-3). A real x-ui.db
// is a few megabytes; 512 MiB leaves ample room while a multi-gigabyte
// upload can no longer fill the disk before any validation runs. It is
// a var so tests can lower it, and the controller enforces the same
// limit with MaxBytesReader before parsing the multipart form.
var ImportDBMaxSize int64 = 512 << 20

func (s *ServerService) ImportDB(file multipart.File) error {
	// Imports are serialised: two concurrent imports would
	// interleave the file swap (live db -> fallback, temp -> live)
	// and leave the panel on a half-swapped database.
	importMu.Lock()
	defer importMu.Unlock()
	// Imports also hold the update mutex: an Xray or geo update
	// running at the same time would race the process the import
	// stops and restarts.
	updateMu.Lock()
	defer updateMu.Unlock()

	// Check if the file is a SQLite database
	isValidDb, err := database.IsSQLiteDB(file)
	if err != nil {
		return common.NewErrorf("Error checking db file format: %v", err)
	}
	if !isValidDb {
		return common.NewError("Invalid db file format")
	}

	// Reset the file reader to the beginning
	_, err = file.Seek(0, 0)
	if err != nil {
		return common.NewErrorf("Error resetting file reader: %v", err)
	}

	// Save the file as a temporary file in the database folder (same
	// filesystem as the live database, so the swap is a rename). The
	// name is unique per import: a fixed ".temp" name let two
	// concurrent imports overwrite each other's candidate file.
	tempFile, err := os.CreateTemp(filepath.Dir(config.GetDBPath()), ".x-ui-import-*.db")
	if err != nil {
		return common.NewErrorf("Error creating temporary db file: %v", err)
	}
	tempPath := tempFile.Name()
	// L-14: keep CreateTemp's 0600. The candidate holds the full
	// database (admin hashes, 2FA token, client credentials) and
	// becomes the live DB file by rename, so it must never be
	// world-readable; the live DB file is 0600 too (database.InitDB).

	// Robust deferred cleanup for the temporary file
	defer func() {
		if tempFile != nil {
			if cerr := tempFile.Close(); cerr != nil {
				logger.Warningf("Warning: failed to close temp file: %v", cerr)
			}
		}
		if _, err := os.Stat(tempPath); err == nil {
			if rerr := os.Remove(tempPath); rerr != nil {
				logger.Warningf("Warning: failed to remove temp file: %v", rerr)
			}
		}
	}()

	// Save uploaded file to temporary file, capped (M-3): the limit is
	// enforced before any validation reads the file. Copying one byte
	// past the limit makes the overflow detectable.
	written, err := io.Copy(tempFile, io.LimitReader(file, ImportDBMaxSize+1))
	if err != nil {
		return common.NewErrorf("Error saving db: %v", err)
	}
	if written > ImportDBMaxSize {
		return common.NewErrorf("Database file exceeds the maximum allowed size of %d bytes", ImportDBMaxSize)
	}

	// Close temp file before opening via sqlite
	if err = tempFile.Close(); err != nil {
		return common.NewErrorf("Error closing temporary db file: %v", err)
	}
	tempFile = nil

	// Validate integrity (no migrations / side effects)
	if err = database.ValidateSQLiteDB(tempPath); err != nil {
		return common.NewErrorf("Invalid or corrupt db file: %v", err)
	}

	// H-4: reject imported databases carrying triggers, views or unexpected
	// tables BEFORE the file replaces the live database. A trigger on
	// settings/inbounds could otherwise fire on a later admin write and
	// silently re-open a hole the import validation just closed.
	if err = database.ValidateImportedDBObjects(tempPath); err != nil {
		return common.NewErrorf("Imported db has unexpected database objects: %v", err)
	}

	// H1 / H-3 / H-7: validate the xrayTemplateConfig stored in the
	// imported database BEFORE it replaces the live database, reusing the
	// full template check (log paths, api inbound listen, metrics, reverse,
	// routing, freedom.redirect). A malicious log.access / log.error would
	// otherwise make Xray write arbitrary files when the panel restarts
	// Xray after the import.
	if err = database.ValidateImportedXrayConfig(tempPath); err != nil {
		return common.NewErrorf("Imported db has unsafe xray config: %v", err)
	}

	// A backup must never resurrect sessions that were already logged
	// out. The running process keeps the secret it loaded at startup,
	// so rotating the secret in the database alone cannot stop a
	// replayed old cookie from re-authenticating against a restored
	// row until the next restart. Purge every restored login session
	// from the candidate file before it ever becomes the live
	// database; the import fails closed if the purge fails.
	if err = database.PurgeLoginSessionsFromFile(tempPath); err != nil {
		return common.NewErrorf("Error discarding imported login sessions: %v", err)
	}

	// Record whether Xray was running before the swap so a failed
	// import can restore the original service state. The manual-stop
	// flag is recorded too, before the stop below overwrites it:
	// a restart attempt clears the flag even when the import then
	// fails, so without this a manually stopped Xray would be
	// auto-started by the health check after a failed rollback.
	xrayWasRunning := s.xrayService.IsXrayRunning()
	xrayWasManuallyStopped := s.xrayService.IsManuallyStopped()

	// Stop Xray (ignore error but log)
	if errStop := s.StopXrayService(); errStop != nil {
		logger.Warningf("Failed to stop Xray before DB import: %v", errStop)
	}

	// Close existing DB to release file locks (especially on Windows)
	if errClose := database.CloseDB(); errClose != nil {
		logger.Warningf("Failed to close existing DB before replacement: %v", errClose)
	}

	// Backup the current database for fallback
	fallbackPath := fmt.Sprintf("%s.backup", config.GetDBPath())

	// From here on the import either commits or rolls back, including
	// failures BEFORE the backup is established: if the fallback
	// removal or the backup move itself fails, the original database
	// is still in place but its handle is closed, so the rollback
	// reopens it (and restores Xray) instead of leaving the panel
	// without a database. backedUp records whether the fallback file
	// actually holds the original database — a stale fallback left
	// behind by a failed removal must never be renamed over it.
	committed := false
	backedUp := false
	defer func() {
		if committed {
			if err := os.Remove(fallbackPath); err != nil && !os.IsNotExist(err) {
				logger.Warningf("Warning: failed to remove fallback file: %v", err)
			}
			return
		}
		s.rollbackImport(fallbackPath, xrayWasRunning, backedUp, xrayWasManuallyStopped)
	}()

	// Remove the existing fallback file (if any)
	if _, err := os.Stat(fallbackPath); err == nil {
		if errRemove := os.Remove(fallbackPath); errRemove != nil {
			return common.NewErrorf("Error removing existing fallback db file: %v", errRemove)
		}
	}

	// Move the current database to the fallback location
	if err = os.Rename(config.GetDBPath(), fallbackPath); err != nil {
		return common.NewErrorf("Error backing up current db file: %v", err)
	}
	backedUp = true

	// Move temp to DB path
	if err = os.Rename(tempPath, config.GetDBPath()); err != nil {
		return common.NewErrorf("Error moving db file: %v", err)
	}

	// Open & migrate new DB
	if err = database.InitDB(config.GetDBPath()); err != nil {
		return common.NewErrorf("Error migrating db: %v", err)
	}

	// The import invalidates every pre-import session (their rows
	// were purged from the candidate, and the old database is gone),
	// so close every live WebSocket now: a connection bound to a dead
	// session must not keep receiving pushes. Clients reconnect
	// automatically once the operator logs in again.
	if hub := websocket.GetHub(); hub != nil {
		hub.CloseAllClients()
	}

	s.inboundService.MigrateDB()

	// H-4: the imported database may carry an attacker-known secret (which
	// can be used to forge session cookies from the imported users table)
	// and unknown administrator accounts. Rotate the secret now that the
	// new database is live. This runs after InitDB succeeded, never during
	// validation. Note the rotation only takes full effect after the next
	// panel restart (the running process keeps the secret it loaded at
	// startup, see SettingService.RotateSecret); the success message tells
	// the operator to review the admin accounts.
	// A rotation failure is reported loudly instead of silently skipped,
	// and the deferred rollback restores the original database, like
	// any other post-swap failure.
	//
	// L-13: rotation and sanitisation run BEFORE Xray is restarted, not
	// after WaitReady. The traffic job reads the live settings every
	// 10 seconds, so leaving an imported externalTrafficInformEnable
	// switch on for the whole restart-plus-readiness window (10s+)
	// let an untrusted backup exfiltrate every client's email and
	// traffic once before the switch was turned off. Both operations
	// mutate only the candidate database now live at the DB path; a
	// rollback renames the untouched fallback file back over it, so
	// doing them early cannot pollute the original database.
	if err := (&SettingService{}).RotateSecret(); err != nil {
		return common.NewErrorf("Imported DB but failed to rotate secret: %v", err)
	}

	// L-6: the imported settings are not all trustworthy — switch off
	// external traffic reporting and clamp the Geo download cap.
	// A sanitisation failure is reported loudly, and the deferred
	// rollback restores the original database, like any other
	// post-swap failure.
	if err := (&SettingService{}).SanitizeImportedSettings(); err != nil {
		return common.NewErrorf("Imported DB but failed to sanitize settings: %v", err)
	}

	// Start Xray
	if err = s.RestartXrayService(); err != nil {
		return common.NewErrorf("Imported DB but failed to start Xray: %v", err)
	}

	// The imported configuration passed the database and template
	// checks, but a runtime error (a port conflict, a bad file
	// reference) still kills the process after Start returns.
	// Commit the import only once the new Xray has proven itself
	// ready; otherwise the deferred rollback restores the original
	// database and service state.
	if err = s.WaitReady(10 * time.Second); err != nil {
		return common.NewErrorf("Imported DB but Xray did not become ready: %v", err)
	}

	committed = true
	return nil
}

// rollbackImport restores the pre-import state after a failed database
// swap. It first stops the candidate process — it runs the imported
// configuration and must not keep serving (or holding ports) while
// the original database is restored. It then closes the live handle
// (which may still point at the failed candidate file), moves the
// fallback file back when it actually holds the original database,
// reopens the original database, and restores the pre-import running
// state and manual-stop flag. When backedUp is false the failure
// happened before the backup was established, so the original file
// is still at the live path and is simply reopened.
// Every step is best-effort and logs its failure; the caller still
// returns the original import error.
func (s *ServerService) rollbackImport(fallbackPath string, xrayWasRunning bool, backedUp bool, xrayWasManuallyStopped bool) {
	// Stop the candidate process before touching the database: it
	// runs the imported configuration, and a rollback that restores
	// the old database while the new process keeps running would
	// leave the panel serving the candidate config.
	if err := s.xrayService.StopXray(); err != nil {
		logger.Debugf("ImportDB rollback: candidate Xray already stopped: %v", err)
	}
	if err := database.CloseDB(); err != nil {
		logger.Warningf("ImportDB rollback: failed to close candidate db: %v", err)
	}
	if backedUp {
		if _, err := os.Stat(fallbackPath); err != nil {
			logger.Errorf("ImportDB rollback: fallback db is missing (%s): %v", fallbackPath, err)
			return
		}
		if err := os.Rename(fallbackPath, config.GetDBPath()); err != nil {
			logger.Errorf("ImportDB rollback: failed to restore original db: %v", err)
			return
		}
	}
	if err := database.InitDB(config.GetDBPath()); err != nil {
		logger.Errorf("ImportDB rollback: failed to reopen original db: %v", err)
		return
	}
	s.inboundService.MigrateDB()
	s.restoreXrayState(xrayWasRunning, xrayWasManuallyStopped)
}
