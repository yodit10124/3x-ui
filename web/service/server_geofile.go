package service

import (
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// IsValidGeofileName validates that the filename is safe for geofile operations.
// It checks for path traversal attempts and ensures the filename contains only safe characters.
func (s *ServerService) IsValidGeofileName(filename string) bool {
	if filename == "" {
		return false
	}

	// Check for path traversal attempts
	if strings.Contains(filename, "..") {
		return false
	}

	// Check for path separators (both forward and backward slash)
	if strings.ContainsAny(filename, `/\`) {
		return false
	}

	// Check for absolute path indicators
	if filepath.IsAbs(filename) {
		return false
	}

	// Additional security: only allow alphanumeric, dots, underscores, and hyphens
	// This is stricter than the general filename regex
	validGeofilePattern := `^[a-zA-Z0-9._-]+\.dat$`
	matched, _ := regexp.MatchString(validGeofilePattern, filename)
	return matched
}

// geofileDownloadTimeout bounds a built-in Geo file download (M-5);
// the same 10-minute bound CustomGeo uses. It is a var so tests
// can shorten it.
var geofileDownloadTimeout = 10 * time.Minute

// geofileDownloadMaxBytes caps a built-in Geo file download (M-5),
// reusing CustomGeo's 100 MiB default; real .dat files are a few MiB.
// It is a var so tests can lower it.
var geofileDownloadMaxBytes int64 = defaultGeoMaxFileSizeMB * 1024 * 1024

// preparedGeofile is one built-in Geo file downloaded to a
// temporary file but not yet put in place (L-16). Splitting the
// download from the commit lets UpdateGeofile fetch every file
// without holding updateMu — a stalled download (10-minute timeout
// per file, six files) no longer blocks imports and Xray updates
// for tens of minutes — and take the lock only for the renames,
// the restart and the readiness check, mirroring CustomGeo's
// prepare/commit split (L-11). tmpPath is empty when the server
// answered 304: the existing file is already current.
type preparedGeofile struct {
	destPath      string
	tmpPath       string
	serverModTime time.Time
}

// prepareGeofileDownload downloads one geofile to a temporary file
// in the destination directory. It never touches the live file: a
// 404, a network failure mid-download, or a write error leaves the
// old file, which Xray still references, exactly as it was. The
// caller must either commit or discard the result.
func prepareGeofileDownload(url, destPath string) (*preparedGeofile, error) {
	var req *http.Request
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, common.NewErrorf("Failed to create HTTP request for %s: %v", url, err)
	}

	if fileInfo, err := os.Stat(destPath); err == nil {
		if localFileModTime := fileInfo.ModTime(); !localFileModTime.IsZero() {
			req.Header.Set("If-Modified-Since", localFileModTime.UTC().Format(http.TimeFormat))
		}
	}

	client := &http.Client{Timeout: geofileDownloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, common.NewErrorf("Failed to download Geofile from %s: %v", url, err)
	}
	defer resp.Body.Close()

	prepared := &preparedGeofile{destPath: destPath}

	// Parse Last-Modified header from server
	if serverModTimeStr := resp.Header.Get("Last-Modified"); serverModTimeStr != "" {
		parsedTime, err := time.Parse(http.TimeFormat, serverModTimeStr)
		if err != nil {
			logger.Warningf("Failed to parse Last-Modified header for %s: %v", url, err)
		} else {
			prepared.serverModTime = parsedTime
		}
	}

	// Handle 304 Not Modified: nothing to commit but the mtime sync.
	if resp.StatusCode == http.StatusNotModified {
		return prepared, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, common.NewErrorf("Failed to download Geofile from %s: received status code %d", url, resp.StatusCode)
	}

	// M-5: refuse an oversized file before downloading it; the
	// LimitReader below is the hard limit for chunked responses
	// that carry no Content-Length.
	if resp.ContentLength > geofileDownloadMaxBytes {
		return nil, common.NewErrorf("Failed to download Geofile from %s: file too large: Content-Length %d exceeds limit %d", url, resp.ContentLength, geofileDownloadMaxBytes)
	}

	// The temporary file name is unique per download so a
	// concurrent update cannot overwrite another one's download.
	tmpPath := destPath + ".tmp-" + random.Seq(8)
	file, err := os.Create(tmpPath)
	if err != nil {
		return nil, common.NewErrorf("Failed to create Geofile %s: %v", destPath, err)
	}
	// M-5: cap the body; a response larger than the cap is refused
	// instead of being written to disk unbounded. Copying one byte
	// past the limit makes the overflow detectable.
	written, err := io.Copy(file, io.LimitReader(resp.Body, geofileDownloadMaxBytes+1))
	closeErr := file.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, common.NewErrorf("Failed to save Geofile %s: %v", destPath, err)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, common.NewErrorf("Failed to save Geofile %s: %v", destPath, closeErr)
	}
	if written > geofileDownloadMaxBytes {
		_ = os.Remove(tmpPath)
		return nil, common.NewErrorf("Failed to save Geofile %s: file too large: exceeds limit %d bytes", destPath, geofileDownloadMaxBytes)
	}
	prepared.tmpPath = tmpPath
	return prepared, nil
}

// commit puts a prepared geofile in place: the old file is backed
// up first so the caller can roll the replacement back when the
// update fails later (another file failed, or the restart failed).
// The backup name is unique per download; the backup is the
// caller's once this returns replaced=true. On any failure the
// temporary file and backup are removed and the old file is
// untouched. The caller must hold updateMu.
func (p *preparedGeofile) commit() (replaced bool, backupPath string, err error) {
	// Function to update local file's modification time
	updateFileModTime := func() {
		if !p.serverModTime.IsZero() {
			if err := os.Chtimes(p.destPath, p.serverModTime, p.serverModTime); err != nil {
				logger.Warningf("Failed to update modification time for %s: %v", p.destPath, err)
			}
		}
	}

	if p.tmpPath == "" {
		// 304: the existing file is current; only sync its mtime.
		updateFileModTime()
		return false, "", nil
	}

	backupPath = p.destPath + ".bak-" + random.Seq(8)
	if data, readErr := os.ReadFile(p.destPath); readErr == nil {
		if writeErr := os.WriteFile(backupPath, data, 0644); writeErr != nil {
			_ = os.Remove(p.tmpPath)
			return false, "", common.NewErrorf("Failed to back up Geofile %s: %v", p.destPath, writeErr)
		}
	} else if !os.IsNotExist(readErr) {
		_ = os.Remove(p.tmpPath)
		return false, "", common.NewErrorf("Failed to back up Geofile %s: %v", p.destPath, readErr)
	} else {
		backupPath = ""
	}
	if err := os.Rename(p.tmpPath, p.destPath); err != nil {
		_ = os.Remove(p.tmpPath)
		_ = os.Remove(backupPath)
		return false, "", common.NewErrorf("Failed to save Geofile %s: %v", p.destPath, err)
	}
	p.tmpPath = ""

	updateFileModTime()
	return true, backupPath, nil
}

// discard removes a prepared download that will not be committed
// (another file failed, so the update is abandoned whole).
func (p *preparedGeofile) discard() {
	if p.tmpPath != "" {
		_ = os.Remove(p.tmpPath)
		p.tmpPath = ""
	}
}

// downloadGeofile downloads one geofile to destPath in one step:
// prepare, then commit. The download goes to a temporary file in
// the same directory and is renamed into place only after the full
// body is received; a 304 leaves the old file untouched.
func downloadGeofile(url, destPath string) (replaced bool, backupPath string, err error) {
	prepared, err := prepareGeofileDownload(url, destPath)
	if err != nil {
		return false, "", err
	}
	return prepared.commit()
}

// restoreGeofileBackup undoes a geofile replacement: it puts the
// backed-up content back at destPath, or removes the just-downloaded
// file when there was no file before (backupPath == ""). Leaving a
// first-downloaded file in place on rollback would restart Xray
// onto the very data that just failed. A failed rename/remove is
// only logged. Mirrors rollbackGeoFile in custom_geo.go.
func restoreGeofileBackup(backupPath, destPath string) {
	if backupPath == "" {
		if err := os.Remove(destPath); err != nil && !os.IsNotExist(err) {
			logger.Warningf("Failed to remove Geofile %s on rollback: %v", destPath, err)
		}
		return
	}
	if _, err := os.Stat(backupPath); err != nil {
		return
	}
	if err := os.Rename(backupPath, destPath); err != nil {
		logger.Warningf("Failed to restore Geofile backup %s: %v", destPath, err)
	}
}

// discardGeofileBackup removes a backup that is no longer needed
// (the update succeeded and the new files are live).
func discardGeofileBackup(backupPath string) {
	if backupPath == "" {
		return
	}
	_ = os.Remove(backupPath)
}

type geofileEntry struct {
	URL      string
	FileName string
}

// geofileAllowlist is the fixed set of built-in Geo files the panel
// may download. It is a var so tests can point it at a local server.
var geofileAllowlist = map[string]geofileEntry{
	"geoip.dat":      {"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat", "geoip.dat"},
	"geosite.dat":    {"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat", "geosite.dat"},
	"geoip_IR.dat":   {"https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat", "geoip_IR.dat"},
	"geosite_IR.dat": {"https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat", "geosite_IR.dat"},
	"geoip_RU.dat":   {"https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat", "geoip_RU.dat"},
	"geosite_RU.dat": {"https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat", "geosite_RU.dat"},
}

func (s *ServerService) UpdateGeofile(fileName string) error {
	// Strict allowlist check to avoid writing uncontrolled files
	if fileName != "" {
		if _, ok := geofileAllowlist[fileName]; !ok {
			return common.NewErrorf("Invalid geofile name: %q not in allowlist", fileName)
		}
	}

	var entries []geofileEntry
	if fileName == "" {
		for _, entry := range geofileAllowlist {
			entries = append(entries, entry)
		}
	} else {
		entries = append(entries, geofileAllowlist[fileName])
	}

	// L-16: download every file WITHOUT updateMu. The downloads go
	// to unique temporary files and touch nothing live, so imports,
	// Xray updates and custom geo updates are no longer blocked
	// behind up to six 10-minute downloads. Only the commit below
	// (backup, rename, restart, readiness) is serialised with them.
	var errorMessages []string
	var prepared []*preparedGeofile
	for _, entry := range entries {
		destPath := filepath.Join(config.GetBinFolderPath(), entry.FileName)
		p, err := prepareGeofileDownload(entry.URL, destPath)
		if err != nil {
			errorMessages = append(errorMessages, fmt.Sprintf("Error downloading Geofile '%s': %v", entry.FileName, err))
			continue
		}
		prepared = append(prepared, p)
	}

	// All-or-nothing: a failed download must not restart Xray onto
	// a half-updated set of files. Nothing has been replaced yet,
	// so abandoning the update is just deleting the downloads.
	if len(errorMessages) > 0 {
		for _, p := range prepared {
			p.discard()
		}
		return common.NewErrorf("%s", strings.Join(errorMessages, "\r\n"))
	}

	// Commit under updateMu, serialised with Xray updates, custom
	// geo updates, and imports: the renames and the restart they
	// feed must not interleave with another transaction restarting
	// the same process.
	updateMu.Lock()
	defer updateMu.Unlock()

	type geofileReplacement struct {
		destPath   string
		backupPath string
	}
	var replaced []geofileReplacement
	for i, p := range prepared {
		ok, backupPath, err := p.commit()
		if err != nil {
			// Undo the files already committed and drop the rest:
			// the live set stays exactly the pre-update one.
			for _, r := range replaced {
				restoreGeofileBackup(r.backupPath, r.destPath)
			}
			for _, rest := range prepared[i:] {
				rest.discard()
			}
			return common.NewErrorf("Error downloading Geofile '%s': %v", filepath.Base(p.destPath), err)
		}
		if ok {
			replaced = append(replaced, geofileReplacement{destPath: p.destPath, backupPath: backupPath})
		}
	}

	// The pre-update running state, recorded before the restart
	// below overwrites the manual-stop flag.
	wasRunning := s.xrayService.IsXrayRunning()
	wasManuallyStopped := s.xrayService.IsManuallyStopped()

	// rollBackFilesAndState restores the replaced files and the
	// pre-update running state after a failed restart or a new
	// Xray that never became ready. The candidate process is
	// stopped first so it does not keep serving the new files.
	rollBack := func() {
		_ = s.xrayService.StopXray()
		for _, r := range replaced {
			restoreGeofileBackup(r.backupPath, r.destPath)
		}
		s.restoreXrayState(wasRunning, wasManuallyStopped)
	}

	// Every file is up to date; restart Xray to load them.
	if err := s.RestartXrayService(); err != nil {
		rollBack()
		return common.NewErrorf("Updated Geofile '%s' but Failed to start Xray: %v", fileName, err)
	}

	// A restart that returns success only proves the process was
	// created: new data can still kill it right after start. The
	// old files stay backed up until the new Xray has proven
	// itself ready.
	if err := s.WaitReady(10 * time.Second); err != nil {
		rollBack()
		return common.NewErrorf("Updated Geofile '%s' but Xray did not become ready: %v", fileName, err)
	}

	// The new files are live: the backups are no longer needed.
	for _, r := range replaced {
		discardGeofileBackup(r.backupPath)
	}
	return nil
}
