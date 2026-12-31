package service

import (
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *CustomGeoService) EnsureOnStartup() {
	list, err := s.GetAll()
	if err != nil {
		logger.Warning("custom geo startup: load list:", err)
		return
	}
	n := len(list)
	if n == 0 {
		logger.Info("custom geo startup: no custom geofiles configured")
		return
	}
	logger.Infof("custom geo startup: checking %d custom geofile(s)", n)
	for i := range list {
		r := &list[i]
		sanitizedURL, err := s.sanitizeURL(r.Url)
		if err != nil {
			logger.Warningf("custom geo startup id=%d: invalid url: %v", r.Id, err)
			continue
		}
		r.Url = sanitizedURL
		s.syncLocalPath(r)
		localPath := r.LocalPath
		if !localDatFileNeedsRepair(localPath) {
			logger.Infof("custom geo startup id=%d alias=%s path=%s: present", r.Id, r.Alias, localPath)
			continue
		}
		logger.Infof("custom geo startup id=%d alias=%s path=%s: missing or needs repair, probing source", r.Id, r.Alias, localPath)
		if err := probeCustomGeoURL(r.Url); err != nil {
			logger.Warningf("custom geo startup id=%d alias=%s url=%s: probe: %v (attempting download anyway)", r.Id, r.Alias, redactURLForLog(r.Url), err)
		}
		// On startup there is no restart to gate on (Xray starts
		// later): a successful repair commits at once and its
		// backup is discarded.
		_, commit, _ := s.applyDownloadAndPersist(r.Id, true)
		if commit != nil {
			commit.discard()
		}
	}
}

func (s *CustomGeoService) downloadToPath(resourceURL, destPath string, lastModifiedHeader string) (skipped bool, newLastModified string, err error) {
	safeDestPath, err := sanitizeDestPath(destPath)
	if err != nil {
		return false, "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}

	skipped, lm, err := s.downloadToPathOnce(resourceURL, safeDestPath, lastModifiedHeader, false)
	if err != nil {
		return false, "", err
	}
	if skipped {
		if _, statErr := os.Stat(safeDestPath); statErr == nil && !localDatFileNeedsRepair(safeDestPath) {
			return true, lm, nil
		}
		return s.downloadToPathOnce(resourceURL, safeDestPath, lastModifiedHeader, true)
	}
	return false, lm, nil
}

// sanitizeDestPath ensures destPath is inside the bin folder, preventing path traversal.
// It resolves symlinks to prevent symlink-based escapes.
// Returns the cleaned absolute path that is safe to use in file operations.
func sanitizeDestPath(destPath string) (string, error) {
	baseDirAbs, err := filepath.Abs(config.GetBinFolderPath())
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrCustomGeoPathTraversal, err)
	}
	// Resolve symlinks in base directory to get the real path.
	if resolved, evalErr := filepath.EvalSymlinks(baseDirAbs); evalErr == nil {
		baseDirAbs = resolved
	}
	destPathAbs, err := filepath.Abs(destPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrCustomGeoPathTraversal, err)
	}
	// Resolve symlinks for the parent directory of the destination path.
	destDir := filepath.Dir(destPathAbs)
	if resolved, evalErr := filepath.EvalSymlinks(destDir); evalErr == nil {
		destPathAbs = filepath.Join(resolved, filepath.Base(destPathAbs))
	}
	// Verify the resolved path is within the safe base directory using prefix check.
	safeDirPrefix := baseDirAbs + string(filepath.Separator)
	if !strings.HasPrefix(destPathAbs, safeDirPrefix) {
		return "", ErrCustomGeoPathTraversal
	}
	return destPathAbs, nil
}

func (s *CustomGeoService) downloadToPathOnce(resourceURL, destPath string, lastModifiedHeader string, forceFull bool) (skipped bool, newLastModified string, err error) {
	skipped, lm, tmpPath, err := s.downloadToTempOnce(resourceURL, destPath, lastModifiedHeader, forceFull)
	if err != nil || skipped {
		return skipped, lm, err
	}
	if err = os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	return false, lm, nil
}

// downloadToTemp is downloadToPath without the final rename: it
// downloads to a uniquely named temp file next to destPath and
// returns its path (L-11). The caller owns the temp file: it must
// rename it into place or remove it. A 304 with a missing or corrupt
// local file retries unconditionally, like downloadToPath.
func (s *CustomGeoService) downloadToTemp(resourceURL, destPath string, lastModifiedHeader string) (skipped bool, newLastModified string, tmpPath string, err error) {
	safeDestPath, err := sanitizeDestPath(destPath)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}

	skipped, lm, tmp, err := s.downloadToTempOnce(resourceURL, safeDestPath, lastModifiedHeader, false)
	if err != nil {
		return false, "", "", err
	}
	if skipped {
		if _, statErr := os.Stat(safeDestPath); statErr == nil && !localDatFileNeedsRepair(safeDestPath) {
			return true, lm, "", nil
		}
		return s.downloadToTempOnce(resourceURL, safeDestPath, lastModifiedHeader, true)
	}
	return false, lm, tmp, nil
}

// downloadToTempFull downloads without a conditional request: used
// when the source URL changed, so the old source's Last-Modified is
// never sent to the new source — a 304 there would keep the old
// source's data under the new URL.
func (s *CustomGeoService) downloadToTempFull(resourceURL, destPath string) (skipped bool, newLastModified string, tmpPath string, err error) {
	safeDestPath, err := sanitizeDestPath(destPath)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	return s.downloadToTempOnce(resourceURL, safeDestPath, "", true)
}

// downloadToTempOnce downloads resourceURL to a uniquely named temp
// file next to destPath and returns its path without renaming it
// into place (L-11). The caller owns the temp file: it must rename
// it to destPath or remove it. On a 304 it returns skipped=true and
// no temp file. The server's Last-Modified is stamped on the temp
// file, so the rename preserves it exactly as before.
func (s *CustomGeoService) downloadToTempOnce(resourceURL, destPath string, lastModifiedHeader string, forceFull bool) (skipped bool, newLastModified string, tmpPath string, err error) {
	safeDestPath, err := sanitizeDestPath(destPath)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	sanitizedURL, err := s.sanitizeURL(resourceURL)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}

	var req *http.Request
	req, err = http.NewRequest(http.MethodGet, sanitizedURL, nil)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}

	if !forceFull {
		if fi, statErr := os.Stat(safeDestPath); statErr == nil && !localDatFileNeedsRepair(safeDestPath) {
			if !fi.ModTime().IsZero() {
				req.Header.Set("If-Modified-Since", fi.ModTime().UTC().Format(http.TimeFormat))
			} else if lastModifiedHeader != "" {
				if t, perr := time.Parse(http.TimeFormat, lastModifiedHeader); perr == nil {
					req.Header.Set("If-Modified-Since", t.UTC().Format(http.TimeFormat))
				}
			}
		}
	}

	client := &http.Client{Timeout: 10 * time.Minute, Transport: ssrfSafeTransport()}
	// codeql[go/request-forgery]
	resp, err := client.Do(req)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	defer resp.Body.Close()

	var serverModTime time.Time
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if parsed, perr := time.Parse(http.TimeFormat, lm); perr == nil {
			serverModTime = parsed
			newLastModified = lm
		}
	}

	updateModTime := func(p string) {
		if !serverModTime.IsZero() {
			_ = os.Chtimes(p, serverModTime, serverModTime)
		}
	}

	if resp.StatusCode == http.StatusNotModified {
		if forceFull {
			return false, "", "", fmt.Errorf("%w: unexpected 304 on unconditional get", ErrCustomGeoDownload)
		}
		if newLastModified == "" {
			newLastModified = lastModifiedHeader
		}
		updateModTime(safeDestPath)
		return true, newLastModified, "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, "", "", fmt.Errorf("%w: unexpected status %d", ErrCustomGeoDownload, resp.StatusCode)
	}

	// Enforce the download size limit before writing anything: a
	// malicious or compromised remote source must not be able to fill
	// the disk. The Content-Length check rejects oversized files
	// without downloading; the LimitReader below is the hard limit for
	// chunked responses that carry no Content-Length.
	maxBytes := s.geoMaxFileSizeBytes()
	if resp.ContentLength > maxBytes {
		return false, "", "", fmt.Errorf("%w: file too large: Content-Length %d exceeds limit %d", ErrCustomGeoDownload, resp.ContentLength, maxBytes)
	}

	binDir := filepath.Dir(safeDestPath)
	if err = os.MkdirAll(binDir, 0o755); err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}

	safeTmpPath, err := sanitizeDestPath(safeDestPath + ".tmp-" + random.Seq(8))
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	out, err := os.Create(safeTmpPath)
	if err != nil {
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, maxBytes+1))
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(safeTmpPath)
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, err)
	}
	if closeErr != nil {
		_ = os.Remove(safeTmpPath)
		return false, "", "", fmt.Errorf("%w: %v", ErrCustomGeoDownload, closeErr)
	}
	if n > maxBytes {
		_ = os.Remove(safeTmpPath)
		return false, "", "", fmt.Errorf("%w: file too large: exceeds limit %d bytes", ErrCustomGeoDownload, maxBytes)
	}
	if n < minDatBytes {
		_ = os.Remove(safeTmpPath)
		return false, "", "", fmt.Errorf("%w: file too small", ErrCustomGeoDownload)
	}

	updateModTime(safeTmpPath)
	if newLastModified == "" && resp.Header.Get("Last-Modified") != "" {
		newLastModified = resp.Header.Get("Last-Modified")
	}
	return false, newLastModified, safeTmpPath, nil
}

func (s *CustomGeoService) resolveDestPath(r *model.CustomGeoResource) string {
	if r.LocalPath != "" {
		return r.LocalPath
	}
	return filepath.Join(config.GetBinFolderPath(), s.fileNameFor(r.Type, r.Alias))
}

func (s *CustomGeoService) syncLocalPath(r *model.CustomGeoResource) {
	p := filepath.Join(config.GetBinFolderPath(), s.fileNameFor(r.Type, r.Alias))
	r.LocalPath = p
}

func (s *CustomGeoService) syncAndSanitizeLocalPath(r *model.CustomGeoResource) error {
	s.syncLocalPath(r)
	safePath, err := sanitizeDestPath(r.LocalPath)
	if err != nil {
		return err
	}
	r.LocalPath = safePath
	return nil
}

func removeSafePathIfExists(path string) error {
	safePath, err := sanitizeDestPath(path)
	if err != nil {
		return err
	}
	if err := os.Remove(safePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// backupGeoFile copies the file at destPath to a uniquely named
// backup (same directory) so a failed commit can restore the
// previous content. It returns the backup path, or "" when no file
// existed to back up. The copy leaves the original in place, so the
// conditional download (If-Modified-Since from the file mtime)
// keeps working exactly as before. The backup name is unique per
// operation so a concurrent update cannot overwrite another one's
// only copy of the old file.
func backupGeoFile(destPath string) (string, error) {
	if _, err := os.Stat(destPath); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	fi, err := os.Stat(destPath)
	if err != nil {
		return "", err
	}
	backupPath := destPath + ".bak-" + random.Seq(8)
	data, err := os.ReadFile(destPath)
	if err != nil {
		return "", err
	}
	// 0600: geo backups need not be world-readable. Preserve the
	// original mtime so a rollback does not make stale content look
	// fresh to If-Modified-Since conditional downloads.
	if err := os.WriteFile(backupPath, data, 0600); err != nil {
		return "", err
	}
	_ = os.Chtimes(backupPath, fi.ModTime(), fi.ModTime())
	return backupPath, nil
}

// rollbackGeoFile undoes a download the database refused: it
// restores the backed-up content when one was kept, or removes the
// just-downloaded file when the destination was empty before.
func rollbackGeoFile(backupPath, destPath string) {
	if backupPath == "" {
		_ = removeSafePathIfExists(destPath)
		return
	}
	if err := os.Rename(backupPath, destPath); err != nil {
		logger.Errorf("custom geo rollback: failed to restore %s from backup: %v", destPath, err)
	}
}

// discardGeoFileBackup removes a backup that is no longer needed
// (the commit succeeded). Failures are only logged.
func discardGeoFileBackup(backupPath string) {
	if backupPath == "" {
		return
	}
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		logger.Warningf("custom geo remove backup %s: %v", backupPath, err)
	}
}

// geoCommit tracks one replaced geo file and its previous database
// record until the service restart and readiness check pass. Only
// then is the backup discarded; on any failure the old file and the
// old record come back. old is nil for a newly created resource,
// whose rollback deletes the record instead.
type geoCommit struct {
	destPath   string
	backupPath string
	old        *model.CustomGeoResource
	recordID   int
}

func (g *geoCommit) discard() {
	discardGeoFileBackup(g.backupPath)
}

func (g *geoCommit) rollback() {
	rollbackGeoFile(g.backupPath, g.destPath)
	if g.old != nil {
		if err := database.GetDB().Save(g.old).Error; err != nil {
			logger.Errorf("custom geo rollback: failed to restore record %d: %v", g.recordID, err)
		}
		return
	}
	if err := database.GetDB().Delete(&model.CustomGeoResource{}, g.recordID).Error; err != nil {
		logger.Errorf("custom geo rollback: failed to delete new record %d: %v", g.recordID, err)
	}
}

// restartAndCommit restarts Xray and waits for it to become ready,
// then discards the geo change's backup. On a restart failure or a
// new Xray that never becomes ready, it rolls the file and the
// record back, restores the pre-update running state, and returns
// the error: a geo update must never report success while Xray runs
// the new files unready, or leave the panel stopped after a failed
// update.
func (s *CustomGeoService) restartAndCommit(commit *geoCommit, wasRunning, wasManuallyStopped bool) error {
	if err := s.serverService.RestartXrayService(); err != nil {
		s.rollbackGeoChange(commit, wasRunning, wasManuallyStopped)
		return err
	}
	if err := s.serverService.WaitReady(10 * time.Second); err != nil {
		s.rollbackGeoChange(commit, wasRunning, wasManuallyStopped)
		return err
	}
	commit.discard()
	return nil
}

// rollbackGeoChange stops the candidate process first — it runs
// the new configuration and must not keep serving the new files —
// then restores the file and record and the pre-update running
// state.
func (s *CustomGeoService) rollbackGeoChange(commit *geoCommit, wasRunning, wasManuallyStopped bool) {
	// Stop the candidate process first — it runs the new
	// configuration and must not keep serving the new files — then
	// restore the file and record and the pre-update running state.
	if s.serverService.IsXrayRunning() {
		_ = s.serverService.StopXrayService()
	}
	if commit != nil {
		commit.rollback()
	}
	s.serverService.restoreXrayState(wasRunning, wasManuallyStopped)
}

// preRestartState records the service state before a geo update
// restarts Xray, so a failed update can restore it.
func (s *CustomGeoService) preRestartState() (wasRunning, wasManuallyStopped bool) {
	if s.serverService == nil {
		return false, false
	}
	return s.serverService.IsXrayRunning(), s.serverService.IsManuallyStopped()
}
