package service

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// xrayVersionsTimeout bounds the GitHub releases list request
// (L-12: the old http.Get had no timeout at all, so a stalled
// network left the handler hanging forever).
// xrayVersionsMaxBodyBytes bounds the response. The request asks
// for per_page=10: Xray release objects carry ~64 assets each, so
// the API default of 30 releases measured 3.4 MiB on 2026-12-15 and
// blew the 2 MiB cap, breaking the version picker; 10 releases
// measured 1.1 MiB. Both are vars so tests can shorten them.
var xrayVersionsTimeout = 30 * time.Second
var xrayVersionsMaxBodyBytes int64 = 2 << 20

func (s *ServerService) GetXrayVersions() ([]string, error) {
	return fetchXrayVersions("https://api.github.com/repos/XTLS/Xray-core/releases?per_page=10")
}

func fetchXrayVersions(versionsURL string) ([]string, error) {
	client := &http.Client{Timeout: xrayVersionsTimeout}

	resp, err := client.Get(versionsURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Check HTTP status code - GitHub API returns object instead of array on error
	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var errorResponse struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(bodyBytes, &errorResponse) == nil && errorResponse.Message != "" {
			return nil, fmt.Errorf("GitHub API error: %s", errorResponse.Message)
		}
		return nil, fmt.Errorf("GitHub API returned status %d: %s", resp.StatusCode, resp.Status)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, xrayVersionsMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(bodyBytes)) > xrayVersionsMaxBodyBytes {
		return nil, fmt.Errorf("GitHub API response exceeds the %d-byte limit", xrayVersionsMaxBodyBytes)
	}

	var releases []Release
	if err := json.Unmarshal(bodyBytes, &releases); err != nil {
		return nil, err
	}

	var versions []string
	for _, release := range releases {
		tagVersion := strings.TrimPrefix(release.TagName, "v")
		tagParts := strings.Split(tagVersion, ".")
		if len(tagParts) != 3 {
			continue
		}

		major, err1 := strconv.Atoi(tagParts[0])
		minor, err2 := strconv.Atoi(tagParts[1])
		patch, err3 := strconv.Atoi(tagParts[2])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}

		if major > 26 || (major == 26 && minor > 3) || (major == 26 && minor == 3 && patch >= 10) {
			versions = append(versions, release.TagName)
		}
	}
	return versions, nil
}

func (s *ServerService) StopXrayService() error {
	err := s.xrayService.StopXray()
	if err != nil {
		logger.Error("stop xray failed:", err)
		return err
	}
	return nil
}

func (s *ServerService) RestartXrayService() error {
	err := s.xrayService.RestartXray(true)
	if err != nil {
		logger.Error("start xray failed:", err)
		return err
	}
	return nil
}

// IsXrayRunning reports whether Xray is currently running.
func (s *ServerService) IsXrayRunning() bool {
	return s.xrayService.IsXrayRunning()
}

// WaitReady waits until the running Xray has proven itself ready
// (still alive with its management API answering).
func (s *ServerService) WaitReady(timeout time.Duration) error {
	return s.xrayService.WaitReady(timeout)
}

// IsManuallyStopped reports whether Xray was stopped manually from
// the panel.
func (s *ServerService) IsManuallyStopped() bool {
	return s.xrayService.IsManuallyStopped()
}

// SetManuallyStopped restores the manual-stop flag.
func (s *ServerService) SetManuallyStopped(stopped bool) {
	s.xrayService.SetManuallyStopped(stopped)
}

// restoreXrayState restores the pre-operation service state after a
// failed update or import: restart Xray when it was running, or put
// the manual-stop flag back when it was not. A restart attempt
// clears the flag even when the operation then fails, so without
// this a manually stopped Xray would be auto-started by the health
// check after a failed rollback.
func (s *ServerService) restoreXrayState(wasRunning, wasManuallyStopped bool) {
	if wasRunning {
		if err := s.RestartXrayService(); err != nil {
			logger.Errorf("failed to restore Xray running state: %v", err)
		}
		return
	}
	s.SetManuallyStopped(wasManuallyStopped)
}

func (s *ServerService) downloadXRay(version string) (string, error) {
	// M4: only allow an official release tag (x.y.z, optionally with a
	// leading "v"). An unchecked version string was interpolated directly
	// into the download URL.
	versionRe := regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
	if !versionRe.MatchString(version) {
		return "", errors.New("invalid xray version format")
	}
	osName := runtime.GOOS
	arch := runtime.GOARCH

	switch osName {
	case "darwin":
		osName = "macos"
	case "windows":
		osName = "windows"
	}

	switch arch {
	case "amd64":
		arch = "64"
	case "arm64":
		arch = "arm64-v8a"
	case "armv7":
		arch = "arm32-v7a"
	case "armv6":
		arch = "arm32-v6"
	case "armv5":
		arch = "arm32-v5"
	case "386":
		arch = "32"
	case "s390x":
		arch = "s390x"
	}

	fileName := fmt.Sprintf("Xray-%s-%s.zip", osName, arch)
	url := fmt.Sprintf("%s/%s/%s", xrayReleaseDownloadBase, version, fileName)
	// L-16: download into a unique temporary directory, keeping the
	// release file name inside it. The zip used to land under its
	// bare name in the working directory, so two downloads — or a
	// download racing
	// anything else touching that name — overwrote each other; that
	// shared name was one reason the whole update had to hold
	// updateMu. The caller removes the directory.
	dir, err := os.MkdirTemp("", "xray-update-*")
	if err != nil {
		return "", err
	}
	zipPath, err := downloadXRayFromURL(url, filepath.Join(dir, fileName))
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return zipPath, nil
}

// xrayReleaseDownloadBase is the prefix Xray release zips are
// fetched from. It is a var so tests can point it at a local server.
var xrayReleaseDownloadBase = "https://github.com/XTLS/Xray-core/releases/download"

// xrayDownloadTimeout bounds a whole Xray release download (M-4). The
// zip is ~20-30 MiB; five minutes is ample on a slow link while a
// stalled connection can no longer hang the update (and, through
// updateMu, geo updates and imports) forever. It is a var so tests
// can shorten it.
var xrayDownloadTimeout = 5 * time.Minute

// xrayZipMaxBytes caps a downloaded Xray release zip (M-4). It is a var
// so tests can lower it.
var xrayZipMaxBytes int64 = 500 << 20

// xrayDownloadClient builds the HTTP client for Xray release downloads
// (M-4): a total timeout, at most 10 redirects, and redirects only to
// GitHub hosts — a compromised or misbehaving mirror must not pull the
// update from an arbitrary host.
func xrayDownloadClient() *http.Client {
	return &http.Client{
		Timeout: xrayDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects downloading xray")
			}
			switch req.URL.Hostname() {
			case "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
				return nil
			default:
				return fmt.Errorf("xray download redirected to disallowed host %q", req.URL.Hostname())
			}
		},
	}
}

func downloadXRayFromURL(url, fileName string) (string, error) {
	client := xrayDownloadClient()
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to download xray: %s", resp.Status)
	}

	os.Remove(fileName)
	file, err := os.Create(fileName)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// M-4: cap the download; a response larger than the cap is refused
	// instead of being written to disk unbounded. Copying one byte past
	// the limit makes the overflow detectable.
	written, err := io.Copy(file, io.LimitReader(resp.Body, xrayZipMaxBytes+1))
	if err != nil {
		return "", err
	}
	if written > xrayZipMaxBytes {
		file.Close()
		os.Remove(fileName)
		return "", fmt.Errorf("xray zip exceeds the maximum allowed size of %d bytes", xrayZipMaxBytes)
	}
	file.Close()

	// M-4: a .dgst file is published with every Xray-core release. If
	// it cannot be fetched or carries no entry for this zip, the zip is
	// refused instead of being used unverified (previously this only
	// logged a warning and continued).
	if err := verifyXrayZipSHA256(client, url, fileName); err != nil {
		os.Remove(fileName)
		return "", err
	}

	return fileName, nil
}

// parseXrayDgstSHA256 extracts the SHA-256 hex digest from an
// Xray-core .dgst file. The official format (verified against
// v26.11.9's Xray-linux-64.zip.dgst) is one "NAME= hex" line per
// algorithm, with no file name:
//
//	MD5= <32 hex>
//	SHA1= <40 hex>
//	SHA2-256= <64 hex>
//	SHA2-512= <128 hex>
//
// The line anchor and the literal "256" keep the SHA2-512 line from
// ever matching: its digest merely starts with 64 hex characters.
// The older imagined "SHA256 (file) = hex" shape is kept as a
// fallback so a format change back does not break verification.
func parseXrayDgstSHA256(dgstBody []byte, base string) (string, bool) {
	re := regexp.MustCompile(`(?im)^[ \t]*SHA2-256[ \t]*=[ \t]*([0-9a-fA-F]{64})[ \t]*\r?$`)
	if matches := re.FindSubmatch(dgstBody); len(matches) >= 2 {
		return strings.ToLower(string(matches[1])), true
	}
	legacy := regexp.MustCompile(`(?i)SHA256\s*\(` + regexp.QuoteMeta(base) + `\)\s*=\s*([0-9a-fA-F]{64})`)
	if matches := legacy.FindSubmatch(dgstBody); len(matches) >= 2 {
		return strings.ToLower(string(matches[1])), true
	}
	return "", false
}

// verifyXrayZipSHA256 fetches url+".dgst" (the hash file published with an
// Xray-core release) and compares the SHA256 entry for the zip file with the
// hash of the downloaded file. A missing .dgst, a missing entry, or a
// mismatching hash is an error: an unverified zip is refused.
func verifyXrayZipSHA256(client *http.Client, url, zipPath string) error {
	resp, err := client.Get(url + ".dgst")
	if err != nil {
		return fmt.Errorf("failed to fetch xray .dgst: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("xray .dgst not available: %s", resp.Status)
	}
	// The .dgst is a small text file; cap the read.
	dgstBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("failed to read xray .dgst: %w", err)
	}
	base := filepath.Base(zipPath)
	expected, ok := parseXrayDgstSHA256(dgstBody, base)
	if !ok {
		return fmt.Errorf("no SHA256 entry for %s in xray .dgst, refusing unverified zip", base)
	}
	f, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != expected {
		return fmt.Errorf("xray zip sha256 mismatch for %s, refusing to use it", base)
	}
	return nil
}

// xrayUpdateMu serialises Xray updates against each other for the
// whole operation (L-16): two concurrent updates to different
// versions must still apply in trigger order, never commit the
// older one last. It is separate from updateMu so the long
// download phase below does not block imports and geo updates;
// lock order is always xrayUpdateMu before updateMu.
var xrayUpdateMu sync.Mutex

func (s *ServerService) UpdateXray(version string) error {
	xrayUpdateMu.Lock()
	defer xrayUpdateMu.Unlock()

	// 1. Download and verify the zip BEFORE stopping Xray: a failed
	// download, a bad checksum, or an unreadable zip must leave the
	// running Xray untouched. (Previously the stop came first, so any
	// of these left the panel without a running Xray — and the stop
	// is marked manual, so the health check never revived it.)
	// L-16: this phase runs WITHOUT updateMu — the zip lands in a
	// unique temporary directory and the staged binary has a unique
	// name, so nothing live is touched and imports/geo updates are
	// not blocked behind a five-minute download. updateMu is taken
	// only for the commit (stop, swap, restart, readiness) below.
	zipFileName, err := s.downloadXRay(version)
	if err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Dir(zipFileName))

	// 2. Extract the new binary to a staged file next to the live
	// one (same filesystem, so the swap is a rename). The live
	// binary is not touched yet. The staged name is unique per
	// update so a concurrent update cannot overwrite it.
	targetBinary, zipEntry := xrayUpdateTarget(runtime.GOOS)
	stagedPath := targetBinary + ".new-" + random.Seq(8)
	if err := extractZipEntry(zipFileName, zipEntry, stagedPath); err != nil {
		return err
	}
	// The staged file only exists until the swap; remove it on any
	// failure before the swap. After a successful swap it no longer
	// exists (it was renamed into place).
	staged := true
	defer func() {
		if staged {
			_ = os.Remove(stagedPath)
		}
	}()

	// Commit phase (L-16): from here the transaction stops and
	// restarts the shared Xray process and swaps its binary, so it
	// is serialised with geo updates, custom geo updates and
	// imports under updateMu, exactly as the whole update was
	// before the download was moved out of the lock.
	updateMu.Lock()
	defer updateMu.Unlock()

	// 3. Only now stop the running Xray. The pre-update running
	// state and manual-stop flag are recorded first: the stop
	// overwrites the flag, and a failed update must put it back.
	xrayWasRunning := s.xrayService.IsXrayRunning()
	xrayWasManuallyStopped := s.xrayService.IsManuallyStopped()
	if err := s.StopXrayService(); err != nil && xrayWasRunning {
		// StopXrayService also errors when Xray simply was not
		// running; only abort when a running process failed to stop.
		logger.Warning("failed to stop xray before update:", err)
		s.restoreXrayState(xrayWasRunning, xrayWasManuallyStopped)
		return fmt.Errorf("failed to stop xray before update: %w", err)
	}

	// rollBackNewBinary undoes a failed start of the new binary:
	// stop the candidate process first (it may still be alive but
	// unready), restore the old binary, then restore the previous
	// running state.
	rollBackNewBinary := func(backupPath string, err error) error {
		_ = s.xrayService.StopXray()
		if rerr := rollbackBinaryReplace(targetBinary, backupPath); rerr != nil {
			return common.NewErrorf("Failed to roll back the Xray binary after %v: %v", err, rerr)
		}
		s.restoreXrayState(xrayWasRunning, xrayWasManuallyStopped)
		return err
	}

	// 4. Swap the binaries, keeping a backup until the new one is
	// confirmed ready. If the swap itself fails, Xray is already
	// stopped — restore the previous running state.
	backupPath, err := stageBinaryReplace(targetBinary, stagedPath)
	if err != nil {
		s.restoreXrayState(xrayWasRunning, xrayWasManuallyStopped)
		return err
	}
	staged = false

	// 5. Restart xray with the new binary. On failure, roll the old
	// binary back and restore the previous running state.
	if err := s.xrayService.RestartXray(true); err != nil {
		logger.Error("start xray failed, rolling back to the previous binary:", err)
		return rollBackNewBinary(backupPath, err)
	}

	// 6. The new binary started, but cmd.Start() only proves the
	// process was created: a binary that exits on a bad config is
	// discovered asynchronously by Wait(). Do not delete the backup
	// until the new Xray has proven itself ready — still running
	// with its management API answering — within a timeout.
	// Otherwise roll the old binary back and restore the previous
	// state.
	if err := s.xrayService.WaitReady(10 * time.Second); err != nil {
		logger.Error("new xray did not become ready, rolling back to the previous binary:", err)
		return rollBackNewBinary(backupPath, common.NewErrorf("New Xray did not become ready: %v", err))
	}

	// 7. The new binary is confirmed ready: the backup is no longer needed.
	if err := commitBinaryReplace(backupPath); err != nil {
		logger.Warningf("Failed to remove Xray backup binary %s: %v", backupPath, err)
	}

	return nil
}

// xrayUpdateTarget returns the on-disk path of the live Xray binary
// for the given OS and the zip entry name holding the new binary.
// The path comes from the configured binary folder, never the
// process working directory: on Windows the updater used to write
// to ./bin while the panel runs the binary from its configured
// folder, so it updated a different file and kept running the old
// version. The Windows binary name keeps its .exe suffix —
// xray.GetBinaryPath() omits it (Go's exec appends .exe on
// Windows), so it cannot be used for file operations there.
func xrayUpdateTarget(goos string) (targetBinary, zipEntry string) {
	if goos == "windows" {
		return filepath.Join(config.GetBinFolderPath(), "xray-windows-amd64.exe"), "xray.exe"
	}
	return xray.GetBinaryPath(), "xray"
}

// maxExtractedEntrySize caps a single extracted zip entry (L-9). A
// real Xray binary is ~30 MiB; 200 MiB leaves ample room while a
// swapped zip can no longer fill the bin disk with one huge entry.
// It is a var so tests can lower it.
var maxExtractedEntrySize int64 = 200 << 20

// extractZipEntry extracts one entry from a zip archive to destPath
// (0755), refusing an empty result. The destination is written to a
// temporary file and renamed into place, so a corrupt or truncated
// archive never leaves a partial binary behind.
func extractZipEntry(zipPath, entryName, destPath string) error {
	zipFile, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	defer zipFile.Close()
	stat, err := zipFile.Stat()
	if err != nil {
		return err
	}
	reader, err := zip.NewReader(zipFile, stat.Size())
	if err != nil {
		return err
	}
	entry, err := reader.Open(entryName)
	if err != nil {
		return err
	}
	defer entry.Close()
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return err
	}
	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	// L-9: bound the extraction. The zip itself is already capped
	// at download time (M-4), but a zip bomb expands far beyond its
	// archive size; read one byte past the cap so an entry exactly at
	// the cap still passes and anything over it is refused.
	n, err := io.Copy(out, io.LimitReader(entry, maxExtractedEntrySize+1))
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if n == 0 {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("empty entry %q in %s", entryName, zipPath)
	}
	if n > maxExtractedEntrySize {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("entry %q in %s exceeds the %d-byte limit", entryName, zipPath, maxExtractedEntrySize)
	}
	// Verify the file on disk matches what was copied.
	if st, statErr := os.Stat(tmpPath); statErr != nil || st.Size() != n {
		_ = os.Remove(tmpPath)
		if statErr != nil {
			return statErr
		}
		return fmt.Errorf("extracted entry %q size mismatch: file %d bytes, copied %d", entryName, st.Size(), n)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// stageBinaryReplace moves the live binary at target aside (to
// target+".bak") and puts the staged new binary in its place. When
// there is no live binary, only the rename happens. It returns the
// backup path, or "" when there was nothing to back up. The caller
// must either commitBinaryReplace (new binary confirmed) or
// rollbackBinaryReplace (swap or start failed).
func stageBinaryReplace(target, staged string) (backupPath string, err error) {
	if _, err := os.Stat(target); err == nil {
		// The backup name is unique per update so a concurrent
		// update cannot overwrite another one's only copy of the
		// old binary.
		backupPath = target + ".bak-" + random.Seq(8)
		if err := os.Rename(target, backupPath); err != nil {
			return "", fmt.Errorf("failed to back up current binary: %w", err)
		}
	}
	if err := os.Rename(staged, target); err != nil {
		if backupPath != "" {
			_ = os.Rename(backupPath, target)
		}
		return "", fmt.Errorf("failed to install new binary: %w", err)
	}
	return backupPath, nil
}

// rollbackBinaryReplace restores the backup over the new binary.
// With no backup (there was no live binary before), it removes the
// new binary instead, restoring the previous "no binary" state.
func rollbackBinaryReplace(target, backupPath string) error {
	if backupPath == "" {
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove new binary: %w", err)
		}
		return nil
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove new binary: %w", err)
	}
	if err := os.Rename(backupPath, target); err != nil {
		return fmt.Errorf("failed to restore backed-up binary: %w", err)
	}
	return nil
}

// commitBinaryReplace removes the backup after the new binary is
// confirmed running.
func commitBinaryReplace(backupPath string) error {
	if backupPath == "" {
		return nil
	}
	return os.Remove(backupPath)
}
