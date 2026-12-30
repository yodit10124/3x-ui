package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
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

// geofileChecksumMaxBytes caps a SHA-256 sidecar response.
// A normal sha256sum entry is well under 256 bytes.
const geofileChecksumMaxBytes int64 = 4 * 1024

// geofileSkipChecksumForTest is nil in production: every newly
// downloaded built-in Geo file must pass checksum verification.
// Tests may install a predicate for legacy local HTTP fixtures
// that do not serve checksum sidecars.
var geofileSkipChecksumForTest func(*url.URL) bool

// geofileChecksumURL derives the SHA-256 sidecar URL for the exact
// release from which the data was downloaded.
//
// GitHub's latest/download URL redirects to a tagged release URL,
// which may redirect again to a signed CDN URL. The CDN URL cannot
// be reused for a different asset, and requesting latest/download
// again could select a newer release.
//
// Walk the redirect chain backwards and accept only a tagged URL
// belonging to the original repository and asset. Never fall back
// to latest when the release tag cannot be determined.
func geofileChecksumURL(original *url.URL, resp *http.Response) (string, error) {
	if original == nil {
		return "", fmt.Errorf("missing original Geofile URL")
	}

	asset := path.Base(original.Path)
	if asset == "" || asset == "." || asset == "/" {
		return "", fmt.Errorf("invalid Geofile asset path: %q", original.Path)
	}

	const latestMarker = "/releases/latest/download/"
	const releaseMarker = "/releases/download/"

	escapedPath := original.EscapedPath()
	escapedAsset := url.PathEscape(asset)

	// Direct asset URLs, including local HTTP test fixtures,
	// use a sibling checksum file at the original asset URL.
	if !strings.Contains(escapedPath, latestMarker) {
		checksumURL := *original
		checksumURL.Path += ".sha256sum"
		if checksumURL.RawPath != "" {
			checksumURL.RawPath += ".sha256sum"
		}
		checksumURL.Fragment = ""
		checksumURL.RawFragment = ""
		return checksumURL.String(), nil
	}

	repository, suffix, ok := strings.Cut(escapedPath, latestMarker)
	if !ok || repository == "" || suffix != escapedAsset {
		return "", fmt.Errorf("invalid latest Geofile release URL: %s", original.String())
	}

	releasePrefix := repository + releaseMarker
	assetSuffix := "/" + escapedAsset

	if resp == nil {
		return "", fmt.Errorf("missing Geofile download response")
	}

	// Each redirected request retains the response that caused
	// the redirect in Request.Response.
	for req := resp.Request; req != nil; {
		u := req.URL
		if u != nil &&
			strings.EqualFold(u.Scheme, original.Scheme) &&
			strings.EqualFold(u.Host, original.Host) &&
			u.User == nil {

			candidatePath := u.EscapedPath()

			if strings.HasPrefix(candidatePath, releasePrefix) &&
				strings.HasSuffix(candidatePath, assetSuffix) {

				tag := strings.TrimPrefix(candidatePath, releasePrefix)
				tag = strings.TrimSuffix(tag, assetSuffix)

				// A tag is one URL path segment. Encoded slashes
				// inside a tag remain encoded in EscapedPath.
				if tag != "" &&
					tag != "." &&
					tag != ".." &&
					!strings.Contains(tag, "/") &&
					candidatePath == releasePrefix+tag+assetSuffix {

					checksumURL := *u
					checksumURL.Path += ".sha256sum"
					if checksumURL.RawPath != "" {
						checksumURL.RawPath += ".sha256sum"
					}

					// Query parameters and fragments from the data
					// asset must not be reused for its sidecar.
					checksumURL.RawQuery = ""
					checksumURL.ForceQuery = false
					checksumURL.Fragment = ""
					checksumURL.RawFragment = ""

					return checksumURL.String(), nil
				}
			}
		}

		if req.Response == nil {
			break
		}
		req = req.Response.Request
	}

	return "", fmt.Errorf(
		"could not determine tagged release URL for Geofile %s",
		original.String(),
	)
}

// parseGeofileChecksum parses a single sha256sum entry and verifies
// that it belongs to the upstream asset, not the local destination.
//
// Supported examples:
//
//	<64 hex characters>  geoip.dat
//	<64 hex characters>  release/geoip.dat
//	<64 hex characters> *geoip.dat
func parseGeofileChecksum(data []byte, asset string) (string, error) {
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return "", fmt.Errorf("invalid SHA-256 checksum format for %s", asset)
	}

	digest := fields[0]
	if len(digest) != sha256.Size*2 {
		return "", fmt.Errorf("invalid SHA-256 checksum length for %s", asset)
	}

	if _, err := hex.DecodeString(digest); err != nil {
		return "", fmt.Errorf("invalid SHA-256 checksum encoding for %s: %w", asset, err)
	}

	// sha256sum uses '*' to indicate binary mode. Some upstreams
	// also include a release/ directory prefix in the filename.
	filename := strings.TrimPrefix(fields[1], "*")
	if filename == "" || path.Base(filename) != asset {
		return "", fmt.Errorf(
			"SHA-256 checksum filename mismatch: expected %q, got %q",
			asset, filename,
		)
	}

	return strings.ToLower(digest), nil
}

// verifyGeofileChecksum downloads and validates the SHA-256 sidecar
// for a newly downloaded built-in Geo file. Failure to obtain or
// validate the checksum is fatal: there is no unverified fallback.
func verifyGeofileChecksum(
	client *http.Client,
	original *url.URL,
	resp *http.Response,
	actualDigest string,
) error {
	checksumURL, err := geofileChecksumURL(original, resp)
	if err != nil {
		return err
	}

	asset := path.Base(original.Path)

	req, err := http.NewRequest(http.MethodGet, checksumURL, nil)
	if err != nil {
		return fmt.Errorf(
			"failed to create SHA-256 checksum request for %s: %w",
			asset, err,
		)
	}

	checksumResp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf(
			"failed to download SHA-256 checksum for %s: %w",
			asset, err,
		)
	}
	defer checksumResp.Body.Close()

	if checksumResp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"failed to download SHA-256 checksum for %s: received status code %d",
			asset, checksumResp.StatusCode,
		)
	}

	if checksumResp.ContentLength > geofileChecksumMaxBytes {
		return fmt.Errorf(
			"SHA-256 checksum file for %s is too large: Content-Length %d exceeds limit %d",
			asset, checksumResp.ContentLength, geofileChecksumMaxBytes,
		)
	}

	// Enforce the limit even when Content-Length is missing or
	// the response uses chunked transfer encoding.
	data, err := io.ReadAll(io.LimitReader(
		checksumResp.Body,
		geofileChecksumMaxBytes+1,
	))
	if err != nil {
		return fmt.Errorf(
			"failed to read SHA-256 checksum for %s: %w",
			asset, err,
		)
	}

	if int64(len(data)) > geofileChecksumMaxBytes {
		return fmt.Errorf(
			"SHA-256 checksum file for %s is too large: exceeds limit %d bytes",
			asset, geofileChecksumMaxBytes,
		)
	}

	expectedDigest, err := parseGeofileChecksum(data, asset)
	if err != nil {
		return err
	}

	if actualDigest != expectedDigest {
		return fmt.Errorf(
			"SHA-256 checksum mismatch for %s: expected %s, got %s",
			asset, expectedDigest, actualDigest,
		)
	}

	return nil
}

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
// in the destination directory and verifies its SHA-256 checksum
// before making it available for commit.
//
// It never touches the live file: a download failure, write error,
// missing checksum, malformed checksum or digest mismatch leaves
// the old file exactly as it was. A 304 requires no verification
// because no new file is downloaded.
//
// The caller must either commit or discard the result.
func prepareGeofileDownload(url, destPath string) (*preparedGeofile, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, common.NewErrorf(
			"Failed to create HTTP request for %s: %v",
			url, err,
		)
	}

	if fileInfo, err := os.Stat(destPath); err == nil {
		if localFileModTime := fileInfo.ModTime(); !localFileModTime.IsZero() {
			req.Header.Set(
				"If-Modified-Since",
				localFileModTime.UTC().Format(http.TimeFormat),
			)
		}
	}

	client := &http.Client{Timeout: geofileDownloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, common.NewErrorf(
			"Failed to download Geofile from %s: %v",
			url, err,
		)
	}
	defer resp.Body.Close()

	prepared := &preparedGeofile{destPath: destPath}

	// Parse Last-Modified header from server.
	if serverModTimeStr := resp.Header.Get("Last-Modified"); serverModTimeStr != "" {
		parsedTime, err := time.Parse(http.TimeFormat, serverModTimeStr)
		if err != nil {
			logger.Warningf(
				"Failed to parse Last-Modified header for %s: %v",
				url, err,
			)
		} else {
			prepared.serverModTime = parsedTime
		}
	}

	// Handle 304 Not Modified: nothing to commit but the mtime
	// sync. No new data was received, so no checksum is needed.
	if resp.StatusCode == http.StatusNotModified {
		return prepared, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, common.NewErrorf(
			"Failed to download Geofile from %s: received status code %d",
			url, resp.StatusCode,
		)
	}

	// M-5: reject an oversized file before downloading it. The
	// LimitReader below also enforces the limit for responses
	// that carry no Content-Length.
	if resp.ContentLength > geofileDownloadMaxBytes {
		return nil, common.NewErrorf(
			"Failed to download Geofile from %s: file too large: Content-Length %d exceeds limit %d",
			url, resp.ContentLength, geofileDownloadMaxBytes,
		)
	}

	// The temporary file name is unique per download so a
	// concurrent update cannot overwrite another one's download.
	tmpPath := destPath + ".tmp-" + random.Seq(8)
	file, err := os.Create(tmpPath)
	if err != nil {
		return nil, common.NewErrorf(
			"Failed to create Geofile %s: %v",
			destPath, err,
		)
	}

	// Remove the temporary file on every failure, including a
	// missing, malformed or mismatched checksum. Ownership passes
	// to preparedGeofile only after successful verification.
	keepTemp := false
	defer func() {
		if !keepTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	// Compute SHA-256 over exactly the bytes written to the
	// temporary file, without reading the file a second time.
	hasher := sha256.New()

	// M-5: copying one byte beyond the limit makes an oversized
	// chunked response detectable.
	written, err := io.Copy(
		io.MultiWriter(file, hasher),
		io.LimitReader(resp.Body, geofileDownloadMaxBytes+1),
	)
	closeErr := file.Close()

	if err != nil {
		return nil, common.NewErrorf(
			"Failed to save Geofile %s: %v",
			destPath, err,
		)
	}

	if closeErr != nil {
		return nil, common.NewErrorf(
			"Failed to save Geofile %s: %v",
			destPath, closeErr,
		)
	}

	if written > geofileDownloadMaxBytes {
		return nil, common.NewErrorf(
			"Failed to save Geofile %s: file too large: exceeds limit %d bytes",
			destPath, geofileDownloadMaxBytes,
		)
	}

	// Production always verifies newly downloaded files. The
	// optional predicate is installed only by local test fixtures.
	skipChecksum := geofileSkipChecksumForTest != nil &&
		geofileSkipChecksumForTest(req.URL)

	if !skipChecksum {
		actualDigest := hex.EncodeToString(hasher.Sum(nil))

		if err := verifyGeofileChecksum(
			client,
			req.URL,
			resp,
			actualDigest,
		); err != nil {
			return nil, common.NewErrorf(
				"Failed to verify Geofile from %s: %v",
				url, err,
			)
		}
	}

	prepared.tmpPath = tmpPath
	keepTemp = true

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
