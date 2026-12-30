package service

import (
	"net"
	"net/url"
	"testing"
)

// Legacy geofile tests use local HTTP servers that serve only
// the data asset. Keep those fixtures working without introducing
// any production exception to checksum verification.
func init() {
	geofileSkipChecksumForTest = func(u *url.URL) bool {
		if u == nil || u.Scheme != "http" {
			return false
		}

		ip := net.ParseIP(u.Hostname())
		return ip != nil && ip.IsLoopback()
	}
}

// requireGeofileChecksum enables production checksum behavior for
// tests that explicitly exercise SHA-256 verification.
//
// Like tests overriding geofileAllowlist or geofileDownloadTimeout,
// callers must not use t.Parallel while changing this package var.
func requireGeofileChecksum(t *testing.T) {
	t.Helper()

	previous := geofileSkipChecksumForTest
	geofileSkipChecksumForTest = nil

	t.Cleanup(func() {
		geofileSkipChecksumForTest = previous
	})
}
