package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func geofileTestServer(t *testing.T, body []byte, sumBody string, sumStatus int, sumHits *atomic.Int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/geoip.dat", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/geoip.dat.sha256sum", func(w http.ResponseWriter, r *http.Request) {
		if sumHits != nil {
			sumHits.Add(1)
		}
		w.WriteHeader(sumStatus)
		_, _ = w.Write([]byte(sumBody))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestPrepareGeofileDownloadChecksumValid(t *testing.T) {
	requireGeofileChecksum(t)
	body := []byte("fake-geo-data")
	sum := sha256.Sum256(body)
	for _, line := range []string{
		hex.EncodeToString(sum[:]) + "  geoip.dat\n",
		strings.ToUpper(hex.EncodeToString(sum[:])) + "  release/geoip.dat\n",
	} {
		srv := geofileTestServer(t, body, line, http.StatusOK, nil)
		dest := filepath.Join(t.TempDir(), "geoip_IR.dat")
		p, err := prepareGeofileDownload(srv.URL+"/geoip.dat", dest)
		if err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if p.tmpPath == "" {
			t.Fatalf("line %q: empty tmpPath", line)
		}
		p.discard()
	}
}

func TestPrepareGeofileDownloadChecksumFailClosed(t *testing.T) {
	requireGeofileChecksum(t)
	body := []byte("fake-geo-data")
	good := sha256.Sum256(body)
	cases := []struct {
		name   string
		sum    string
		status int
	}{
		{"mismatch", strings.Repeat("0", 64) + "  geoip.dat\n", http.StatusOK},
		{"missing", "", http.StatusNotFound},
		{"badhex", strings.Repeat("z", 64) + "  geoip.dat\n", http.StatusOK},
		{"wrongname", hex.EncodeToString(good[:]) + "  geosite.dat\n", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := geofileTestServer(t, body, tc.sum, tc.status, nil)
			dir := t.TempDir()
			dest := filepath.Join(dir, "geoip.dat")
			if err := os.WriteFile(dest, []byte("old"), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := prepareGeofileDownload(srv.URL+"/geoip.dat", dest); err == nil {
				t.Fatal("expected error")
			}
			data, _ := os.ReadFile(dest)
			if string(data) != "old" {
				t.Fatalf("dest changed: %q", data)
			}
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.Contains(e.Name(), ".tmp-") {
					t.Fatalf("temp file left: %s", e.Name())
				}
			}
		})
	}
}

func TestPrepareGeofileDownloadNotModifiedSkipsChecksum(t *testing.T) {
	requireGeofileChecksum(t)
	var sumHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/geoip.dat", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	})
	mux.HandleFunc("/geoip.dat.sha256sum", func(w http.ResponseWriter, r *http.Request) {
		sumHits.Add(1)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(dest, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	p, err := prepareGeofileDownload(srv.URL+"/geoip.dat", dest)
	if err != nil {
		t.Fatal(err)
	}
	if p.tmpPath != "" || sumHits.Load() != 0 {
		t.Fatalf("tmpPath=%q sumHits=%d", p.tmpPath, sumHits.Load())
	}
}

func TestPrepareGeofileDownloadChecksumPinnedRelease(t *testing.T) {
	requireGeofileChecksum(t)
	body := []byte("pinned-data")
	sum := sha256.Sum256(body)
	var latest atomic.Value
	latest.Store("v1")
	mux := http.NewServeMux()
	mux.HandleFunc("/repo/releases/latest/download/geoip.dat", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("/repo/releases/download/%s/geoip.dat", latest.Load()), http.StatusFound)
	})
	mux.HandleFunc("/repo/releases/download/v1/geoip.dat", func(w http.ResponseWriter, r *http.Request) {
		latest.Store("v2") // a new release lands mid-download
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/repo/releases/download/v1/geoip.dat.sha256sum", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s  geoip.dat\n", hex.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/repo/releases/download/v2/geoip.dat.sha256sum", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s  geoip.dat\n", strings.Repeat("0", 64))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "geoip.dat")
	p, err := prepareGeofileDownload(srv.URL+"/repo/releases/latest/download/geoip.dat", dest)
	if err != nil {
		t.Fatal(err)
	}
	p.discard()
}
