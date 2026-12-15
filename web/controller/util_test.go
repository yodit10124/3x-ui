package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

// TestGetRemoteIp covers H-1: forwarding headers must be ignored unless
// the direct peer is a trusted reverse proxy (XUI_TRUSTED_PROXIES).
func TestGetRemoteIp(t *testing.T) {
	gin.SetMode(gin.TestMode)

	makeCtx := func(remoteAddr string, headers map[string]string) *gin.Context {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remoteAddr
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = req
		return c
	}

	tests := []struct {
		name       string
		trustedEnv string
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{
			name:       "direct access ignores X-Forwarded-For",
			trustedEnv: "",
			remoteAddr: "203.0.113.10:12345",
			headers:    map[string]string{"X-Forwarded-For": "9.9.9.9"},
			want:       "203.0.113.10",
		},
		{
			name:       "direct access ignores X-Real-IP",
			trustedEnv: "",
			remoteAddr: "203.0.113.10:12345",
			headers:    map[string]string{"X-Real-IP": "9.9.9.9"},
			want:       "203.0.113.10",
		},
		{
			name:       "direct access returns RemoteAddr without headers",
			trustedEnv: "",
			remoteAddr: "203.0.113.10:12345",
			want:       "203.0.113.10",
		},
		{
			name:       "trusted proxy honours X-Forwarded-For",
			trustedEnv: "127.0.0.1",
			remoteAddr: "127.0.0.1:54321",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.7"},
			want:       "198.51.100.7",
		},
		{
			name:       "trusted proxy honours X-Real-IP without XFF",
			trustedEnv: "127.0.0.1",
			remoteAddr: "127.0.0.1:54321",
			headers:    map[string]string{"X-Real-IP": "198.51.100.7"},
			want:       "198.51.100.7",
		},
		{
			name:       "trusted proxy chain returns first untrusted entry from the right",
			trustedEnv: "127.0.0.1, 10.0.0.0/8",
			remoteAddr: "127.0.0.1:54321",
			headers:    map[string]string{"X-Forwarded-For": "198.51.100.7, 10.0.0.5"},
			want:       "198.51.100.7",
		},
		{
			name:       "trusted proxy chain all trusted returns leftmost client",
			trustedEnv: "127.0.0.1, 10.0.0.0/8",
			remoteAddr: "127.0.0.1:54321",
			headers:    map[string]string{"X-Forwarded-For": "10.0.0.9, 10.0.0.5"},
			want:       "10.0.0.9",
		},
		{
			name:       "untrusted peer in CIDR range is not trusted",
			trustedEnv: "10.0.0.0/8",
			remoteAddr: "192.0.2.1:12345",
			headers:    map[string]string{"X-Forwarded-For": "9.9.9.9"},
			want:       "192.0.2.1",
		},
		{
			name:       "unparseable RemoteAddr returns unknown",
			trustedEnv: "",
			remoteAddr: "not-an-ip",
			want:       "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XUI_TRUSTED_PROXIES", tt.trustedEnv)
			if got := getRemoteIp(makeCtx(tt.remoteAddr, tt.headers)); got != tt.want {
				t.Errorf("getRemoteIp() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestSanitizeLogUsername (L-19): control characters that could forge
// log lines are stripped and the result is truncated.
func TestSanitizeLogUsername(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "admin", "admin"},
		{"newline injection", "admin\n2026/01/01 00:00:00 INFO - admin logged in successfully", "admin2026/01/01 00:00:00 INFO - admin logged in successfully"},
		{"crlf and tab", "a\r\nb\tc", "abc"},
		{"nul and del", "a\x00b\x7fc", "abc"},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		if got := sanitizeLogUsername(tc.in); got != tc.want {
			t.Errorf("%s: sanitizeLogUsername(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
	long := sanitizeLogUsername(strings.Repeat("a", 500))
	if len(long) != 128 {
		t.Errorf("long username truncated to %d bytes, want 128", len(long))
	}
	// Truncation must not split a multi-byte rune.
	multi := sanitizeLogUsername(strings.Repeat("界", 100))
	if !utf8.ValidString(multi) || len(multi) > 128 {
		t.Errorf("multi-byte truncation produced %q (%d bytes)", multi, len(multi))
	}
}

// TestCleanupLoginAttemptsThrottled (L-4): the attempts map is swept
// at most once per interval, not on every attempt.
func TestCleanupLoginAttemptsThrottled(t *testing.T) {
	loginAttemptsMu.Lock()
	savedAttempts := loginAttempts
	savedCleanup := lastLoginAttemptsCleanup
	loginAttempts = map[string]*loginAttempt{}
	lastLoginAttemptsCleanup = time.Time{}
	loginAttemptsMu.Unlock()
	t.Cleanup(func() {
		loginAttemptsMu.Lock()
		loginAttempts = savedAttempts
		lastLoginAttemptsCleanup = savedCleanup
		loginAttemptsMu.Unlock()
	})

	now := time.Now()
	expired := &loginAttempt{failures: 1, lastSeen: now.Add(-time.Hour)}

	loginAttemptsMu.Lock()
	loginAttempts["192.0.2.1"] = expired
	cleanupLoginAttempts(now)
	_, sweptFirst := loginAttempts["192.0.2.1"]
	// A second expired entry inside the throttle interval survives.
	loginAttempts["192.0.2.2"] = expired
	cleanupLoginAttempts(now.Add(10 * time.Second))
	_, survived := loginAttempts["192.0.2.2"]
	// After the interval the sweep runs again.
	cleanupLoginAttempts(now.Add(loginAttemptsCleanupInterval + time.Second))
	_, sweptLater := loginAttempts["192.0.2.2"]
	loginAttemptsMu.Unlock()

	if sweptFirst {
		t.Error("expired entry not swept on first cleanup")
	}
	if !survived {
		t.Error("entry swept inside the throttle interval, want cleanup throttled")
	}
	if sweptLater {
		t.Error("expired entry not swept after the throttle interval")
	}
}

// TestRecordLoginFailureStaleCountResets (L-4): a failure count older
// than the lockout window starts over even though cleanup is throttled,
// and fresh failures still lock at the threshold.
func TestRecordLoginFailureStaleCountResets(t *testing.T) {
	loginAttemptsMu.Lock()
	savedAttempts := loginAttempts
	savedCleanup := lastLoginAttemptsCleanup
	loginAttempts = map[string]*loginAttempt{
		"192.0.2.1": {failures: maxLoginFailures - 1, lastSeen: time.Now().Add(-loginLockDuration - time.Minute)},
	}
	// Keep cleanup from removing the stale entry first: the reset must
	// come from recordLoginFailure itself.
	lastLoginAttemptsCleanup = time.Now()
	loginAttemptsMu.Unlock()
	t.Cleanup(func() {
		loginAttemptsMu.Lock()
		loginAttempts = savedAttempts
		lastLoginAttemptsCleanup = savedCleanup
		loginAttemptsMu.Unlock()
	})

	recordLoginFailure("192.0.2.1")
	if isLoginLocked("192.0.2.1") {
		t.Fatal("stale failure count locked the IP, want it reset")
	}
	loginAttemptsMu.Lock()
	failures := loginAttempts["192.0.2.1"].failures
	loginAttemptsMu.Unlock()
	if failures != 1 {
		t.Fatalf("failures = %d after stale reset, want 1", failures)
	}

	for i := 0; i < maxLoginFailures-1; i++ {
		recordLoginFailure("192.0.2.1")
	}
	if !isLoginLocked("192.0.2.1") {
		t.Fatal("IP not locked after reaching the failure threshold")
	}
}

// TestLoginTwoFactorRequiredFlow (L-3): /getTwoFactorEnable no longer
// exists; a wrong password gets the generic failure with no hint that
// 2FA is enabled, while a correct password without a code gets the
// twoFactorRequired signal the login page uses to show the code field.
func TestLoginTwoFactorRequiredFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XUI_LOG_FOLDER", t.TempDir())
	logger.InitLogger(logging.ERROR)

	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	us := &service.UserService{}
	if err := us.UpdateFirstUser("admin", "correct-password"); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	ss := &service.SettingService{}
	if err := ss.SetTwoFactorEnable(true); err != nil {
		t.Fatalf("enable 2FA: %v", err)
	}
	if err := ss.SetTwoFactorToken("JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("set 2FA token: %v", err)
	}

	// Isolate the rate-limit state from other tests.
	loginAttemptsMu.Lock()
	savedAttempts := loginAttempts
	loginAttempts = map[string]*loginAttempt{}
	loginAttemptsMu.Unlock()
	t.Cleanup(func() {
		loginAttemptsMu.Lock()
		loginAttempts = savedAttempts
		loginAttemptsMu.Unlock()
	})

	r := gin.New()
	NewIndexController(r.Group("/"))

	post := func(path, body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "192.0.2.10:12345"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var resp map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp
	}

	// The unauthenticated 2FA probe is gone.
	if code, _ := post("/getTwoFactorEnable", `{}`); code != http.StatusNotFound {
		t.Fatalf("POST /getTwoFactorEnable = %d, want 404", code)
	}

	// Wrong password: generic failure, no twoFactorRequired hint.
	code, resp := post("/login", `{"username":"admin","password":"wrong-password"}`)
	if code != http.StatusOK || resp["success"] != false {
		t.Fatalf("wrong password: code=%d resp=%v", code, resp)
	}
	if obj, ok := resp["obj"].(map[string]any); ok && obj["twoFactorRequired"] == true {
		t.Fatal("wrong password leaked twoFactorRequired")
	}

	// Correct password, no code: twoFactorRequired signal.
	code, resp = post("/login", `{"username":"admin","password":"correct-password"}`)
	if code != http.StatusOK || resp["success"] != false {
		t.Fatalf("missing code: code=%d resp=%v", code, resp)
	}
	obj, ok := resp["obj"].(map[string]any)
	if !ok || obj["twoFactorRequired"] != true {
		t.Fatalf("missing code resp obj = %v, want twoFactorRequired=true", resp["obj"])
	}
}
