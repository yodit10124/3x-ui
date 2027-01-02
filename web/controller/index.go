package controller

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/mhsanaei/3x-ui/v2/web/websocket"

	"github.com/gin-gonic/gin"
)

// LoginForm represents the login request structure.
type LoginForm struct {
	Username      string `json:"username" form:"username"`
	Password      string `json:"password" form:"password"`
	TwoFactorCode string `json:"twoFactorCode" form:"twoFactorCode"`
}

// IndexController handles the main index and login-related routes.
type IndexController struct {
	BaseController

	userService service.UserService
}

// NewIndexController creates a new IndexController and initializes its routes.
func NewIndexController(g *gin.RouterGroup) *IndexController {
	a := &IndexController{}
	a.initRouter(g)
	return a
}

// initRouter sets up the routes for index, login, logout, and two-factor authentication.
func (a *IndexController) initRouter(g *gin.RouterGroup) {
	g.GET("/", a.index)
	// L-3: logout is POST-only and covered by the CSRF middleware
	// (a GET /logout could be triggered by a cross-site top-level
	// navigation and log the admin out). GET /logout no longer exists.
	g.POST("/logout", a.logout)

	g.POST("/login", a.login)
	// L-3 (2026-12-15 audit): there is deliberately no
	// /getTwoFactorEnable endpoint anymore. It let anyone who could
	// reach the login page learn whether 2FA is enabled. The login
	// handler now reports "two-factor code required" only after the
	// password has been verified (see service.ErrTwoFactorRequired),
	// and the login page shows the code field in response to that.
}

// index handles the root route, redirecting logged-in users to the panel or showing the login page.
func (a *IndexController) index(c *gin.Context) {
	if session.IsLogin(c) {
		c.Redirect(http.StatusTemporaryRedirect, "panel/")
		return
	}
	html(c, "login.html", "pages.login.title", nil)
}

// H2: login rate limiting. After 5 failed attempts from one IP, further
// login attempts from that IP are rejected for 15 minutes. State is kept in
// memory (it resets on panel restart, which is acceptable for a brute-force
// throttle); the default admin/admin credentials are NOT changed here -
// operators must change them after first login (see the warning logged on
// a successful login with the default credentials).
const (
	maxLoginFailures  = 5
	loginLockDuration = 15 * time.Minute
)

type loginAttempt struct {
	failures int
	// inFlight counts attempts currently being verified. Reserving a
	// slot before the (slow) password check closes the concurrency
	// bypass where a parallel batch all passed the lock check before
	// any failure was recorded.
	inFlight    int
	lockedUntil time.Time
	// lastSeen is the last failed attempt from this IP; failure counts
	// older than loginLockDuration are discarded so stale entries do not
	// accumulate forever.
	lastSeen time.Time
}

var (
	loginAttemptsMu sync.Mutex
	loginAttempts   = map[string]*loginAttempt{}
	// lastLoginAttemptsCleanup throttles cleanupLoginAttempts (L-4,
	// 2026-12-15 audit).
	lastLoginAttemptsCleanup time.Time
)

// loginAttemptsCleanupInterval bounds how often the attempts map is
// swept. Entries only need to disappear eventually (they are inert once
// expired: isLoginLocked checks the lock expiry and recordLoginFailure
// resets a stale failure count), so sweeping on every attempt just
// turned a distributed failure flood into an O(n) scan per request.
const loginAttemptsCleanupInterval = time.Minute

// cleanupLoginAttempts drops expired entries, at most once per
// loginAttemptsCleanupInterval. Callers must hold loginAttemptsMu.
// Without this, random keys (previously: random X-Forwarded-For
// values; now: random source IPs) would grow the map without bound
// for the lifetime of the process.
func cleanupLoginAttempts(now time.Time) {
	if now.Sub(lastLoginAttemptsCleanup) < loginAttemptsCleanupInterval {
		return
	}
	lastLoginAttemptsCleanup = now
	for ip, a := range loginAttempts {
		if !a.lockedUntil.IsZero() && now.Before(a.lockedUntil) {
			continue
		}
		if !a.lastSeen.IsZero() && now.Sub(a.lastSeen) < loginLockDuration {
			continue
		}
		delete(loginAttempts, ip)
	}
}

func isLoginLocked(ip string) bool {
	loginAttemptsMu.Lock()
	defer loginAttemptsMu.Unlock()
	cleanupLoginAttempts(time.Now())
	if a, ok := loginAttempts[ip]; ok && time.Now().Before(a.lockedUntil) {
		return true
	}
	return false
}

func recordLoginFailure(ip string) {
	loginAttemptsMu.Lock()
	defer loginAttemptsMu.Unlock()
	cleanupLoginAttempts(time.Now())
	a, ok := loginAttempts[ip]
	if !ok {
		a = &loginAttempt{}
		loginAttempts[ip] = a
	}
	// A failure count whose window has fully expired starts over.
	// This used to be guaranteed by cleanupLoginAttempts deleting the
	// entry first, but cleanup is throttled now (L-4), so the expiry
	// is enforced per entry here instead.
	now := time.Now()
	if !a.lastSeen.IsZero() && now.Sub(a.lastSeen) >= loginLockDuration && !now.Before(a.lockedUntil) {
		a.failures = 0
		a.lockedUntil = time.Time{}
	}
	a.failures++
	a.lastSeen = time.Now()
	if a.failures >= maxLoginFailures {
		a.lockedUntil = time.Now().Add(loginLockDuration)
		a.failures = 0
	}
}

// beginLoginAttempt reserves a verification slot for ip. It returns
// false when the IP is locked out or failures+in-flight already reach
// the limit, so concurrent attempts cannot exceed the throttle.
func beginLoginAttempt(ip string) bool {
	loginAttemptsMu.Lock()
	defer loginAttemptsMu.Unlock()
	now := time.Now()
	cleanupLoginAttempts(now)
	a, ok := loginAttempts[ip]
	if !ok {
		a = &loginAttempt{}
		loginAttempts[ip] = a
	}
	if now.Before(a.lockedUntil) {
		return false
	}
	if !a.lastSeen.IsZero() && now.Sub(a.lastSeen) >= loginLockDuration {
		a.failures = 0
		a.lockedUntil = time.Time{}
	}
	if a.failures+a.inFlight >= maxLoginFailures {
		return false
	}
	a.inFlight++
	return true
}

func endLoginAttempt(ip string) {
	loginAttemptsMu.Lock()
	defer loginAttemptsMu.Unlock()
	if a, ok := loginAttempts[ip]; ok && a.inFlight > 0 {
		a.inFlight--
	}
}

func resetLoginFailures(ip string) {
	loginAttemptsMu.Lock()
	defer loginAttemptsMu.Unlock()
	delete(loginAttempts, ip)
}

// sanitizeLogUsername makes a submitted username safe to write to the
// log (L-19, 2026-12-15 audit): control characters (above all CR/LF,
// which would let an unauthenticated attacker forge whole log lines,
// e.g. a fake "logged in successfully" record) are stripped, and the
// result is truncated so a huge username cannot bloat the log file.
// HTML-escaping, which was used here before, does neither.
func sanitizeLogUsername(username string) string {
	const maxLogUsernameBytes = 128
	var b strings.Builder
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	s := b.String()
	if len(s) > maxLogUsernameBytes {
		s = s[:maxLogUsernameBytes]
		// Do not leave a split multi-byte rune at the cut.
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// login handles user authentication and session creation.
func (a *IndexController) login(c *gin.Context) {
	var form LoginForm

	if err := c.ShouldBind(&form); err != nil {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.invalidFormData"))
		return
	}
	if form.Username == "" {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.emptyUsername"))
		return
	}
	if form.Password == "" {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.emptyPassword"))
		return
	}

	// H2: reject logins from a locked-out IP before checking
	// credentials, reserving the slot so parallel attempts count
	// against the limit while verification is in flight.
	if !beginLoginAttempt(getRemoteIp(c)) {
		pureJsonMsg(c, http.StatusTooManyRequests, false, "Too many failed login attempts. Please try again later.")
		return
	}
	defer endLoginAttempt(getRemoteIp(c))

	user, err := a.userService.CheckUser(form.Username, form.Password, form.TwoFactorCode)
	safeUser := sanitizeLogUsername(form.Username)

	if user == nil {
		// H5: never log or forward the submitted password, not even escaped.
		logger.Warningf("failed login attempt for username: \"%s\", IP: \"%s\"", safeUser, getRemoteIp(c))
		// Every failure counts toward the lockout, including a
		// correct password with a missing/wrong 2FA code: otherwise
		// a stolen password could brute-force the 6-digit code
		// without limit.
		recordLoginFailure(getRemoteIp(c))

		if errors.Is(err, service.ErrTwoFactorRequired) {
			// L-3: the password was correct, so telling the login
			// page to ask for a 2FA code leaks nothing to anyone
			// who does not already know the password. This replaces
			// the old unauthenticated /getTwoFactorEnable probe.
			c.JSON(http.StatusOK, entity.Msg{
				Success: false,
				Msg:     "Two-factor authentication code required.",
				Obj:     gin.H{"twoFactorRequired": true},
			})
			return
		}

		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "pages.login.toasts.wrongUsernameOrPassword"))
		return
	}

	resetLoginFailures(getRemoteIp(c))
	logger.Infof("%s logged in successfully, Ip Address: %s\n", safeUser, getRemoteIp(c))
	// H2: while the well-known default credentials are still in
	// use the session is restricted to the password-change flow
	// (checkLogin/checkAPIAuth); tell the login page so it lands
	// on Settings directly.
	mustChange := a.userService.MustChangePassword(user)
	if mustChange {
		logger.Warning("SECURITY: the panel is still using the default admin/admin credentials - change them immediately in Settings")
	}

	if err := session.SetLoginUser(c, user); err != nil {
		logger.Warning("Unable to save session:", err)
		pureJsonMsg(c, http.StatusInternalServerError, false, "Unable to create login session.")
		return
	}

	logger.Infof("%s logged in successfully", safeUser)
	jsonMsgObj(c, I18nWeb(c, "pages.login.toasts.successLogin"),
		gin.H{"mustChangePassword": mustChange}, nil)
}

// logout handles user logout by clearing the session and redirecting to the login page.
func (a *IndexController) logout(c *gin.Context) {
	user := session.GetLoginUser(c)
	sessionID := session.GetSessionID(c)
	if user != nil {
		logger.Infof("%s logged out successfully", sanitizeLogUsername(user.Username))
	}
	if err := session.ClearSession(c); err != nil {
		logger.Warning("Unable to clear session on logout:", err)
	}
	// The HTTP cookie is dead, but an already-established WebSocket
	// would otherwise keep receiving panel pushes. Close this
	// session's connections now; other sessions of the same user are
	// untouched. (The hub is reached through the global server the
	// same way the broadcast notifier reaches it.)
	if sessionID != "" {
		if hub := websocket.GetHub(); hub != nil {
			hub.CloseSessionClients(sessionID)
		}
	}
	// 303: logout arrives as POST but the base path only serves GET;
	// 307 would preserve POST and 405 on the follow-up request.
	c.Redirect(http.StatusSeeOther, c.GetString("base_path"))
}
