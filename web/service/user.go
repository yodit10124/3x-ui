package service

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/crypto"
	ldaputil "github.com/mhsanaei/3x-ui/v2/util/ldap"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/xlzd/gotp"
	"gorm.io/gorm"
)

// UserService provides business logic for user management and authentication.
// It handles user creation, login, password management, and 2FA operations.
type UserService struct {
	settingService SettingService
}

// defaultAdminPasswordChecks caches, per stored password hash,
// whether that hash is the well-known default password "admin".
// Middleware checks this on every request for the admin account;
// without the cache each check would pay a full bcrypt comparison.
// A password change always produces a new hash (new salt), so a
// stale entry can never keep a changed password restricted.
var defaultAdminPasswordChecks sync.Map // map[string]bool

// MustChangePassword reports whether user is still on the default
// admin/admin credentials (an old database upgraded without the
// password ever being changed; fresh installs get a random
// password and never match). Only the admin username is affected:
// a differently-named account whose password happens to be "admin"
// chose it deliberately. While true, the panel restricts the
// session to the settings page and the password-change endpoints
// (see controller.checkLogin) instead of merely logging a warning.
func (s *UserService) MustChangePassword(user *model.User) bool {
	if user == nil || user.Username != "admin" || user.Password == "" {
		return false
	}
	if cached, ok := defaultAdminPasswordChecks.Load(user.Password); ok {
		result, _ := cached.(bool)
		return result
	}
	result := crypto.CheckPasswordHash(user.Password, "admin")
	defaultAdminPasswordChecks.Store(user.Password, result)
	return result
}

// GetFirstUser retrieves the first user from the database.
// This is typically used for initial setup or when there's only one admin user.
func (s *UserService) GetFirstUser() (*model.User, error) {
	db := database.GetDB()

	user := &model.User{}
	err := db.Model(model.User{}).
		First(user).
		Error
	if err != nil {
		return nil, err
	}
	return user, nil
}

// ErrTwoFactorRequired is returned by CheckUser when the username and
// password are correct but two-factor authentication is enabled and the
// supplied code is missing or wrong (L-3, 2026-12-15 audit). It is only
// ever returned after the password has been verified, so revealing it to
// the caller does not leak whether 2FA is enabled to anyone who does not
// already know the password. The login handler turns it into a
// "two-factor code required" response so the login page can show the
// code field; every other credential failure stays generic.
var ErrTwoFactorRequired = errors.New("two-factor code required")

// dummyPasswordHash is a bcrypt hash of a throwaway password, computed
// once at the same cost as real password hashes. CheckUser compares the
// supplied password against it when the username does not exist, so the
// response time does not reveal whether the username exists (L-1,
// 2026-12-15 audit: previously a nonexistent user returned immediately
// while an existing one paid a bcrypt comparison).
var (
	dummyPasswordHashOnce sync.Once
	dummyPasswordHash     string
)

func checkDummyPassword(password string) {
	dummyPasswordHashOnce.Do(func() {
		hash, err := crypto.HashPasswordAsBcrypt("dummy-password-for-timing-equalization")
		if err == nil {
			dummyPasswordHash = hash
		}
	})
	if dummyPasswordHash != "" {
		_ = crypto.CheckPasswordHash(dummyPasswordHash, password)
	}
}

func (s *UserService) CheckUser(username string, password string, twoFactorCode string) (*model.User, error) {
	db := database.GetDB()

	user := &model.User{}

	err := db.Model(model.User{}).
		Where("username = ?", username).
		First(user).
		Error
	if err == gorm.ErrRecordNotFound {
		// L-1: pay the same bcrypt cost as a wrong-password attempt
		// against an existing user before answering.
		checkDummyPassword(password)
		return nil, errors.New("invalid credentials")
	} else if err != nil {
		logger.Warning("check user err:", err)
		return nil, err
	}

	if !crypto.CheckPasswordHash(user.Password, password) {
		ldapEnabled, _ := s.settingService.GetLdapEnable()
		if !ldapEnabled {
			return nil, errors.New("invalid credentials")
		}

		host, _ := s.settingService.GetLdapHost()
		port, _ := s.settingService.GetLdapPort()
		useTLS, _ := s.settingService.GetLdapUseTLS()
		bindDN, _ := s.settingService.GetLdapBindDN()
		ldapPass, _ := s.settingService.GetLdapPassword()
		baseDN, _ := s.settingService.GetLdapBaseDN()
		userFilter, _ := s.settingService.GetLdapUserFilter()
		userAttr, _ := s.settingService.GetLdapUserAttr()

		cfg := ldaputil.Config{
			Host:       host,
			Port:       port,
			UseTLS:     useTLS,
			BindDN:     bindDN,
			Password:   ldapPass,
			BaseDN:     baseDN,
			UserFilter: userFilter,
			UserAttr:   userAttr,
		}
		ok, err := ldaputil.AuthenticateUser(cfg, username, password)
		if err != nil || !ok {
			return nil, errors.New("invalid credentials")
		}
	}

	twoFactorEnable, err := s.settingService.GetTwoFactorEnable()
	if err != nil {
		logger.Warning("check two factor err:", err)
		return nil, err
	}

	if twoFactorEnable {
		twoFactorToken, err := s.settingService.GetTwoFactorToken()

		if err != nil {
			logger.Warning("check two factor token err:", err)
			return nil, err
		}

		if !verifyTOTP(twoFactorToken, twoFactorCode, time.Now()) {
			// The password was correct, so it is safe (and necessary
			// for the login page) to say a 2FA code is needed (L-3).
			return nil, ErrTwoFactorRequired
		}
	}

	return user, nil
}

// Replay protection for TOTP codes (L-5, 2026-12-15 audit): the counter
// of the most recently accepted code is remembered in memory (the panel
// has a single admin, so one slot is enough) and a code for that counter
// or an earlier one is never accepted twice. The token is remembered
// alongside so re-enrolling 2FA with a fresh secret does not inherit the
// old secret's counter and lock the admin out of the first login.
var (
	totpMu          sync.Mutex
	lastTOTPCounter int64 = -1
	lastTOTPToken   string
)

// verifyTOTP checks a TOTP code against the previous, current and next
// 30-second windows (L-5: the old check accepted only the exact current
// window, so a small clock skew or a code typed across a window boundary
// failed), comparing in constant time and refusing replays of an
// already-accepted code.
func verifyTOTP(token string, code string, now time.Time) bool {
	if code == "" || token == "" {
		return false
	}
	totp := gotp.NewDefaultTOTP(token)
	counter := now.Unix() / 30
	matched := int64(-1)
	for _, c := range []int64{counter - 1, counter, counter + 1} {
		// gotp's At takes a Unix timestamp and derives the counter as
		// timestamp/30, so At(c*30) is the code for counter c. All
		// three windows are always compared so the timing does not
		// reveal which window matched.
		expected := totp.At(c * 30)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			matched = c
		}
	}
	if matched < 0 {
		return false
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	if token != lastTOTPToken {
		lastTOTPToken = token
		lastTOTPCounter = -1
	}
	if matched <= lastTOTPCounter {
		return false
	}
	lastTOTPCounter = matched
	return true
}

// UpdateUser updates the username and password of a user and returns the
// bcrypt hash it stored, so the caller can refresh the current session
// with the exact hash GetLoginUser compares against. A freshly computed
// hash of the same password has a different salt and would fail that
// string comparison, logging the user out right after the change.
func (s *UserService) UpdateUser(id int, username string, password string) (string, error) {
	if username == "" {
		return "", errors.New("username can not be empty")
	}
	if password == "" {
		return "", errors.New("password can not be empty")
	}
	db := database.GetDB()
	hashedPassword, err := crypto.HashPasswordAsBcrypt(password)

	if err != nil {
		return "", err
	}

	twoFactorEnable, err := s.settingService.GetTwoFactorEnable()
	if err != nil {
		return "", err
	}

	if err := db.Model(model.User{}).
		Where("id = ?", id).
		Updates(map[string]any{"username": username, "password": hashedPassword}).
		Error; err != nil {
		return "", err
	}

	// 2026-11-30, per Uty: do NOT force 2FA to stay enabled. A web
	// password change disables two-factor authentication and clears
	// its token (upstream behaviour; reverses the M-2 fix from the
	// 2026-11-25 audit, which kept 2FA on across password changes).
	//
	// L-6 (2026-12-15 audit): this runs only after the password update
	// above has succeeded. Previously 2FA was disabled first and the
	// setter errors were ignored, so a failed password update left
	// 2FA silently off with its token cleared. Setter failures are
	// now reported: the password has changed at this point, and the
	// admin must know 2FA may still be enabled.
	if twoFactorEnable {
		if err := s.settingService.SetTwoFactorEnable(false); err != nil {
			return "", err
		}
		if err := s.settingService.SetTwoFactorToken(""); err != nil {
			return "", err
		}
	}
	// M1: rotate the cookie-signing secret so old session cookies stop
	// validating after the next restart (session revalidation in
	// web/session/session.go invalidates them immediately).
	if err := s.settingService.RotateSecret(); err != nil {
		return "", err
	}
	return hashedPassword, nil
}

func (s *UserService) UpdateFirstUser(username string, password string) error {
	if username == "" {
		return errors.New("username can not be empty")
	} else if password == "" {
		return errors.New("password can not be empty")
	}
	hashedPassword, er := crypto.HashPasswordAsBcrypt(password)

	if er != nil {
		return er
	}

	db := database.GetDB()
	user := &model.User{}
	err := db.Model(model.User{}).First(user).Error
	if database.IsNotFound(err) {
		user.Username = username
		user.Password = hashedPassword
		return db.Model(model.User{}).Create(user).Error
	} else if err != nil {
		return err
	}
	user.Username = username
	user.Password = hashedPassword
	if err := db.Save(user).Error; err != nil {
		return err
	}
	// The password just changed (this is the CLI `x-ui setting
	// -password` path): revoke every server-side session of the user
	// so sessions issued under the old password stop working at once,
	// instead of relying on the password-hash comparison to reject
	// them on their next request. The web password-change path revokes
	// the same way (see the setting controller's updateUser). Live
	// WebSockets of the revoked sessions are closed by the hub
	// sweeper within one sweep interval.
	if err := session.RevokeAllSessions(user.Id); err != nil {
		logger.Warning("user: failed to revoke sessions after CLI password change:", err)
	}
	return s.settingService.RotateSecret()
}
