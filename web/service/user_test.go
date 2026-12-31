package service

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/crypto"
	"github.com/xlzd/gotp"
)

// TestUpdateFirstUserRevokesSessions: the CLI password change
// (x-ui setting -password) must revoke every server-side session of
// the user, the same way the web password change does. Otherwise a
// session issued under the old password would keep working until its
// next request hit the password-hash comparison.
func TestUpdateFirstUserRevokesSessions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	us := &UserService{}
	if err := us.UpdateFirstUser("admin", "admin"); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	user, err := us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user: %v", err)
	}

	// A live session issued under the old password.
	row := &model.LoginSession{
		Id:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		UserId:       user.Id,
		Username:     user.Username,
		PasswordHash: user.Password,
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	if err := database.GetDB().Create(row).Error; err != nil {
		t.Fatalf("create session row: %v", err)
	}

	// CLI password change.
	if err := us.UpdateFirstUser("admin", "newpassword"); err != nil {
		t.Fatalf("update first user: %v", err)
	}
	var count int64
	if err := database.GetDB().Model(&model.LoginSession{}).Count(&count).Error; err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if count != 0 {
		t.Fatalf("sessions %d after CLI password change, want 0 (revoked)", count)
	}

	// The new password is the one that works now.
	user, err = us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user after change: %v", err)
	}
	if !crypto.CheckPasswordHash(user.Password, "newpassword") {
		t.Fatal("password was not changed to the new one")
	}
}

// TestUpdateUserDisablesTwoFactor: a web password change disables
// two-factor authentication and clears its token. This reverses the
// M-2 fix from the 2026-11-25 audit (which kept 2FA on); per Uty
// 2026-11-30, 2FA must not be forced to stay enabled.
func TestUpdateUserDisablesTwoFactor(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	us := &UserService{}
	if err := us.UpdateFirstUser("admin", "admin"); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	user, err := us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user: %v", err)
	}

	ss := &SettingService{}
	if err := ss.SetTwoFactorEnable(true); err != nil {
		t.Fatalf("enable 2FA: %v", err)
	}
	if err := ss.SetTwoFactorToken("test-2fa-token"); err != nil {
		t.Fatalf("set 2FA token: %v", err)
	}

	if _, err := us.UpdateUser(user.Id, "admin", "newpassword"); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	enabled, err := ss.GetTwoFactorEnable()
	if err != nil {
		t.Fatalf("read 2FA enable: %v", err)
	}
	if enabled {
		t.Fatal("2FA still enabled after a password change, want it disabled")
	}
	token, err := ss.GetTwoFactorToken()
	if err != nil {
		t.Fatalf("read 2FA token: %v", err)
	}
	if token != "" {
		t.Fatalf("2FA token %q after password change, want it cleared", token)
	}
}

// resetTOTPReplayState clears the in-memory replay protection so tests
// do not leak accepted counters into each other.
func resetTOTPReplayState() {
	totpMu.Lock()
	defer totpMu.Unlock()
	lastTOTPCounter = -1
	lastTOTPToken = ""
}

// TestVerifyTOTPWindows (L-5): codes from the previous, current and
// next 30-second windows are accepted; codes further away, empty codes
// and replays of an accepted code are not.
func TestVerifyTOTPWindows(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	totp := gotp.NewDefaultTOTP(secret)
	now := time.Unix(1_700_000_000, 0)
	counter := now.Unix() / 30

	for _, offset := range []int64{-1, 0, 1} {
		resetTOTPReplayState()
		code := totp.At((counter + offset) * 30)
		if !verifyTOTP(secret, code, now) {
			t.Errorf("code for window %+d rejected, want accepted", offset)
		}
	}
	for _, offset := range []int64{-2, 2} {
		resetTOTPReplayState()
		code := totp.At((counter + offset) * 30)
		if verifyTOTP(secret, code, now) {
			t.Errorf("code for window %+d accepted, want rejected", offset)
		}
	}

	resetTOTPReplayState()
	if verifyTOTP(secret, "", now) {
		t.Error("empty code accepted, want rejected")
	}
	if verifyTOTP("", totp.At(counter*30), now) {
		t.Error("code accepted with empty token, want rejected")
	}

	// Replay: the same code must not succeed twice, but the next
	// window's code still works.
	resetTOTPReplayState()
	code := totp.At(counter * 30)
	if !verifyTOTP(secret, code, now) {
		t.Fatal("first use of current code rejected")
	}
	if verifyTOTP(secret, code, now) {
		t.Error("replayed code accepted, want rejected")
	}
	if !verifyTOTP(secret, totp.At((counter+1)*30), now) {
		t.Error("next window code rejected after replay attempt")
	}

	// Re-enrolling with a different secret must not inherit the old
	// secret's accepted counter.
	const secret2 = "JBSWY3DPEHPK3PXQ"
	if !verifyTOTP(secret2, gotp.NewDefaultTOTP(secret2).At(counter*30), now) {
		t.Error("first code after token change rejected, want accepted")
	}
	resetTOTPReplayState()
}

// TestCheckUserTwoFactorFlow (L-1/L-3/L-5): with 2FA enabled, a wrong
// password and a nonexistent user stay generic failures, while a
// correct password with a missing/wrong/replayed code returns
// ErrTwoFactorRequired; a correct code logs in.
func TestCheckUserTwoFactorFlow(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })
	resetTOTPReplayState()
	t.Cleanup(resetTOTPReplayState)

	us := &UserService{}
	if err := us.UpdateFirstUser("admin", "correct-password"); err != nil {
		t.Fatalf("create first user: %v", err)
	}

	// Without 2FA, the password alone logs in.
	if user, err := us.CheckUser("admin", "correct-password", ""); err != nil || user == nil {
		t.Fatalf("login without 2FA: user=%v err=%v", user, err)
	}

	const secret = "JBSWY3DPEHPK3PXP"
	ss := &SettingService{}
	if err := ss.SetTwoFactorEnable(true); err != nil {
		t.Fatalf("enable 2FA: %v", err)
	}
	if err := ss.SetTwoFactorToken(secret); err != nil {
		t.Fatalf("set 2FA token: %v", err)
	}

	// Wrong password: generic, must not reveal that 2FA is enabled.
	if _, err := us.CheckUser("admin", "wrong-password", ""); err == nil || errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("wrong password err = %v, want generic failure", err)
	}
	// Nonexistent user: generic (and pays the dummy bcrypt, L-1).
	if _, err := us.CheckUser("no-such-user", "correct-password", ""); err == nil || errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("nonexistent user err = %v, want generic failure", err)
	}
	if dummyPasswordHash == "" {
		t.Fatal("dummy bcrypt hash was not computed for nonexistent user")
	}

	// Correct password, missing code: ErrTwoFactorRequired.
	if _, err := us.CheckUser("admin", "correct-password", ""); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("missing code err = %v, want ErrTwoFactorRequired", err)
	}

	totp := gotp.NewDefaultTOTP(secret)
	counter := time.Now().Unix() / 30
	valid := map[string]bool{
		totp.At((counter - 1) * 30): true,
		totp.At(counter * 30):       true,
		totp.At((counter + 1) * 30): true,
	}
	wrongCode := "000000"
	for valid[wrongCode] {
		wrongCode = "111111"
	}
	if _, err := us.CheckUser("admin", "correct-password", wrongCode); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("wrong code err = %v, want ErrTwoFactorRequired", err)
	}

	// Correct code logs in; replaying it does not.
	code := totp.Now()
	if user, err := us.CheckUser("admin", "correct-password", code); err != nil || user == nil {
		t.Fatalf("login with 2FA code: user=%v err=%v", user, err)
	}
	if _, err := us.CheckUser("admin", "correct-password", code); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("replayed code err = %v, want ErrTwoFactorRequired", err)
	}
}

// TestUpdateUserPasswordFailureKeepsTwoFactor (L-6): when the password
// update itself fails, 2FA must still be enabled with its token intact.
// Previously 2FA was disabled first, so this failure silently turned
// 2FA off.
func TestUpdateUserPasswordFailureKeepsTwoFactor(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	us := &UserService{}
	if err := us.UpdateFirstUser("admin", "admin"); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	user, err := us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user: %v", err)
	}
	ss := &SettingService{}
	if err := ss.SetTwoFactorEnable(true); err != nil {
		t.Fatalf("enable 2FA: %v", err)
	}
	if err := ss.SetTwoFactorToken("test-2fa-token"); err != nil {
		t.Fatalf("set 2FA token: %v", err)
	}

	// Force the password UPDATE to fail.
	if err := database.GetDB().Exec(
		"CREATE TRIGGER fail_users_update BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'forced failure'); END",
	).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if _, err := us.UpdateUser(user.Id, "admin", "newpassword"); err == nil {
		t.Fatal("UpdateUser succeeded despite forced DB failure")
	}
	enabled, err := ss.GetTwoFactorEnable()
	if err != nil {
		t.Fatalf("read 2FA enable: %v", err)
	}
	if !enabled {
		t.Fatal("2FA disabled after failed password change, want it still enabled")
	}
	token, err := ss.GetTwoFactorToken()
	if err != nil {
		t.Fatalf("read 2FA token: %v", err)
	}
	if token != "test-2fa-token" {
		t.Fatalf("2FA token %q after failed password change, want it intact", token)
	}
}

// TestUpdateUserTwoFactorSetterFailureReported (L-6): when disabling
// 2FA fails after the password has changed, the error is reported
// instead of silently ignored.
func TestUpdateUserTwoFactorSetterFailureReported(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	us := &UserService{}
	if err := us.UpdateFirstUser("admin", "admin"); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	user, err := us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user: %v", err)
	}
	ss := &SettingService{}
	if err := ss.SetTwoFactorEnable(true); err != nil {
		t.Fatalf("enable 2FA: %v", err)
	}
	if err := ss.SetTwoFactorToken("test-2fa-token"); err != nil {
		t.Fatalf("set 2FA token: %v", err)
	}

	// Force the 2FA setter's UPDATE to fail. The row already exists
	// from the setup above, so the setter UPDATEs. The trigger is
	// scoped to the twoFactorEnable key so RotateSecret (which runs
	// after, on the "secret" key) still succeeds: an error from
	// UpdateUser can then only come from the setter being checked,
	// not from a later step failing too.
	if err := database.GetDB().Exec(
		"CREATE TRIGGER fail_settings_update BEFORE UPDATE ON settings WHEN OLD.key = 'twoFactorEnable' BEGIN SELECT RAISE(ABORT, 'forced failure'); END",
	).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if _, err := us.UpdateUser(user.Id, "admin", "newpassword"); err == nil {
		t.Fatal("UpdateUser succeeded despite failing 2FA setter, want the error reported")
	}
	// The password change itself went through before the setter ran.
	updated, err := us.GetFirstUser()
	if err != nil {
		t.Fatalf("read first user after change: %v", err)
	}
	if !crypto.CheckPasswordHash(updated.Password, "newpassword") {
		t.Fatal("password was not changed")
	}
}

// MustChangePassword: only the admin account still on the default
// "admin" password is restricted. A random-password fresh install
// and a non-admin account with password "admin" are not.
func TestMustChangePassword(t *testing.T) {
	adminHash, err := crypto.HashPasswordAsBcrypt("admin")
	if err != nil {
		t.Fatal(err)
	}
	otherHash, err := crypto.HashPasswordAsBcrypt("not-admin")
	if err != nil {
		t.Fatal(err)
	}
	svc := &UserService{}
	cases := []struct {
		name string
		user *model.User
		want bool
	}{
		{"admin/admin", &model.User{Username: "admin", Password: adminHash}, true},
		{"admin with changed password", &model.User{Username: "admin", Password: otherHash}, false},
		{"non-admin with password admin", &model.User{Username: "operator", Password: adminHash}, false},
		{"nil user", nil, false},
		{"empty hash", &model.User{Username: "admin"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := svc.MustChangePassword(tc.user); got != tc.want {
				t.Fatalf("MustChangePassword = %v, want %v", got, tc.want)
			}
			// Second call exercises the hash cache.
			if got := svc.MustChangePassword(tc.user); got != tc.want {
				t.Fatalf("MustChangePassword (cached) = %v, want %v", got, tc.want)
			}
		})
	}
}
