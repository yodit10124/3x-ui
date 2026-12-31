// Package database provides database initialization, migration, and management utilities
// for the 3x-ui panel using GORM with SQLite.
package database

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/crypto"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var db *gorm.DB

const (
	defaultUsername = "admin"
	// defaultPasswordLength is the length of the random admin password
	// generated on first start with an empty database.
	defaultPasswordLength = 16
)

func initModels() error {
	models := []any{
		&model.User{},
		&model.LoginSession{},
		&model.Inbound{},
		&model.OutboundTraffics{},
		&model.Setting{},
		&model.InboundClientIps{},
		&xray.ClientTraffic{},
		&model.HistoryOfSeeders{},
		&model.CustomGeoResource{},
	}
	for _, model := range models {
		if err := db.AutoMigrate(model); err != nil {
			log.Printf("Error auto migrating model: %v", err)
			return err
		}
	}
	return nil
}

// initUser creates an admin user if the users table is empty. A fresh
// database started directly — bypassing the install script, which sets
// its own random credentials afterwards via UpdateFirstUser — gets a
// random password instead of the well-known admin/admin: the password is
// printed once in the startup log so the operator can log in and change
// it. Existing databases are untouched.
func initUser() error {
	empty, err := isTableEmpty("users")
	if err != nil {
		log.Printf("Error checking if users table is empty: %v", err)
		return err
	}
	if empty {
		password := random.Seq(defaultPasswordLength)
		hashedPassword, err := crypto.HashPasswordAsBcrypt(password)

		if err != nil {
			log.Printf("Error hashing default password: %v", err)
			return err
		}

		user := &model.User{
			Username: defaultUsername,
			Password: hashedPassword,
		}
		if err := db.Create(user).Error; err != nil {
			return err
		}
		log.Printf("============================================================")
		log.Printf("3x-ui first start: no admin user found, a random password was generated.")
		log.Printf("    username: %s", defaultUsername)
		log.Printf("    password: %s", password)
		log.Printf("Log in and change it in Settings. This password is only shown once.")
		log.Printf("============================================================")
		return nil
	}
	return nil
}

// runSeeders migrates user passwords to bcrypt and records seeder execution to prevent re-running.
// The migration and its history record commit in one transaction: a
// failure partway must not leave some passwords hashed with no record
// (a retry would hash the hashes and lock the admin out).
func runSeeders(isUsersEmpty bool) error {
	return db.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&model.HistoryOfSeeders{}).
			Where("seeder_name = ?", "UserPasswordHash").
			Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		if !isUsersEmpty {
			var users []model.User
			if err := tx.Find(&users).Error; err != nil {
				return err
			}
			for _, user := range users {
				hashedPassword, err := crypto.HashPasswordAsBcrypt(user.Password)
				if err != nil {
					log.Printf("Error hashing password for user '%s': %v", user.Username, err)
					return err
				}
				if err := tx.Model(&user).Update("password", hashedPassword).Error; err != nil {
					return err
				}
			}
		}
		return tx.Create(&model.HistoryOfSeeders{SeederName: "UserPasswordHash"}).Error
	})
}

// isTableEmpty returns true if the named table contains zero rows.
func isTableEmpty(tableName string) (bool, error) {
	var count int64
	err := db.Table(tableName).Count(&count).Error
	return count == 0, err
}

// InitDB sets up the database connection, migrates models, and runs seeders.
func InitDB(dbPath string) error {
	dir := path.Dir(dbPath)
	// L-14: the database holds the admin password hash, the 2FA token
	// and every client credential, so its directory and file are
	// owner-only. The panel (and the x-ui CLI) run as the same user
	// that owns them, so 0700/0600 breaks no legitimate reader; it
	// only shuts out other local accounts. Existing installs were
	// created world-readable (fs.ModePerm / umask), so tighten what
	// is already there too; a chmod failure only warns, it must not
	// stop the panel from starting.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if dir != "." && dir != "/" {
		if err := os.Chmod(dir, 0o700); err != nil {
			log.Printf("Warning: failed to tighten database directory permissions %s: %v", dir, err)
		}
	}
	// Pre-create a fresh database file at 0600 so SQLite does not
	// create it with the umask default (0644); a zero-byte file is a
	// valid empty database to SQLite. Then tighten an existing file.
	if f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return err
	} else {
		_ = f.Close()
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		log.Printf("Warning: failed to tighten database file permissions %s: %v", dbPath, err)
	}

	var gormLogger logger.Interface

	if config.IsDebug() {
		gormLogger = logger.Default
	} else {
		gormLogger = logger.Discard
	}

	c := &gorm.Config{
		Logger: gormLogger,
	}
	var err error
	db, err = gorm.Open(sqlite.Open(dbPath), c)
	if err != nil {
		return err
	}

	// L-14: SQLite sidecar files (-wal/-shm in WAL mode, -journal
	// otherwise) carry the same sensitive content as the database
	// itself; tighten any that opening the database created.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.Chmod(dbPath+suffix, 0o600); err != nil && !os.IsNotExist(err) {
			log.Printf("Warning: failed to tighten database sidecar permissions %s: %v", dbPath+suffix, err)
		}
	}

	if err := initModels(); err != nil {
		return err
	}

	isUsersEmpty, err := isTableEmpty("users")
	if err != nil {
		return err
	}

	if err := initUser(); err != nil {
		return err
	}
	return runSeeders(isUsersEmpty)
}

// CloseDB closes the database connection if it exists.
func CloseDB() error {
	if db != nil {
		sqlDB, err := db.DB()
		if err != nil {
			return err
		}
		err = sqlDB.Close()
		db = nil
		return err
	}
	return nil
}

// GetDB returns the global GORM database instance.
func GetDB() *gorm.DB {
	return db
}

func IsNotFound(err error) bool {
	return errors.Is(err, gorm.ErrRecordNotFound)
}

// IsSQLiteDB checks if the given file is a valid SQLite database by reading its signature.
func IsSQLiteDB(file io.ReaderAt) (bool, error) {
	signature := []byte("SQLite format 3\x00")
	buf := make([]byte, len(signature))
	_, err := file.ReadAt(buf, 0)
	if err != nil {
		return false, err
	}
	return bytes.Equal(buf, signature), nil
}

// Checkpoint performs a WAL checkpoint on the SQLite database to ensure data consistency.
func Checkpoint() error {
	// Update WAL
	err := db.Exec("PRAGMA wal_checkpoint;").Error
	if err != nil {
		return err
	}
	return nil
}

// importDBDSN builds a SQLite DSN that opens dbPath read-only and immutable
// (mode=ro&immutable=1). Import validation must never write to the candidate
// file — not even WAL sidecar files — and must not let the file change under
// the validator. The caller still copies the plain file afterwards, so a
// WAL-mode database is validated by its main file only, which is exactly
// what gets imported (the -wal sidecar is never uploaded).
func importDBDSN(dbPath string) string {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		abs = dbPath
	}
	return (&url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1"}).String()
}

// openImportDB opens dbPath with a throw-away read-only, immutable connection
// for import validation. It does not mutate global state or run migrations.
func openImportDB(dbPath string) (*gorm.DB, *sql.DB, error) {
	gdb, err := gorm.Open(sqlite.Open(importDBDSN(dbPath)), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, nil, err
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return nil, nil, err
	}
	return gdb, sqlDB, nil
}

// ValidateImportedXrayConfig opens a database file (without touching the live
// database) and validates the xrayTemplateConfig stored inside it, reusing
// the full template check from config.ValidateXrayTemplateConfig (log paths,
// api inbound listen, metrics, reverse, routing, freedom.redirect — H-3 /
// H-7). Previously it only decoded the log fields, so a malicious api
// listen or routing rule in an imported database was never checked.
// Returns nil when the file has no xrayTemplateConfig setting.
func ValidateImportedXrayConfig(dbPath string) error {
	gdb, sqlDB, err := openImportDB(dbPath)
	if err != nil {
		return err
	}
	defer sqlDB.Close()

	var rows []struct {
		Value string
	}
	if err := gdb.Raw("SELECT value FROM settings WHERE key = ?", "xrayTemplateConfig").Scan(&rows).Error; err != nil {
		// No settings table / no such row: nothing to validate.
		return nil
	}
	for _, row := range rows {
		if err := config.ValidateXrayTemplateConfig(row.Value); err != nil {
			return err
		}
	}

	// L-4: validate the inbounds table row by row, too. The template
	// check above only covers settings.xrayTemplateConfig; a crafted
	// database could otherwise smuggle in an inbound whose protocol
	// the panel never offers (e.g. dokodemo-door), a bogus listen
	// address or port, or — in its settings / streamSettings /
	// sniffing JSON — a dialerProxy="api", a routing/dns Lua script
	// or an xdrive transport, and it would run on the next start.
	// The JSON blobs get the same deep scan as the template
	// (config.ValidateXrayJSONSafety).
	var inbounds []struct {
		Tag            string
		Protocol       string
		Listen         string
		Port           int
		Settings       string
		StreamSettings string
		Sniffing       string
	}
	// Old backups may lack the tag / stream_settings / sniffing (or
	// even settings) columns; retry with progressively smaller
	// projections. A table without a tag column cannot hold a
	// tag="api" row, so Tag stays "" and only the other checks
	// apply; a missing table errors on every projection, which
	// means there is nothing to validate.
	queries := []string{
		"SELECT tag, protocol, listen, port, settings, stream_settings, sniffing FROM inbounds",
		"SELECT tag, protocol, listen, port, settings, sniffing FROM inbounds",
		"SELECT tag, protocol, listen, port, settings FROM inbounds",
		"SELECT tag, protocol, listen, port FROM inbounds",
		"SELECT protocol, listen, port, settings, stream_settings, sniffing FROM inbounds",
		"SELECT protocol, listen, port, settings, sniffing FROM inbounds",
		"SELECT protocol, listen, port, settings FROM inbounds",
		"SELECT protocol, listen, port FROM inbounds",
	}
	loaded := false
	for _, query := range queries {
		inbounds = nil
		if err := gdb.Raw(query).Scan(&inbounds).Error; err == nil {
			loaded = true
			break
		}
	}
	if !loaded {
		return nil
	}
	for _, in := range inbounds {
		// An imported inbound tagged "api" would collide with the
		// built-in api inbound the panel injects into the template,
		// and Xray would fail to start. Compared case-insensitively.
		// Panel-created inbounds can never hit this — their tags are
		// server-generated (inbound-<port>) — so only the import path
		// needs the check.
		if strings.EqualFold(in.Tag, "api") {
			return fmt.Errorf("imported inbound uses reserved tag %q", in.Tag)
		}
		if !model.IsValidInboundProtocol(model.Protocol(in.Protocol)) {
			return fmt.Errorf("imported inbound has unsupported protocol %q", in.Protocol)
		}
		if in.Listen != "" && net.ParseIP(in.Listen) == nil {
			return fmt.Errorf("imported inbound has invalid listen address %q", in.Listen)
		}
		if in.Port < 1 || in.Port > 65535 {
			return fmt.Errorf("imported inbound has invalid port %d", in.Port)
		}
		for _, field := range []struct{ name, value string }{
			{"settings", in.Settings},
			{"streamSettings", in.StreamSettings},
			{"sniffing", in.Sniffing},
		} {
			if strings.TrimSpace(field.value) == "" {
				continue
			}
			if !json.Valid([]byte(field.value)) || !strings.HasPrefix(strings.TrimSpace(field.value), "{") {
				return fmt.Errorf("imported inbound %s must be a JSON object", field.name)
			}
			if err := config.ValidateXrayJSONSafety(field.value); err != nil {
				return fmt.Errorf("imported inbound %s: %w", field.name, err)
			}
		}
	}
	return nil
}

// allowedImportTables is the whitelist of tables a 3x-ui database may
// contain (H-4). Names are the GORM table names of the models in
// initModels (database/model/model.go and xray.ClientTraffic), plus the
// tables SQLite itself creates: sqlite_sequence (AUTOINCREMENT) and the
// sqlite_stat* tables (ANALYZE). Anything else is rejected on import.
var allowedImportTables = map[string]bool{
	"users":                true,
	"inbounds":             true,
	"outbound_traffics":    true,
	"settings":             true,
	"inbound_client_ips":   true,
	"client_traffics":      true,
	"history_of_seeders":   true,
	"custom_geo_resources": true,
	// login_sessions holds the revocable login sessions (one row per
	// login). A backup taken by a version that has the table must
	// import: without this entry the import is rejected as an
	// unexpected table and the backup cannot be restored at all.
	// Restored rows are purged from the candidate file before the
	// swap (see PurgeLoginSessionsFromFile): the running process
	// keeps the secret it loaded at startup, so secret rotation
	// alone cannot stop a replayed cookie from re-authenticating
	// against a restored row. Expired rows are ignored by auth anyway.
	"login_sessions":  true,
	"sqlite_sequence": true,
	"sqlite_stat1":    true,
	"sqlite_stat4":    true,
}

// PurgeLoginSessionsFromFile deletes every row from login_sessions in
// the database file at dbPath, without touching any other table. It is
// used by import: a backup must never resurrect sessions that were
// already logged out, so the rows are removed from the candidate file
// before it ever becomes the live database. The running process keeps
// the cookie-signing secret it loaded at startup, so rotating the
// secret in the database alone cannot stop a replayed old cookie from
// re-authenticating against a restored row until the next restart.
// A file without the table (an old-version backup) is a no-op. The
// connection is closed before returning so the file can be renamed
// afterwards.
func PurgeLoginSessionsFromFile(dbPath string) error {
	gdb, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return err
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return err
	}
	defer sqlDB.Close()

	var count int64
	if err := gdb.Raw("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'login_sessions'").Scan(&count).Error; err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	if err := gdb.Exec("DELETE FROM login_sessions").Error; err != nil {
		return err
	}
	// Make sure the delete reaches the main file: a WAL-mode source
	// database would otherwise keep it in the -wal sidecar, which is
	// never imported.
	_ = gdb.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error
	return nil
}

// ValidateImportedDBObjects enumerates sqlite_master of the candidate
// database (read-only, immutable) and rejects anything that could carry a
// persistent backdoor or hidden behaviour into the panel (H-4): any trigger
// or view, any table outside allowedImportTables, and any virtual table.
// It does not check indexes: indexes cannot execute code and an index on a
// non-whitelisted table cannot exist without the table itself.
func ValidateImportedDBObjects(dbPath string) error {
	gdb, sqlDB, err := openImportDB(dbPath)
	if err != nil {
		return err
	}
	defer sqlDB.Close()

	var objects []struct {
		Type string
		Name string
	}
	if err := gdb.Raw("SELECT type, name FROM sqlite_master").Scan(&objects).Error; err != nil {
		return err
	}
	for _, obj := range objects {
		switch obj.Type {
		case "trigger":
			return errors.New("imported db contains a trigger: " + obj.Name)
		case "view":
			return errors.New("imported db contains a view: " + obj.Name)
		case "table":
			if !allowedImportTables[obj.Name] {
				return errors.New("imported db contains an unexpected table: " + obj.Name)
			}
		}
	}
	// Virtual tables (e.g. FTS) report type='table', so check the DDL too.
	var virtual []struct {
		Name string
	}
	if err := gdb.Raw("SELECT name FROM sqlite_master WHERE type = 'table' AND sql LIKE 'CREATE VIRTUAL TABLE%'").Scan(&virtual).Error; err != nil {
		return err
	}
	for _, v := range virtual {
		return errors.New("imported db contains a virtual table: " + v.Name)
	}
	return nil
}

func ValidateSQLiteDB(dbPath string) error {
	if _, err := os.Stat(dbPath); err != nil { // file must exist
		return err
	}
	gdb, sqlDB, err := openImportDB(dbPath)
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	var res string
	if err := gdb.Raw("PRAGMA integrity_check;").Scan(&res).Error; err != nil {
		return err
	}
	if res != "ok" {
		return errors.New("sqlite integrity check failed: " + res)
	}
	return nil
}
