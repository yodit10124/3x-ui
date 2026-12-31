package service

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/util/reflect_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"gorm.io/gorm"
	"reflect"
	"strconv"
)

//go:embed config.json
var xrayTemplateConfig string

var defaultValueMap = map[string]string{
	"xrayTemplateConfig": xrayTemplateConfig,
	// Fresh installs bind the panel to all interfaces by default.
	// An operator can still change this in the settings; existing
	// databases keep their stored value.
	"webListen":   "0.0.0.0",
	"webDomain":   "",
	"webPort":     "2053",
	"webCertFile": "",
	"webKeyFile":  "",
	// webSecureCookie: explicit opt-in for TLS terminated by a reverse
	// proxy. Direct TLS (webCertFile/webKeyFile set) enables Secure
	// cookies automatically; this flag covers the proxy case, where the
	// panel itself serves plain HTTP but the browser reaches it over
	// HTTPS. Never derived from X-Forwarded-Proto: any client can send
	// that header, so trusting it would let an HTTP attacker flip the
	// cookie flag (or, worse, make the panel believe it is on HTTPS).
	"webSecureCookie": "false",
	// webHSTSMaxAge: Strict-Transport-Security max-age in seconds, sent
	// only when the panel is served over HTTPS. 0 disables the header.
	// Default is one year; HTTP-only deployments are unaffected.
	"webHSTSMaxAge": "31536000",
	// wsTrustedOrigins: comma-separated list of full origins
	// (scheme://host[:port]) allowed to open a WebSocket to the panel in
	// addition to the panel's own origin. This covers reverse-proxy
	// deployments, where the browser's Origin is the public address but
	// the panel itself only sees the proxy's plain-HTTP request. Empty
	// means "same origin only". Entries are matched as a full triple
	// (scheme, host, effective port); a bare host never matches.
	"wsTrustedOrigins": "",
	// geoMaxFileSizeMB: maximum size in MiB of a single GeoIP/GeoSite file
	// downloaded from a remote source. The largest real GeoIP/GeoSite
	// databases are ~15 MiB, so 100 MiB leaves ample room for growth
	// while bounding how much a malicious or compromised remote source
	// can write to the disk. Enforced both on Content-Length and during
	// the actual read (LimitReader), so chunked responses without a
	// Content-Length are covered too. A stored value <= 0 falls back to
	// the default instead of disabling the limit.
	"geoMaxFileSizeMB":            "100",
	"secret":                      random.Seq(32),
	"webBasePath":                 "/",
	"sessionMaxAge":               "360",
	"pageSize":                    "25",
	"expireDiff":                  "0",
	"trafficDiff":                 "0",
	"remarkModel":                 "-ieo",
	"timeLocation":                "Local",
	"twoFactorEnable":             "false",
	"twoFactorToken":              "",
	"datepicker":                  "gregorian",
	"warp":                        "",
	"nord":                        "",
	"externalTrafficInformEnable": "false",
	"externalTrafficInformURI":    "",
	"restartXrayOnClientDisable":  "true",
	"xrayOutboundTestUrl":         "https://www.google.com/generate_204",

	// LDAP defaults
	"ldapEnable":            "false",
	"ldapHost":              "",
	"ldapPort":              "389",
	"ldapUseTLS":            "false",
	"ldapBindDN":            "",
	"ldapPassword":          "",
	"ldapBaseDN":            "",
	"ldapUserFilter":        "(objectClass=person)",
	"ldapUserAttr":          "mail",
	"ldapVlessField":        "vless_enabled",
	"ldapSyncCron":          "@every 1m",
	"ldapFlagField":         "",
	"ldapTruthyValues":      "true,1,yes,on",
	"ldapInvertFlag":        "false",
	"ldapInboundTags":       "",
	"ldapAutoCreate":        "false",
	"ldapAutoDelete":        "false",
	"ldapDefaultTotalGB":    "0",
	"ldapDefaultExpiryDays": "0",
	"ldapDefaultLimitIP":    "0",
}

// secretSettingKeys are never returned in clear text by GetAllSetting (M7):
// the 2FA token is a credential in its own right. The frontend only needs to
// know whether it is set. The LDAP bind password is a credential for
// another system (the LDAP directory), so it is masked the same way (L-1).
var secretSettingKeys = map[string]bool{
	"twoFactorToken": true,
	"ldapPassword":   true,
}

// SettingService provides business logic for application settings management.
// It handles configuration storage, retrieval, and validation for all system settings.
type SettingService struct{}

func (s *SettingService) GetDefaultJSONConfig() (any, error) {
	var jsonData any
	err := json.Unmarshal([]byte(xrayTemplateConfig), &jsonData)
	if err != nil {
		return nil, err
	}
	return jsonData, nil
}

func (s *SettingService) GetAllSetting() (*entity.AllSetting, error) {
	db := database.GetDB()
	settings := make([]*model.Setting, 0)
	err := db.Model(model.Setting{}).Not("key = ?", "xrayTemplateConfig").Find(&settings).Error
	if err != nil {
		return nil, err
	}
	allSetting := &entity.AllSetting{}
	t := reflect.TypeFor[entity.AllSetting]()
	v := reflect.ValueOf(allSetting).Elem()
	fields := reflect_util.GetFields(t)

	setSetting := func(key, value string) (err error) {
		defer func() {
			panicErr := recover()
			if panicErr != nil {
				err = errors.New(fmt.Sprint(panicErr))
			}
		}()

		var found bool
		var field reflect.StructField
		for _, f := range fields {
			if f.Tag.Get("json") == key {
				field = f
				found = true
				break
			}
		}

		if !found {
			// Some settings are automatically generated, no need to return to the front end to modify the user
			return nil
		}

		fieldV := v.FieldByName(field.Name)
		switch t := fieldV.Interface().(type) {
		case int:
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return err
			}
			fieldV.SetInt(n)
		case string:
			fieldV.SetString(value)
		case bool:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("invalid boolean setting %q: %w", key, err)
			}
			fieldV.SetBool(b)
		default:
			return common.NewErrorf("unknown field %v type %v", key, t)
		}
		return
	}

	keyMap := map[string]bool{}
	for _, setting := range settings {
		// M7: do not send secret values to the frontend; only record that
		// the setting exists so the UI can show "configured".
		if secretSettingKeys[setting.Key] {
			if setting.Value != "" {
				setting.Value = "******"
			}
		}
		err := setSetting(setting.Key, setting.Value)
		if err != nil {
			return nil, err
		}
		keyMap[setting.Key] = true
	}

	for key, value := range defaultValueMap {
		if keyMap[key] {
			continue
		}
		err := setSetting(key, value)
		if err != nil {
			return nil, err
		}
	}

	return allSetting, nil
}

func (s *SettingService) ResetSettings() error {
	db := database.GetDB()
	err := db.Where("1 = 1").Delete(model.Setting{}).Error
	if err != nil {
		return err
	}
	// L-2: this used to be a dead query — Model+Where with no
	// Delete/Update/Find executes no SQL, so `x-ui setting -reset`
	// reported success while the admin account survived. A reset
	// that leaves the admin (and their live sessions) behind is not
	// a reset: delete the users and their login sessions too. The
	// panel recreates a default admin on next start (initUser).
	if err := db.Where("1 = 1").Delete(model.User{}).Error; err != nil {
		return err
	}
	return db.Where("1 = 1").Delete(model.LoginSession{}).Error
}

func (s *SettingService) getSetting(key string) (*model.Setting, error) {
	db := database.GetDB()
	if db == nil {
		// No database is open (a fresh process before InitDB, or a
		// zero-value service in tests): report it instead of
		// dereferencing a nil *gorm.DB. Callers that have a
		// fallback (geoMaxFileSizeBytes) treat any error as
		// "use the default".
		return nil, common.NewError("database is not initialized")
	}
	return s.getSettingFrom(db, key)
}

func (s *SettingService) getSettingFrom(db *gorm.DB, key string) (*model.Setting, error) {
	setting := &model.Setting{}
	err := db.Model(model.Setting{}).Where("key = ?", key).First(setting).Error
	if err != nil {
		return nil, err
	}
	return setting, nil
}

// validateSettingValue runs the save-time checks for one setting
// without writing anything, so UpdateAllSetting can validate the
// whole batch before the first field lands (L-9).
func validateSettingValue(key string, value string) error {
	// The external traffic report posts every client's email and
	// counters to this URL every 10s (M-1): never let an internal,
	// reserved, or unresolvable target be stored. Empty means disabled.
	// This covers both the typed setter and /panel/setting/all, which
	// both go through saveSetting.
	if key == "externalTrafficInformURI" && value != "" {
		if _, err := ValidatePublicHTTPURL(value); err != nil {
			return err
		}
	}
	return nil
}

func (s *SettingService) saveSetting(key string, value string) error {
	if err := validateSettingValue(key, value); err != nil {
		return err
	}
	return s.saveSettingTo(database.GetDB(), key, value)
}

// saveSettingTo writes one setting through db (the global handle or
// a transaction). Callers must have run validateSettingValue first;
// saveSetting does, UpdateAllSetting validates the whole batch.
func (s *SettingService) saveSettingTo(db *gorm.DB, key string, value string) error {
	if db == nil {
		return common.NewError("database is not initialized")
	}
	setting, err := s.getSettingFrom(db, key)
	if database.IsNotFound(err) {
		return db.Create(&model.Setting{
			Key:   key,
			Value: value,
		}).Error
	} else if err != nil {
		return err
	}
	setting.Key = key
	setting.Value = value
	return db.Save(setting).Error
}

func (s *SettingService) getString(key string) (string, error) {
	setting, err := s.getSetting(key)
	if database.IsNotFound(err) {
		value, ok := defaultValueMap[key]
		if !ok {
			return "", common.NewErrorf("key <%v> not in defaultValueMap", key)
		}
		return value, nil
	} else if err != nil {
		return "", err
	}
	return setting.Value, nil
}

func (s *SettingService) setString(key string, value string) error {
	return s.saveSetting(key, value)
}

func (s *SettingService) getBool(key string) (bool, error) {
	str, err := s.getString(key)
	if err != nil {
		return false, err
	}
	return strconv.ParseBool(str)
}

func (s *SettingService) setBool(key string, value bool) error {
	return s.setString(key, strconv.FormatBool(value))
}

func (s *SettingService) getInt(key string) (int, error) {
	str, err := s.getString(key)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(str)
}

func (s *SettingService) setInt(key string, value int) error {
	return s.setString(key, strconv.Itoa(value))
}
