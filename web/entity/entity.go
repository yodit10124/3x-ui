// Package entity defines data structures and entities used by the web layer of the 3x-ui panel.
package entity

import (
	"crypto/tls"
	"math"
	"net"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// Msg represents a standard API response message with success status, message text, and optional data object.
type Msg struct {
	Success bool   `json:"success"` // Indicates if the operation was successful
	Msg     string `json:"msg"`     // Response message text
	Obj     any    `json:"obj"`     // Optional data object
}

// AllSetting contains all configuration settings for the 3x-ui panel including web server settings.
type AllSetting struct {
	// Web server settings
	WebListen        string `json:"webListen" form:"webListen"`               // Web server listen IP address
	WebDomain        string `json:"webDomain" form:"webDomain"`               // Web server domain for domain validation
	WebPort          int    `json:"webPort" form:"webPort"`                   // Web server port number
	WebCertFile      string `json:"webCertFile" form:"webCertFile"`           // Path to SSL certificate file for web server
	WebKeyFile       string `json:"webKeyFile" form:"webKeyFile"`             // Path to SSL private key file for web server
	WebBasePath      string `json:"webBasePath" form:"webBasePath"`           // Base path for web panel URLs
	WebSecureCookie  bool   `json:"webSecureCookie" form:"webSecureCookie"`   // Set Secure on the session cookie (TLS terminated by a reverse proxy)
	WebHSTSMaxAge    int    `json:"webHSTSMaxAge" form:"webHSTSMaxAge"`       // HSTS max-age in seconds, 0 disables it (HTTPS only)
	WsTrustedOrigins string `json:"wsTrustedOrigins" form:"wsTrustedOrigins"` // Comma-separated external origins allowed to open a WebSocket
	GeoMaxFileSizeMB int    `json:"geoMaxFileSizeMB" form:"geoMaxFileSizeMB"` // Max Geo file download size in MiB (min 1)
	SessionMaxAge    int    `json:"sessionMaxAge" form:"sessionMaxAge"`       // Session maximum age in minutes
	// MustChangePassword is runtime-only response state (the
	// session is still on admin/admin), never a stored setting:
	// UpdateAllSetting skips it explicitly.
	MustChangePassword bool `json:"mustChangePassword" form:"-"`

	// UI settings
	PageSize    int    `json:"pageSize" form:"pageSize"`       // Number of items per page in lists
	ExpireDiff  int    `json:"expireDiff" form:"expireDiff"`   // Expiration warning threshold in days
	TrafficDiff int    `json:"trafficDiff" form:"trafficDiff"` // Traffic warning threshold percentage
	RemarkModel string `json:"remarkModel" form:"remarkModel"` // Remark model pattern for inbounds
	Datepicker  string `json:"datepicker" form:"datepicker"`   // Date picker format

	// Security settings
	TimeLocation    string `json:"timeLocation" form:"timeLocation"`       // Time zone location
	TwoFactorEnable bool   `json:"twoFactorEnable" form:"twoFactorEnable"` // Enable two-factor authentication
	TwoFactorToken  string `json:"twoFactorToken" form:"twoFactorToken"`   // Two-factor authentication token

	ExternalTrafficInformEnable bool   `json:"externalTrafficInformEnable" form:"externalTrafficInformEnable"` // Enable external traffic reporting
	ExternalTrafficInformURI    string `json:"externalTrafficInformURI" form:"externalTrafficInformURI"`       // URI for external traffic reporting
	RestartXrayOnClientDisable  bool   `json:"restartXrayOnClientDisable" form:"restartXrayOnClientDisable"`   // Restart Xray when clients are auto-disabled by expiry/traffic limit

	// LDAP settings
	LdapEnable     bool   `json:"ldapEnable" form:"ldapEnable"`
	LdapHost       string `json:"ldapHost" form:"ldapHost"`
	LdapPort       int    `json:"ldapPort" form:"ldapPort"`
	LdapUseTLS     bool   `json:"ldapUseTLS" form:"ldapUseTLS"`
	LdapBindDN     string `json:"ldapBindDN" form:"ldapBindDN"`
	LdapPassword   string `json:"ldapPassword" form:"ldapPassword"`
	LdapBaseDN     string `json:"ldapBaseDN" form:"ldapBaseDN"`
	LdapUserFilter string `json:"ldapUserFilter" form:"ldapUserFilter"`
	LdapUserAttr   string `json:"ldapUserAttr" form:"ldapUserAttr"` // e.g., mail or uid
	LdapVlessField string `json:"ldapVlessField" form:"ldapVlessField"`
	LdapSyncCron   string `json:"ldapSyncCron" form:"ldapSyncCron"`
	// Generic flag configuration
	LdapFlagField         string `json:"ldapFlagField" form:"ldapFlagField"`
	LdapTruthyValues      string `json:"ldapTruthyValues" form:"ldapTruthyValues"`
	LdapInvertFlag        bool   `json:"ldapInvertFlag" form:"ldapInvertFlag"`
	LdapInboundTags       string `json:"ldapInboundTags" form:"ldapInboundTags"`
	LdapAutoCreate        bool   `json:"ldapAutoCreate" form:"ldapAutoCreate"`
	LdapAutoDelete        bool   `json:"ldapAutoDelete" form:"ldapAutoDelete"`
	LdapDefaultTotalGB    int    `json:"ldapDefaultTotalGB" form:"ldapDefaultTotalGB"`
	LdapDefaultExpiryDays int    `json:"ldapDefaultExpiryDays" form:"ldapDefaultExpiryDays"`
	LdapDefaultLimitIP    int    `json:"ldapDefaultLimitIP" form:"ldapDefaultLimitIP"`
}

// CheckValid validates all settings in the AllSetting struct, checking IP addresses, ports, SSL certificates, and other configuration values.
func (s *AllSetting) CheckValid() error {
	if s.WebListen != "" {
		ip := net.ParseIP(s.WebListen)
		if ip == nil {
			return common.NewError("web listen is not valid ip:", s.WebListen)
		}
	}

	if s.WebPort <= 0 || s.WebPort > math.MaxUint16 {
		return common.NewError("web port is not a valid port:", s.WebPort)
	}

	if s.WebCertFile != "" || s.WebKeyFile != "" {
		_, err := tls.LoadX509KeyPair(s.WebCertFile, s.WebKeyFile)
		if err != nil {
			return common.NewErrorf("cert file <%v> or key file <%v> invalid: %v", s.WebCertFile, s.WebKeyFile, err)
		}
	}

	if !strings.HasPrefix(s.WebBasePath, "/") {
		s.WebBasePath = "/" + s.WebBasePath
	}
	if !strings.HasSuffix(s.WebBasePath, "/") {
		s.WebBasePath += "/"
	}
	// L-9: the base path becomes a gin route-group prefix and the
	// session cookie Path. Characters that change routing or URL
	// parsing (?, #, %, backslash, gin's :param/*wildcard markers,
	// whitespace/control) or dot segments can make routes
	// unreachable or panic route registration on restart, locking
	// the operator out. Reject them at save time instead. Plain
	// segment characters (including non-ASCII) stay allowed.
	if len(s.WebBasePath) > 128 {
		return common.NewError("web base path is too long:", s.WebBasePath)
	}
	for _, r := range s.WebBasePath {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`?#\%:*`, r) {
			return common.NewError("web base path contains invalid character:", s.WebBasePath)
		}
	}
	for _, segment := range strings.Split(strings.Trim(s.WebBasePath, "/"), "/") {
		if s.WebBasePath != "/" && (segment == "" || segment == "." || segment == "..") {
			return common.NewError("web base path contains an empty or dot segment:", s.WebBasePath)
		}
	}

	if s.WebHSTSMaxAge < 0 {
		return common.NewError("HSTS max-age must not be negative:", s.WebHSTSMaxAge)
	}

	// L-9: cap at the same ceiling the read side clamps to
	// (maxGeoMaxFileSizeMB in web/service/custom_geo.go, 100 MiB)
	// and import sanitisation enforces. A larger stored value was
	// never effective, so rejecting it here loses nothing. Zero
	// stays allowed: the read side treats <= 0 as "use default".
	if s.GeoMaxFileSizeMB < 0 || s.GeoMaxFileSizeMB > 100 {
		return common.NewError("Geo max file size must be between 0 and 100 MiB:", s.GeoMaxFileSizeMB)
	}

	// L-9: a non-positive sessionMaxAge silently fell back to the
	// 360-minute default at startup, so the stored value lied about
	// the effective session lifetime. Reject it at save time. The
	// UI floor is 60, but smaller positive values work and may
	// already be stored via the API, so only <= 0 is rejected; the
	// one-year ceiling keeps the minutes->duration conversion far
	// from overflow.
	if s.SessionMaxAge <= 0 || s.SessionMaxAge > 525600 {
		return common.NewError("session max age must be between 1 and 525600 minutes:", s.SessionMaxAge)
	}

	_, err := time.LoadLocation(s.TimeLocation)
	if err != nil {
		return common.NewError("time location not exist:", s.TimeLocation)
	}

	return nil
}
