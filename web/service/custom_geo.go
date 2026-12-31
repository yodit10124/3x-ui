package service

import (
	"context"
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	customGeoTypeGeosite  = "geosite"
	customGeoTypeGeoip    = "geoip"
	minDatBytes           = 64
	customGeoProbeTimeout = 12 * time.Second
	// defaultGeoMaxFileSizeMB caps a single Geo file download when no
	// valid limit is configured. Real GeoIP/GeoSite databases are ~15 MiB
	// at most, so 100 MiB leaves ample room while bounding how much a
	// malicious or compromised remote source can write to the disk.
	defaultGeoMaxFileSizeMB = 100
	// maxGeoMaxFileSizeMB is the hard ceiling for geoMaxFileSizeMB
	// (L-6): the setting can only lower the cap, never raise it above
	// the default. An imported database could otherwise set it to an
	// absurd value and remove the download bound entirely.
	maxGeoMaxFileSizeMB = defaultGeoMaxFileSizeMB
)

// customGeoDNSValidationTimeout bounds the DNS lookup in the save-time
// URL check (N-7). A stalled resolver must not hang the save request
// indefinitely. It is a var so tests can shorten it.
var customGeoDNSValidationTimeout = 5 * time.Second

var (
	customGeoAliasPattern = regexp.MustCompile(`^[a-z0-9_-]+$`)
	reservedCustomAliases = map[string]struct{}{
		"geoip": {}, "geosite": {},
		"geoip_ir": {}, "geosite_ir": {},
		"geoip_ru": {}, "geosite_ru": {},
	}
	ErrCustomGeoInvalidType    = errors.New("custom_geo_invalid_type")
	ErrCustomGeoAliasRequired  = errors.New("custom_geo_alias_required")
	ErrCustomGeoAliasPattern   = errors.New("custom_geo_alias_pattern")
	ErrCustomGeoAliasReserved  = errors.New("custom_geo_alias_reserved")
	ErrCustomGeoURLRequired    = errors.New("custom_geo_url_required")
	ErrCustomGeoInvalidURL     = errors.New("custom_geo_invalid_url")
	ErrCustomGeoURLScheme      = errors.New("custom_geo_url_scheme")
	ErrCustomGeoURLHost        = errors.New("custom_geo_url_host")
	ErrCustomGeoDuplicateAlias = errors.New("custom_geo_duplicate_alias")
	ErrCustomGeoNotFound       = errors.New("custom_geo_not_found")
	ErrCustomGeoDownload       = errors.New("custom_geo_download")
	ErrCustomGeoSSRFBlocked    = errors.New("custom_geo_ssrf_blocked")
	ErrCustomGeoPathTraversal  = errors.New("custom_geo_path_traversal")
)

type CustomGeoUpdateAllItem struct {
	Id       int    `json:"id"`
	Alias    string `json:"alias"`
	FileName string `json:"fileName"`
}

type CustomGeoUpdateAllFailure struct {
	Id       int    `json:"id"`
	Alias    string `json:"alias"`
	FileName string `json:"fileName"`
	Err      string `json:"error"`
}

type CustomGeoUpdateAllResult struct {
	Succeeded []CustomGeoUpdateAllItem    `json:"succeeded"`
	Failed    []CustomGeoUpdateAllFailure `json:"failed"`
}

type CustomGeoService struct {
	serverService      *ServerService
	settingService     *SettingService
	updateAllGetAll    func() ([]model.CustomGeoResource, error)
	updateAllPrepare   func(id int, onStartup bool) (string, *geoDownload, error)
	updateAllApply     func(prepared *geoDownload, onStartup bool) (string, *geoCommit, error)
	updateAllRestart   func() error
	updateAllWaitReady func() error
}

func NewCustomGeoService() *CustomGeoService {
	s := &CustomGeoService{
		serverService:  &ServerService{},
		settingService: &SettingService{},
	}
	s.updateAllGetAll = s.GetAll
	s.updateAllPrepare = s.prepareGeoDownload
	s.updateAllApply = s.commitGeoDownload
	s.updateAllRestart = func() error { return s.serverService.RestartXrayService() }
	s.updateAllWaitReady = func() error { return s.serverService.WaitReady(10 * time.Second) }
	return s
}

// geoMaxFileSizeBytes returns the configured maximum download size in
// bytes. A missing setting service (zero-value service in tests), a
// missing setting, or a stored value <= 0 all fall back to the default,
// so the limit can never be disabled by accident. A stored value above
// the ceiling is clamped (L-6): the setting can only lower the cap.
func (s *CustomGeoService) geoMaxFileSizeBytes() int64 {
	if s == nil || s.settingService == nil {
		return defaultGeoMaxFileSizeMB * 1024 * 1024
	}
	mb, err := s.settingService.GetGeoMaxFileSizeMB()
	if err != nil || mb <= 0 {
		return defaultGeoMaxFileSizeMB * 1024 * 1024
	}
	if mb > maxGeoMaxFileSizeMB {
		return maxGeoMaxFileSizeMB * 1024 * 1024
	}
	return int64(mb) * 1024 * 1024
}

func NormalizeAliasKey(alias string) string {
	return strings.ToLower(strings.ReplaceAll(alias, "-", "_"))
}

func (s *CustomGeoService) fileNameFor(typ, alias string) string {
	if typ == customGeoTypeGeoip {
		return fmt.Sprintf("geoip_%s.dat", alias)
	}
	return fmt.Sprintf("geosite_%s.dat", alias)
}

func (s *CustomGeoService) validateType(typ string) error {
	if typ != customGeoTypeGeosite && typ != customGeoTypeGeoip {
		return ErrCustomGeoInvalidType
	}
	return nil
}

func (s *CustomGeoService) validateAlias(alias string) error {
	if alias == "" {
		return ErrCustomGeoAliasRequired
	}
	if !customGeoAliasPattern.MatchString(alias) {
		return ErrCustomGeoAliasPattern
	}
	if _, ok := reservedCustomAliases[NormalizeAliasKey(alias)]; ok {
		return ErrCustomGeoAliasReserved
	}
	return nil
}

// redactURLForLog strips the query string and fragment before a
// user-supplied URL goes into a log line: geo source URLs can carry
// access tokens in the query, and the log file outlives the request.
func redactURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable url)"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

func (s *CustomGeoService) sanitizeURL(raw string) (string, error) {
	if raw == "" {
		return "", ErrCustomGeoURLRequired
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrCustomGeoInvalidURL
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", ErrCustomGeoURLScheme
	}
	if u.Host == "" {
		return "", ErrCustomGeoURLHost
	}
	// N-7: bound the DNS lookup so a stalled resolver cannot hang the
	// save request indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), customGeoDNSValidationTimeout)
	defer cancel()
	if err := checkSSRF(ctx, u.Hostname()); err != nil {
		return "", err
	}
	// Reconstruct URL from parsed components to break taint propagation.
	clean := &url.URL{
		Scheme:   u.Scheme,
		Host:     u.Host,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
		Fragment: u.Fragment,
	}
	return clean.String(), nil
}

func localDatFileNeedsRepair(path string) bool {
	safePath, err := sanitizeDestPath(path)
	if err != nil {
		return true
	}
	fi, err := os.Stat(safePath)
	if err != nil {
		return true
	}
	if fi.IsDir() {
		return true
	}
	return fi.Size() < int64(minDatBytes)
}

func CustomGeoLocalFileNeedsRepair(path string) bool {
	return localDatFileNeedsRepair(path)
}

func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true // Unparseable address: fail closed.
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		// IPv6: loopback/private/link-local/unspecified are already
		// covered above, but several non-global-unicast forms slip
		// past the net.IP helpers (N-5): documentation, benchmarking,
		// discard and deprecated site-local ranges, plus addresses
		// that embed an IPv4 address — IPv4-compatible ::a.b.c.d,
		// 6to4 2002:<ipv4>:: and NAT64 64:ff9b::<ipv4>. The embedded
		// IPv4 address is judged by the same IPv4 rules.
		for _, p := range blockedIPPrefixesV6 {
			if p.Contains(addr) {
				return true
			}
		}
		if embedded, ok := embeddedIPv4(addr); ok {
			return isBlockedIP(embedded.AsSlice())
		}
		return false
	}
	for _, p := range blockedIPPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// blockedIPPrefixes are non-global-unicast IPv4 ranges that
// net.IP.IsPrivate/IsLoopback/IsLinkLocalUnicast do not cover. Any host
// resolving into one of these is internal, reserved, or documentation
// space — never a legitimate public download/report target.
var blockedIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT shared address space (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 documentation (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 documentation (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, incl. 255.255.255.255 (RFC 1112)
}

// blockedIPPrefixesV6 are non-global-unicast IPv6 ranges that
// net.IP.IsPrivate/IsLoopback/IsLinkLocalUnicast do not cover. Any host
// resolving into one of these is reserved or documentation space —
// never a legitimate public download/report target.
var blockedIPPrefixesV6 = []netip.Prefix{
	netip.MustParsePrefix("2001:db8::/32"), // documentation (RFC 3849)
	netip.MustParsePrefix("2001:2::/48"),   // benchmarking (RFC 5180)
	netip.MustParsePrefix("100::/64"),      // discard (RFC 6666)
	netip.MustParsePrefix("fec0::/10"),     // site-local, deprecated (RFC 3879)
}

var (
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")    // 6to4 (RFC 3056)
	nat64WKPPrefix  = netip.MustParsePrefix("64:ff9b::/96") // NAT64 well-known prefix (RFC 6052)
)

// embeddedIPv4 extracts the IPv4 address embedded in an IPv6 address
// that carries one: IPv4-compatible ::a.b.c.d (RFC 4291), 6to4
// 2002:<ipv4>::/48 (RFC 3056), and NAT64 64:ff9b::<ipv4> (RFC 6052).
// It reports false for ordinary IPv6 addresses.
func embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	b := addr.As16()
	// IPv4-compatible ::/96: the low 32 bits are an IPv4 address.
	compatible := true
	for _, c := range b[:12] {
		if c != 0 {
			compatible = false
			break
		}
	}
	if compatible {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	// 6to4 embeds the IPv4 address in bits 16..48.
	if sixToFourPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	// NAT64 well-known prefix embeds it in the low 32 bits.
	if nat64WKPPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	return netip.Addr{}, false
}

// checkBlockedIP is the active blocklist decision, used both when resolving
// a hostname and when validating an IP literal. Override in tests (via
// disableSSRFCheck) to allow httptest servers on localhost.
var checkBlockedIP = func(ip net.IP) bool { return isBlockedIP(ip) }

// resolveHostIPs resolves a hostname exactly once and returns every
// candidate IP. It performs no policy check itself: the caller (the
// dialer, or checkSSRFDefault for URL validation) validates the answers
// with checkBlockedIP before using them. Override in tests to control
// the answers the dialer sees.
var resolveHostIPs = func(ctx context.Context, hostname string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, hostname)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot resolve host %s", ErrCustomGeoSSRFBlocked, hostname)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ips = append(ips, addr.IP)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: %s resolves to no address", ErrCustomGeoSSRFBlocked, hostname)
	}
	return ips, nil
}

// checkSSRFDefault validates that the given host does not resolve to a private/internal IP.
// It is context-aware so that dial context cancellation/deadlines are respected during DNS resolution.
func checkSSRFDefault(ctx context.Context, hostname string) error {
	ips, err := resolveHostIPs(ctx, hostname)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if checkBlockedIP(ip) {
			return fmt.Errorf("%w: %s resolves to blocked address %s", ErrCustomGeoSSRFBlocked, hostname, ip)
		}
	}
	return nil
}

// checkSSRF is the active SSRF guard for URL validation (sanitizeURL),
// where no connection follows yet. Override in tests to allow localhost
// test servers.
var checkSSRF = checkSSRFDefault

// ssrfDialer opens the TCP connection to a validated address. Override in
// tests to record the dialed address without touching the network.
var ssrfDialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func ssrfSafeTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	cloned := base.Clone()
	// Geo downloads connect directly: an environment proxy (HTTP_PROXY
	// and friends) would receive the raw hostname and resolve it itself,
	// bypassing this validation entirely. These are server-to-server
	// fetches of public files, so no proxy is needed.
	cloned.Proxy = nil
	cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCustomGeoSSRFBlocked, err)
		}
		// Resolve once, validate every candidate, and dial a validated IP
		// directly. IP literals are validated as-is; hostnames are
		// resolved by resolveHostIPs (one lookup) and the first validated
		// IP is dialled. The validated addresses are exactly the ones
		// that can be connected to, so a DNS answer that changes between
		// the check and the connect (rebinding) cannot move the
		// connection to an internal address. Redirects re-enter this
		// function, so every hop gets the same treatment.
		var candidates []net.IP
		if ip := net.ParseIP(host); ip != nil {
			if checkBlockedIP(ip) {
				return nil, fmt.Errorf("%w: %s is a blocked address", ErrCustomGeoSSRFBlocked, host)
			}
			candidates = []net.IP{ip}
		} else {
			candidates, err = resolveHostIPs(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range candidates {
				if checkBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s resolves to blocked address %s", ErrCustomGeoSSRFBlocked, host, ip)
				}
			}
		}
		var dialErr error
		for _, ip := range candidates {
			conn, err := ssrfDialer(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			dialErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, dialErr
	}
	// TLS ServerName and the HTTP Host header are derived from the
	// request URL by the Transport, not from the dial address, so HTTPS
	// still verifies the original domain and HTTP still sends the
	// original Host.
	return cloned
}

// ValidatePublicHTTPURL parses rawURL and rejects anything that is not a
// public http(s) URL: bad scheme, missing host, or a host resolving to a
// blocked (internal/reserved) address. It returns the reconstructed,
// normalized URL. Empty input is rejected here; callers that treat an
// empty value as "disabled" must check for it first.
func ValidatePublicHTTPURL(rawURL string) (string, error) {
	return (&CustomGeoService{}).sanitizeURL(rawURL)
}

// NewSSRFCheckedHTTPClient returns an HTTP client that only ever dials
// public addresses (the SSRF-safe transport re-validates every address
// at dial time, so a DNS answer that changes between check and connect
// cannot redirect the request inward), refuses redirects, and bounds
// the whole request by timeout.
func NewSSRFCheckedHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: ssrfSafeTransport(),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func probeCustomGeoURLWithGET(rawURL string) error {
	sanitizedURL, err := (&CustomGeoService{}).sanitizeURL(rawURL)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: customGeoProbeTimeout, Transport: ssrfSafeTransport()}
	req, err := http.NewRequest(http.MethodGet, sanitizedURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", "bytes=0-0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusPartialContent:
		return nil
	default:
		return fmt.Errorf("get range status %d", resp.StatusCode)
	}
}

func probeCustomGeoURL(rawURL string) error {
	sanitizedURL, err := (&CustomGeoService{}).sanitizeURL(rawURL)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: customGeoProbeTimeout, Transport: ssrfSafeTransport()}
	req, err := http.NewRequest(http.MethodHead, sanitizedURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	sc := resp.StatusCode
	if sc >= 200 && sc < 300 {
		return nil
	}
	if sc == http.StatusMethodNotAllowed || sc == http.StatusNotImplemented {
		return probeCustomGeoURLWithGET(rawURL)
	}
	return fmt.Errorf("head status %d", sc)
}
