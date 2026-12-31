package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ValidateXrayTemplateConfig validates a full Xray template configuration
// (the xrayTemplateConfig string saved from the panel, or stored in an
// imported database).
//
// It lives in the config package — rather than in web/service — so that
// database.ValidateImportedXrayConfig and xray.Process.Start() can reuse
// the exact same checks without an import cycle: database and xray cannot
// import web/service, but all three already import config.
//
// Checks (H-3 / H-7):
//   - log.access / log.error must be inside the panel log folder
//     (ValidateXrayLogPaths, H1 / CVE-2026-55477).
//   - an "api" inbound must listen on a loopback address; an empty listen
//     is rejected too, because Xray treats empty as 0.0.0.0. At most one
//     api inbound may exist: the runtime only moves the first one to the
//     per-start ephemeral port, a second would keep its fixed template
//     port as a known loopback gRPC entrance.
//   - forwarding-class inbounds: dokodemo-door is rejected outright, and
//     tunnel is only allowed for the built-in "api" inbound (the shipped
//     default template uses tunnel for api). A retargeted api tunnel whose
//     settings.address is not loopback is also rejected.
//   - outbound protocols are allowlisted to the names Xray's outbound
//     loader registers (including the "direct"/"block" aliases), so a
//     future dangerous protocol cannot slip in unchecked; anything else
//     fails Xray startup anyway. A freedom outbound — under either its
//     "freedom" name or the "direct" alias — with a non-empty
//     settings.redirect is rejected.
//   - a loopback outbound must not target the "api" inbound: it would
//     re-dispatch unauthenticated proxy traffic straight into the
//     unauthenticated Xray gRPC API (HandlerService), bypassing the
//     geoip:private rule and the per-start ephemeral API port.
//   - the api section itself: api.tag must be exactly "api" (the panel
//     hardcodes that tag everywhere, and a renamed tag slips past every
//     check above), and api.listen must be empty (Commander would bind
//     the unauthenticated gRPC API directly on that address, no inbound
//     involved).
//   - metrics.listen must be loopback or empty.
//   - a non-empty reverse section (bridges/portals) is rejected.
//   - routing: any rule matching geoip:private (in "ip" or "source") whose
//     outboundTag is not "blocked" is rejected.
//   - deep scan of the whole JSON (ValidateXrayJSONSafety): no
//     dialerProxy may target "api" at any depth, routing.script /
//     dns.script (Lua) must be empty, and the xdrive transport
//     (network "xdrive" or any xdriveSettings key) is rejected — the
//     panel offers none of these, and each can hand proxy traffic to
//     the api handler or the local filesystem.
//   - api.services is allowlisted to Handler/Logger/StatsService.
//   - template inbound protocols are allowlisted (template check
//     only); tun/masque/dokodemo-door/unknown are rejected, tunnel
//     only for the built-in api inbound.
//   - a freedom/direct firewall rule must not explicitly allow
//     geoip:private traffic.
//   - routing: no rule may send traffic to outboundTag "api" — Commander
//     registers itself as the outbound handler for that tag, so such a
//     rule hands proxy traffic to the gRPC API just like loopback -> api
//     does. The only exception is the built-in rule matching exactly
//     inboundTag ["api"]. Balancers are checked the same way: a selector
//     that prefix-matches "api", or fallbackTag "api", is rejected.
//
// Deliberately NOT checked here: whether a routing section that never
// mentions geoip:private is missing the default geoip:private -> blocked
// rule. That state is indistinguishable from a legitimate minimal/custom
// routing config that never contained the rule, so rejecting it would
// break configs that were never derived from the default template.
// Only the positively identifiable case (a private rule routed somewhere
// other than "blocked") is rejected. Likewise, a catch-all rule placed
// above the blocked rule that shadows it without mentioning geoip:private
// is not detected.
func ValidateXrayTemplateConfig(raw string) error {
	return validateXrayConfig(raw, true)
}

// ValidateXrayRuntimeConfig validates the merged runtime configuration
// that xray.Process.Start() is about to write to disk and launch: the
// template plus the panel-managed inbounds from the database.
//
// It is the same core check as ValidateXrayTemplateConfig, except the
// inbound-protocol rule is skipped: panel-managed (DB) inbounds may
// legitimately use the "tunnel" protocol (it is one of the protocols the
// panel UI offers), so that rule can only be applied to the raw template,
// where the only legitimate forwarding inbound is the built-in api one.
// Everything else (log paths, api listen, metrics, reverse, routing,
// freedom.redirect) comes from the template only, so it is checked here
// exactly as in the template case.
func ValidateXrayRuntimeConfig(raw string) error {
	return validateXrayConfig(raw, false)
}

// xrayTemplateCheck is the subset of the Xray config schema this
// validation understands. Anything else is passed through untouched.
type xrayTemplateCheck struct {
	Log struct {
		Access string `json:"access"`
		Error  string `json:"error"`
	} `json:"log"`
	// Pointer so an absent api section (no Commander at all) is
	// distinguishable from a present one with a renamed tag or a
	// listen address.
	API *struct {
		Tag    string `json:"tag"`
		Listen string `json:"listen"`
	} `json:"api"`
	Inbounds []struct {
		Tag      string          `json:"tag"`
		Listen   string          `json:"listen"`
		Protocol string          `json:"protocol"`
		Settings json.RawMessage `json:"settings"`
	} `json:"inbounds"`
	Outbounds []struct {
		Tag      string          `json:"tag"`
		Protocol string          `json:"protocol"`
		Settings json.RawMessage `json:"settings"`
	} `json:"outbounds"`
	Routing struct {
		Rules []struct {
			OutboundTag string          `json:"outboundTag"`
			BalancerTag string          `json:"balancerTag"`
			InboundTag  json.RawMessage `json:"inboundTag"`
			IP          json.RawMessage `json:"ip"`
			Source      json.RawMessage `json:"source"`
		} `json:"rules"`
		Balancers []struct {
			Tag         string   `json:"tag"`
			Selector    []string `json:"selector"`
			FallbackTag string   `json:"fallbackTag"`
		} `json:"balancers"`
	} `json:"routing"`
	Metrics struct {
		Listen string `json:"listen"`
	} `json:"metrics"`
	Reverse struct {
		Bridges []json.RawMessage `json:"bridges"`
		Portals []json.RawMessage `json:"portals"`
	} `json:"reverse"`
}

// isLoopbackListen reports whether a listen address is one of the loopback
// values the panel accepts: 127.0.0.1, localhost or ::1. Anything else —
// including an empty host, which binds all interfaces — is not loopback.
func isLoopbackListen(listen string) bool {
	host := strings.TrimSpace(listen)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// net.SplitHostPort fails when there is no port (plain "127.0.0.1");
	// in that case host is already the bare address.
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// containsGeoIPPrivate reports whether a routing match list (the "ip" or
// "source" field, normally []string, occasionally a single string) mentions
// geoip:private.
//
// Besides the exact "geoip:private" form, several spellings that mean the
// same thing to Xray are treated as private (L-3, N-1):
//   - "ext:<file>:private" / "ext-ip:<file>:private" (an external geoip
//     file's private category; Xray accepts both prefixes);
//   - a literal CIDR whose range overlaps any private range
//     (e.g. "192.0.0.0/8" covers 192.168.0.0/16), not just one whose
//     network address is private;
//   - a bare IP, which Xray treats as a /32 (or /128) rule;
//   - a reverse "!X" entry, judged by its complement: it counts as
//     private unless X covers the whole private space.
//
// A catch-all "0.0.0.0/0" (or "::/0") is deliberately NOT treated as
// private: it matches everything, and rejecting every catch-all rule
// would break legitimate minimal configs.
func containsGeoIPPrivate(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, v := range list {
			if matchesPrivateEntry(v) {
				return true
			}
		}
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return matchesPrivateEntry(single)
	}
	return false
}

// privatePrefixes are the address ranges geoip:private covers (RFC 1918
// private, loopback, link-local, "this network"), used for CIDR overlap
// and bare-IP checks. CGNAT (100.64.0.0/10) and the reserved 240.0.0.0/4
// range are deliberately NOT included: Go's IsPrivate does not cover
// them, and whether geoip.dat counts them as private is unverified, so
// they stay out of this check's scope.
var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// matchesPrivateEntry reports whether one routing match entry means
// "private addresses" to Xray.
func matchesPrivateEntry(entry string) bool {
	v := strings.TrimSpace(entry)
	if v == "" {
		return false
	}
	// Reverse match: "!X" matches everything X does not. It sends
	// private traffic to the outbound unless X covers the whole
	// private space ("!geoip:private" is harmless and allowed;
	// "!geoip:cn" and "!10.0.0.0/8" are not).
	if strings.HasPrefix(v, "!") {
		return !coversAllPrivate(strings.TrimSpace(v[1:]))
	}
	if strings.EqualFold(v, "geoip:private") {
		return true
	}
	// ext:<file>:private / ext-ip:<file>:private — the category after
	// the last colon is what Xray looks up in the external geoip file.
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "ext:") || strings.HasPrefix(lower, "ext-ip:") {
		if idx := strings.LastIndex(v, ":"); idx >= 0 && strings.EqualFold(strings.TrimSpace(v[idx+1:]), "private") {
			return true
		}
	}
	// Literal CIDR: reject when the range overlaps any private range,
	// not just when its network address is private.
	if prefix, err := netip.ParsePrefix(v); err == nil {
		return cidrOverlapsPrivate(prefix)
	}
	// Bare IP: Xray treats it as a /32 (or /128) rule.
	if addr, err := netip.ParseAddr(v); err == nil {
		return isPrivateAddr(addr)
	}
	return false
}

// coversAllPrivate reports whether an entry matches the entire private
// address space, so that its reverse ("!entry") matches no private
// address at all. Only geoip:private (and its ext: spellings) and
// catch-all CIDRs qualify; a single CIDR can only cover all private
// addresses if it is a catch-all.
func coversAllPrivate(entry string) bool {
	v := strings.TrimSpace(entry)
	if strings.EqualFold(v, "geoip:private") {
		return true
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "ext:") || strings.HasPrefix(lower, "ext-ip:") {
		if idx := strings.LastIndex(v, ":"); idx >= 0 && strings.EqualFold(strings.TrimSpace(v[idx+1:]), "private") {
			return true
		}
	}
	if prefix, err := netip.ParsePrefix(v); err == nil {
		return prefix.Bits() == 0
	}
	return false
}

// cidrOverlapsPrivate reports whether a CIDR range overlaps any private
// range. A /0 catch-all is deliberately not treated as private.
func cidrOverlapsPrivate(prefix netip.Prefix) bool {
	if prefix.Bits() == 0 {
		return false // catch-all, see containsGeoIPPrivate
	}
	addr := prefix.Addr()
	if addr.Is4In6() {
		// IPv4-mapped IPv6 prefix: judge it in IPv4 space.
		if prefix.Bits() < 96 {
			// Shorter than the mapped /96 range: it necessarily spans
			// the whole mapped space, including private IPv4.
			return true
		}
		prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	prefix = prefix.Masked()
	for _, p := range privatePrefixes {
		if prefix.Overlaps(p) {
			return true
		}
	}
	return false
}

// isPrivateAddr reports whether a single address is private, loopback,
// link-local, or unspecified.
func isPrivateAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ruleMatchesOnlyAPIInbound reports whether a routing rule's inboundTag
// is exactly ["api"] — the built-in rule that carries the panel's own
// gRPC traffic from the api inbound to Commander. The field is normally
// a []string; a single string is accepted too. Anything else (absent,
// extra tags, unparseable) is not the built-in rule.
func ruleMatchesOnlyAPIInbound(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return len(list) == 1 && list[0] == "api"
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == "api"
	}
	return false
}

// allowedOutboundProtocols is every name Xray's outbound config loader
// registers (infra/conf outboundConfigLoader), aliases included: "direct"
// is freedom, "block" is blackhole. The loader lowercases the protocol
// and does an exact table lookup, so anything outside this set fails
// Xray startup anyway; rejecting it here (M-2, 2026-12-15 audit) keeps a
// future Xray outbound protocol from passing unchecked until the panel
// has reviewed it — the same trade-off as the inbound protocol
// allowlist (L-4). The panel UI offers a subset of these; loopback and
// the aliases only appear in hand-written templates.
var allowedOutboundProtocols = map[string]bool{
	"blackhole":   true,
	"block":       true,
	"direct":      true,
	"dns":         true,
	"freedom":     true,
	"http":        true,
	"hysteria":    true,
	"loopback":    true,
	"shadowsocks": true,
	"socks":       true,
	"trojan":      true,
	"vless":       true,
	"vmess":       true,
	"wireguard":   true,
}

// allowedTemplateInboundProtocols is every inbound protocol a
// hand-written template may use: the panel's own protocols plus
// "socks" (the panel's "mixed" covers it in the UI, but templates
// written by hand use the plain name). Forwarding/filesystem-class
// protocols (dokodemo-door, tun, masque) and anything unknown are
// rejected, mirroring allowedOutboundProtocols: a future Xray
// inbound protocol must be reviewed here before it can enter
// through a template or an imported database. The built-in api
// inbound's "tunnel" is the sole exception, checked separately.
var allowedTemplateInboundProtocols = map[string]bool{
	"http":        true,
	"hysteria":    true,
	"hysteria2":   true,
	"mixed":       true,
	"shadowsocks": true,
	"socks":       true,
	"trojan":      true,
	"vless":       true,
	"vmess":       true,
	"wireguard":   true,
}

// ValidateXrayJSONSafety deep-scans one JSON text (a full template, a
// merged runtime config, or a single inbound settings /
// streamSettings / sniffing blob from the database) for
// configuration-layer escape hatches that can hide at any depth and
// that the modelled checks in validateXrayConfig cannot see:
//
//   - any "dialerProxy" key whose value is "api": sockopt.dialerProxy
//     dials through another outbound handler by tag, and Commander
//     registers itself as the "api" handler, so dialerProxy="api"
//     hands proxy traffic to the unauthenticated gRPC API exactly
//     like loopback -> api does. It appears under
//     streamSettings.sockopt in a template, but at the root of a DB
//     inbound's streamSettings blob ("sockopt" is a direct child
//     there), and can nest inside finalmask and elsewhere — hence
//     the key is matched wherever it appears. dialerProxy to any
//     other tag (a normal proxy chain) is untouched.
//   - a non-empty "script" under a "routing" or "dns" object: the
//     Lua scripting hooks can rewrite routing/DNS decisions and
//     return the api outbound; the panel has no UI for them.
//   - the xdrive transport: "network":"xdrive" or any
//     "xdriveSettings" key. It maps a local path as a transport
//     (directory creation, file read/write/delete); the panel does
//     not offer it.
//
// Field names are compared case-sensitively, as Xray's JSON loader
// does; tag values are exact ("api" only — "API" names no handler).
func ValidateXrayJSONSafety(raw string) error {
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return scanXrayJSONSafety(value, "")
}

func scanXrayJSONSafety(value any, parentKey string) error {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			if err := scanXrayJSONSafety(item, parentKey); err != nil {
				return err
			}
		}
	case map[string]any:
		if _, ok := v["xdriveSettings"]; ok {
			return fmt.Errorf("xray configuration must not contain xdriveSettings")
		}
		if dialerProxy, ok := v["dialerProxy"].(string); ok && dialerProxy == "api" {
			return fmt.Errorf("xray dialerProxy must not target the api outbound")
		}
		if network, ok := v["network"].(string); ok && strings.EqualFold(strings.TrimSpace(network), "xdrive") {
			return fmt.Errorf("xray configuration must not use the xdrive transport")
		}
		if parentKey == "routing" || parentKey == "dns" {
			if script, ok := v["script"]; ok && !isEmptyJSONValue(script) {
				return fmt.Errorf("xray %s.script must be empty or absent", parentKey)
			}
		}
		for key, item := range v {
			if err := scanXrayJSONSafety(item, key); err != nil {
				return err
			}
		}
	}
	return nil
}

// isEmptyJSONValue reports whether a decoded JSON value carries no
// content: null, a blank string, or an empty array/object.
func isEmptyJSONValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// allowedAPIServices is the api.services allowlist: the three
// services the shipped template enables and the panel uses
// (Handler/Stats) or has always shipped (Logger). Any other
// Commander service (routing, observatory, ...) widens the
// unauthenticated loopback gRPC surface beyond what has been
// reviewed, so it is rejected until added here deliberately. A
// missing or empty services list stays allowed: it only ever
// narrows the surface.
var allowedAPIServices = map[string]bool{
	"HandlerService": true,
	"LoggerService":  true,
	"StatsService":   true,
}

func validateAPIServices(raw string) error {
	var root map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		return fmt.Errorf("xray template config invalid: %w", err)
	}
	apiValue, ok := root["api"]
	if !ok || apiValue == nil {
		return nil
	}
	apiObject, ok := apiValue.(map[string]any)
	if !ok {
		return fmt.Errorf("xray api must be an object")
	}
	servicesValue, ok := apiObject["services"]
	if !ok || servicesValue == nil {
		return nil
	}
	services, ok := servicesValue.([]any)
	if !ok {
		return fmt.Errorf("xray api.services must be an array")
	}
	for _, item := range services {
		service, ok := item.(string)
		if !ok || !allowedAPIServices[service] {
			return fmt.Errorf("xray api.services contains unsupported service %v", item)
		}
	}
	return nil
}

// validateFreedomFirewallPrivateAllow rejects a freedom/direct
// outbound whose firewall explicitly allows geoip:private traffic.
// The routing check already refuses a geoip:private rule routed
// anywhere but "blocked"; an explicit allow-private firewall rule on
// the direct outbound is the same intent expressed one layer down,
// and combined with a catch-all rule above the blocked rule (which
// the routing check cannot see) it re-opens the private-network
// path. Block rules and allow rules for public ranges are untouched,
// as is a firewall with no ip matcher (plain direct semantics).
func validateFreedomFirewallPrivateAllow(settings json.RawMessage) error {
	if len(settings) == 0 {
		return nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(settings, &object); err != nil {
		return err
	}
	firewallRaw, ok := object["firewall"]
	if !ok || len(firewallRaw) == 0 {
		return nil
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(firewallRaw, &rules); err != nil {
		return fmt.Errorf("xray freedom firewall must be an array: %w", err)
	}
	for i, rule := range rules {
		var action string
		if raw, ok := rule["action"]; ok {
			if err := json.Unmarshal(raw, &action); err != nil {
				return fmt.Errorf("xray freedom firewall rule %d has invalid action: %w", i, err)
			}
		}
		if action != "allow" {
			continue
		}
		if raw, ok := rule["ip"]; ok && containsGeoIPPrivate(raw) {
			return fmt.Errorf("xray freedom firewall rule %d must not allow geoip:private traffic", i)
		}
	}
	return nil
}

func validateXrayConfig(raw string, checkInboundProtocols bool) error {
	var cfg xrayTemplateCheck
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("xray template config invalid: %w", err)
	}

	// Deep scan for the escape hatches the modelled struct above
	// cannot see (dialerProxy="api" at any depth, routing/dns Lua
	// script, xdrive), plus the api.services allowlist. Both run for
	// the template and the merged runtime config alike: the runtime
	// config is where DB inbounds' streamSettings land.
	if err := ValidateXrayJSONSafety(raw); err != nil {
		return err
	}
	if err := validateAPIServices(raw); err != nil {
		return err
	}

	// H1: log paths must stay inside the panel log folder.
	if err := ValidateXrayLogPaths(cfg.Log.Access, cfg.Log.Error); err != nil {
		return err
	}

	// H-2 (2026-12-15 audit): the api section itself was never checked.
	// Commander registers itself as the outbound handler for api.tag and,
	// when api.listen is set, binds the unauthenticated gRPC API directly
	// on that address without any inbound. A renamed tag also slips past
	// every check below that hardcodes "api" (api inbound listen, loopback
	// target, stats routing), while the panel's own API client keeps
	// using "api" — so a rename only breaks stats and opens the bypass.
	// Require the exact tag the panel hardcodes, and no listen address:
	// the panel reaches Commander through the loopback api inbound only.
	// An absent api section means no Commander at all and stays allowed.
	if cfg.API != nil {
		if cfg.API.Tag != "api" {
			return fmt.Errorf("xray api tag must be \"api\", got %q", cfg.API.Tag)
		}
		if strings.TrimSpace(cfg.API.Listen) != "" {
			return fmt.Errorf("xray api must not set listen (got %q); the panel reaches the api through the loopback api inbound", cfg.API.Listen)
		}
	}

	// H-3: the api inbound exposes an unauthenticated gRPC API. It must
	// bind loopback only; an empty listen is rejected because Xray treats
	// empty as 0.0.0.0.
	//
	// L-11 (2026-12-15 audit): at most one api inbound. The runtime
	// (xray.Process.effectiveConfig) rewrites only the first api
	// inbound's port to the per-start ephemeral port; a second one would
	// keep its fixed template port, a known loopback entrance to the
	// gRPC API that defeats the ephemeral-port defence. Rejecting the
	// duplicate here covers template save, DB import and runtime start.
	apiInbounds := 0
	for _, inbound := range cfg.Inbounds {
		if inbound.Tag != "api" {
			continue
		}
		apiInbounds++
		if apiInbounds > 1 {
			return fmt.Errorf("xray template must not contain more than one api inbound")
		}
		if !isLoopbackListen(inbound.Listen) {
			return fmt.Errorf("xray api inbound must listen on 127.0.0.1 only, got %q", inbound.Listen)
		}
	}

	// H-7 (template only): inbound protocol allowlist. The runtime
	// check skips this because panel-managed (DB) inbounds may use
	// "tunnel" and the other panel protocols; a hand-written template
	// gets the allowlist, with tunnel reserved for the built-in api
	// inbound (the shipped default template uses tunnel for api,
	// pointing at 127.0.0.1 — a retargeted api tunnel is rejected).
	if checkInboundProtocols {
		for _, inbound := range cfg.Inbounds {
			protocol := strings.ToLower(strings.TrimSpace(inbound.Protocol))
			if protocol == "tunnel" {
				if inbound.Tag != "api" {
					return fmt.Errorf("xray template must not contain a tunnel inbound (tag %q); only the built-in api inbound may use tunnel", inbound.Tag)
				}
				if len(inbound.Settings) > 0 {
					var settings struct {
						Address string `json:"address"`
					}
					if err := json.Unmarshal(inbound.Settings, &settings); err != nil {
						return fmt.Errorf("xray api inbound has invalid settings: %w", err)
					}
					if addr := strings.TrimSpace(settings.Address); addr != "" && !isLoopbackListen(addr) {
						return fmt.Errorf("xray api tunnel inbound must forward to a loopback address, got %q", addr)
					}
				}
				continue
			}
			if !allowedTemplateInboundProtocols[protocol] {
				return fmt.Errorf("xray template inbound (tag %q) uses unsupported protocol %q", inbound.Tag, inbound.Protocol)
			}
		}
	}

	// H-7: a freedom outbound with redirect rewrites traffic to a fixed
	// address. The shipped default has "redirect": "".
	//
	// M-2 (2026-12-15 audit): Xray registers "direct" as an alias for
	// freedom, so checking only the "freedom" name let
	// {"protocol":"direct","settings":{"redirect":...}} through. Both
	// names get the redirect check, and the protocol allowlist above
	// closes the alias class as a whole.
	//
	// H-1: a loopback outbound re-dispatches traffic into another
	// inbound by tag. Pointing it at the "api" inbound hands any
	// unauthenticated proxy user the unauthenticated Xray gRPC API
	// (HandlerService: AddUser/RemoveUser/AddInbound/...), bypassing
	// both the geoip:private -> blocked rule and the per-start ephemeral
	// API port (no TCP port is involved). Reject loopback -> api; a
	// loopback outbound whose target cannot be verified (unparseable or
	// missing settings) is rejected too, fail closed.
	for _, outbound := range cfg.Outbounds {
		if !allowedOutboundProtocols[strings.ToLower(outbound.Protocol)] {
			return fmt.Errorf("xray outbound (tag %q) uses unsupported protocol %q", outbound.Tag, outbound.Protocol)
		}
		switch {
		case strings.EqualFold(outbound.Protocol, "freedom") || strings.EqualFold(outbound.Protocol, "direct"):
			if len(outbound.Settings) == 0 {
				continue
			}
			var settings struct {
				Redirect string `json:"redirect"`
			}
			if err := json.Unmarshal(outbound.Settings, &settings); err != nil {
				return fmt.Errorf("xray %s outbound has invalid settings: %w", outbound.Protocol, err)
			}
			if strings.TrimSpace(settings.Redirect) != "" {
				return fmt.Errorf("xray %s outbound must not set redirect (got %q)", outbound.Protocol, settings.Redirect)
			}
			if err := validateFreedomFirewallPrivateAllow(outbound.Settings); err != nil {
				return err
			}
		case strings.EqualFold(outbound.Protocol, "loopback"):
			if len(outbound.Settings) == 0 {
				return fmt.Errorf("xray loopback outbound (tag %q) has no settings; its target inbound cannot be verified", outbound.Tag)
			}
			var settings struct {
				InboundTag string `json:"inboundTag"`
			}
			if err := json.Unmarshal(outbound.Settings, &settings); err != nil {
				return fmt.Errorf("xray loopback outbound (tag %q) has invalid settings: %w", outbound.Tag, err)
			}
			if target := strings.TrimSpace(settings.InboundTag); strings.EqualFold(target, "api") {
				return fmt.Errorf("xray loopback outbound (tag %q) must not target the api inbound", outbound.Tag)
			} else if target == "" {
				return fmt.Errorf("xray loopback outbound (tag %q) has no inboundTag; its target inbound cannot be verified", outbound.Tag)
			}
		}
	}

	// H-7: metrics.listen exposes unauthenticated Prometheus metrics.
	if strings.TrimSpace(cfg.Metrics.Listen) != "" && !isLoopbackListen(cfg.Metrics.Listen) {
		return fmt.Errorf("xray metrics must listen on 127.0.0.1 only, got %q", cfg.Metrics.Listen)
	}

	// H-7: reverse bridges/portals expose internal TCP services.
	if len(cfg.Reverse.Bridges) > 0 || len(cfg.Reverse.Portals) > 0 {
		return fmt.Errorf("xray template must not contain a reverse section")
	}

	// H-1 (2026-12-15 audit): Commander registers itself as the outbound
	// handler for the api tag (replacing any template outbound with that
	// tag), so routing traffic to outboundTag "api" delivers it to the
	// unauthenticated gRPC API — the same hole the loopback check above
	// closes, reached through plain routing instead. Balancers reach it
	// too: Xray's balancer Select prefix-matches selectors against every
	// registered handler tag, Commander included, and fallbackTag is a
	// direct tag reference. Tag matching in Xray is exact and
	// case-sensitive, and the api tag is pinned to "api" above, so these
	// checks compare exactly: a selector is dangerous iff it is a prefix
	// of "api" (including ""), which leaves selectors like "A" or "api2"
	// — they cannot match the "api" handler — alone.
	for _, balancer := range cfg.Routing.Balancers {
		if balancer.FallbackTag == "api" {
			return fmt.Errorf("xray balancer %q must not use the api outbound as fallbackTag", balancer.Tag)
		}
		for _, selector := range balancer.Selector {
			if strings.HasPrefix("api", selector) {
				return fmt.Errorf("xray balancer %q selector %q can select the api outbound", balancer.Tag, selector)
			}
		}
	}

	// H-7: routing must keep geoip:private traffic blocked. Only the
	// positively identifiable case is rejected: a rule that matches
	// geoip:private but routes it somewhere other than "blocked".
	// A routing section with no geoip:private rule at all is allowed —
	// see the doc comment on ValidateXrayTemplateConfig.
	//
	// L-3: a balancerTag on such a rule defeats the check — Xray's
	// Rule.GetTag() prefers the balancer's pick over outboundTag, so a
	// rule that "looks" blocked can still send private traffic to a
	// direct balancer. Any balancerTag on a private-matching rule is
	// rejected outright.
	for i, rule := range cfg.Routing.Rules {
		// H-1: only the built-in rule (exactly inboundTag ["api"]) may
		// route to the api outbound; that traffic originates from the
		// loopback api inbound itself. Any other rule selecting user
		// traffic into Commander is rejected, whatever else it matches.
		if rule.OutboundTag == "api" && !ruleMatchesOnlyAPIInbound(rule.InboundTag) {
			return fmt.Errorf("xray routing rule %d sends traffic to the api outbound; only the built-in api inbound rule may do that", i)
		}
		if !containsGeoIPPrivate(rule.IP) && !containsGeoIPPrivate(rule.Source) {
			continue
		}
		if strings.TrimSpace(rule.BalancerTag) != "" {
			return fmt.Errorf("xray routing rule %d matches geoip:private traffic but uses balancer %q; a balancer can override the blocked outbound", i, rule.BalancerTag)
		}
		if rule.OutboundTag != "blocked" {
			return fmt.Errorf("xray routing rule %d sends geoip:private traffic to %q instead of \"blocked\"", i, rule.OutboundTag)
		}
	}

	return nil
}
