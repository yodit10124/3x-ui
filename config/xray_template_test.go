package config

import (
	"os"
	"path/filepath"
	"testing"
)

// H-3 / H-7: the shared template validator used by the save path
// (web/service.CheckXrayConfig), the import path
// (database.ValidateImportedXrayConfig) and xray.Process.Start()
// (via ValidateXrayRuntimeConfig).
func TestValidateXrayTemplateConfig(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("XUI_LOG_FOLDER", logDir)
	goodLog := `"access": "` + filepath.Join(logDir, "access.log") + `", "error": "` + filepath.Join(logDir, "error.log") + `"`

	// The shipped default template must always pass.
	raw, err := os.ReadFile(filepath.Join("..", "web", "service", "config.json"))
	if err != nil {
		t.Fatalf("read default template: %v", err)
	}
	if err := ValidateXrayTemplateConfig(string(raw)); err != nil {
		t.Fatalf("default template should pass, got %v", err)
	}
	if err := ValidateXrayRuntimeConfig(string(raw)); err != nil {
		t.Fatalf("default template should pass runtime validation, got %v", err)
	}

	cases := []struct {
		name    string
		cfg     string
		wantErr bool
	}{
		{"empty config", `{}`, false},
		{"no routing at all", `{"log": {` + goodLog + `}}`, false},
		{"benign log paths", `{"log": {` + goodLog + `}}`, false},
		{"malicious log path", `{"log": {"access": "/tmp/evil.log"}}`, true},
		{"invalid json", `not json`, true},

		// H-3: api inbound listen.
		{"api listen 127.0.0.1", `{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, false},
		{"api listen localhost", `{"inbounds": [{"tag": "api", "listen": "localhost", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, false},
		{"api listen ::1", `{"inbounds": [{"tag": "api", "listen": "::1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, false},
		{"api listen empty is 0.0.0.0", `{"inbounds": [{"tag": "api", "port": 62789}]}`, true},
		{"api listen empty string", `{"inbounds": [{"tag": "api", "listen": "", "port": 62789}]}`, true},
		{"api listen 0.0.0.0", `{"inbounds": [{"tag": "api", "listen": "0.0.0.0", "port": 62789}]}`, true},
		{"non-api inbound may listen anywhere", `{"inbounds": [{"tag": "vless", "listen": "0.0.0.0", "port": 443, "protocol": "vless"}]}`, false},

		// H-7: metrics.
		{"metrics loopback", `{"metrics": {"listen": "127.0.0.1:11111"}}`, false},
		{"metrics localhost", `{"metrics": {"listen": "localhost:11111"}}`, false},
		{"metrics empty", `{"metrics": {}}`, false},
		{"metrics 0.0.0.0", `{"metrics": {"listen": "0.0.0.0:11111"}}`, true},
		{"metrics empty host binds all", `{"metrics": {"listen": ":11111"}}`, true},

		// H-7: reverse.
		{"reverse empty object", `{"reverse": {}}`, false},
		{"reverse empty arrays", `{"reverse": {"bridges": [], "portals": []}}`, false},
		{"reverse bridge", `{"reverse": {"bridges": [{"tag": "b", "domain": "x"}]}}`, true},
		{"reverse portal", `{"reverse": {"portals": [{"tag": "p", "domain": "x"}]}}`, true},

		// H-7: routing geoip:private.
		{"routing private blocked", `{"routing": {"rules": [{"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]}]}}`, false},
		{"routing private to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["geoip:private"]}]}}`, true},
		{"routing private via source", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "source": ["geoip:private"]}]}}`, true},
		{"routing private via balancer", `{"routing": {"rules": [{"type": "field", "balancerTag": "b", "ip": ["geoip:private"]}]}}`, true},
		{"routing without any private rule", `{"routing": {"rules": [{"type": "field", "outboundTag": "blocked", "protocol": ["bittorrent"]}]}}`, false},
		{"routing empty rules", `{"routing": {"rules": []}}`, false},

		// L-3: geoip:private check bypasses.
		{"routing private blocked via balancer still rejected", `{"routing": {"rules": [{"type": "field", "outboundTag": "blocked", "balancerTag": "b-direct", "ip": ["geoip:private"]}]}}`, true},
		{"routing literal private CIDR to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]}]}}`, true},
		{"routing literal private CIDR via source", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "source": ["192.168.1.0/24"]}]}}`, true},
		{"routing ext geoip private to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["ext:geoip.dat:private"]}]}}`, true},
		{"routing ext geoip other category allowed", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["ext:geoip.dat:cn"]}]}}`, false},
		{"routing public CIDR to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["8.8.8.8/32"]}]}}`, false},
		{"routing catch-all CIDR to direct allowed", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["0.0.0.0/0"]}]}}`, false},
		{"routing private CIDR to blocked", `{"routing": {"rules": [{"type": "field", "outboundTag": "blocked", "ip": ["10.0.0.0/8"]}]}}`, false},

		// N-1: L-3 residual bypasses.
		{"routing ext-ip geoip private to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["ext-ip:geoip.dat:private"]}]}}`, true},
		{"routing ext-ip geoip private uppercase", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["EXT-IP:GEOIP.DAT:PRIVATE"]}]}}`, true},
		{"routing bare private IP to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["10.0.0.1", "192.168.1.5"]}]}}`, true},
		{"routing bare public IP to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["8.8.8.8"]}]}}`, false},
		{"routing reverse private CIDR to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["!10.0.0.0/8"]}]}}`, true},
		{"routing reverse geoip cn to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["!geoip:cn"]}]}}`, true},
		{"routing reverse geoip private harmless", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["!geoip:private"]}]}}`, false},
		{"routing reverse catch-all harmless", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["!0.0.0.0/0"]}]}}`, false},
		{"routing overlapping CIDR to direct", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["192.0.0.0/8", "128.0.0.0/2", "169.0.0.0/8", "fe00::/7"]}]}}`, true},
		{"routing private CIDR with host bits", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["10.1.2.3/8"]}]}}`, true},
		{"routing zero-prefix CIDR allowed", `{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["10.0.0.0/0"]}]}}`, false},

		// H-7: freedom.redirect.
		{"freedom redirect empty", `{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"redirect": ""}}]}`, false},
		{"freedom redirect set", `{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:8080"}}]}`, true},
		{"freedom no settings", `{"outbounds": [{"tag": "direct", "protocol": "freedom"}]}`, false},
		{"non-freedom outbound untouched", `{"outbounds": [{"tag": "x", "protocol": "blackhole", "settings": {}}]}`, false},

		// M-2 (2026-12-15 audit): "direct" is Xray's alias for freedom
		// and gets the same redirect check; outbound protocols are
		// allowlisted to the loader's registered names.
		{"direct alias redirect set", `{"outbounds": [{"tag": "d2", "protocol": "direct", "settings": {"redirect": "127.0.0.1:2053"}}]}`, true},
		{"direct alias redirect empty", `{"outbounds": [{"tag": "d2", "protocol": "direct", "settings": {"redirect": ""}}]}`, false},
		{"direct alias no settings", `{"outbounds": [{"tag": "d2", "protocol": "direct"}]}`, false},
		{"DIRECT uppercase redirect set", `{"outbounds": [{"tag": "d2", "protocol": "DIRECT", "settings": {"redirect": "127.0.0.1:2053"}}]}`, true},
		{"block alias allowed", `{"outbounds": [{"tag": "b", "protocol": "block", "settings": {}}]}`, false},
		{"all loader protocols allowed", `{"outbounds": [{"tag": "a", "protocol": "vmess"}, {"tag": "b", "protocol": "vless"}, {"tag": "c", "protocol": "trojan"}, {"tag": "d", "protocol": "shadowsocks"}, {"tag": "e", "protocol": "socks"}, {"tag": "f", "protocol": "http"}, {"tag": "g", "protocol": "wireguard"}, {"tag": "h", "protocol": "hysteria"}, {"tag": "i", "protocol": "dns"}]}`, false},
		{"unknown outbound protocol", `{"outbounds": [{"tag": "x", "protocol": "tun"}]}`, true},
		{"empty outbound protocol", `{"outbounds": [{"tag": "x"}]}`, true},
		{"outbound protocol with spaces", `{"outbounds": [{"tag": "x", "protocol": " freedom "}]}`, true},

		// L-11 (2026-12-15 audit): duplicate api inbounds keep a fixed
		// template port on the second one.
		{"duplicate api inbounds", `{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}, {"tag": "api", "listen": "127.0.0.1", "port": 62790, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, true},
		{"api plus other inbound", `{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}, {"tag": "vless-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless"}]}`, false},

		// H-1: loopback outbound must not target the api inbound.
		{"loopback to api", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "api"}}]}`, true},
		{"loopback to API case-insensitive", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "API"}}]}`, true},
		{"loopback to api with spaces", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": " api "}}]}`, true},
		{"loopback to other inbound", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "vless-in"}}]}`, false},
		{"loopback invalid settings", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": "{bad json"}}]}`, true},
		{"loopback no settings", `{"outbounds": [{"tag": "lb", "protocol": "loopback"}]}`, true},
		{"loopback no inboundTag", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {}}]}`, true},

		// H-7: forwarding-class inbounds in the template.
		{"api tunnel loopback (default)", `{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, false},
		{"api tunnel retargeted", `{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "192.168.1.1"}}]}`, true},
		{"non-api tunnel inbound", `{"inbounds": [{"tag": "tun1", "listen": "127.0.0.1", "port": 10000, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`, true},
		{"dokodemo-door inbound", `{"inbounds": [{"tag": "dd", "listen": "127.0.0.1", "port": 10001, "protocol": "dokodemo-door", "settings": {"address": "8.8.8.8", "port": 53}}]}`, true},

		// H-2 (2026-12-15 audit): the api section itself.
		{"api section default", `{"api": {"tag": "api", "services": ["HandlerService", "LoggerService", "StatsService"]}}`, false},
		{"api listen all interfaces", `{"api": {"tag": "api", "listen": "0.0.0.0:62789", "services": ["HandlerService"]}}`, true},
		{"api listen loopback still rejected", `{"api": {"tag": "api", "listen": "127.0.0.1:62789", "services": ["HandlerService"]}}`, true},
		{"api listen unix socket", `{"api": {"tag": "api", "listen": "/tmp/api.sock", "services": ["HandlerService"]}}`, true},
		{"api tag renamed", `{"api": {"tag": "mgmt", "services": ["HandlerService"]}}`, true},
		{"api tag uppercase", `{"api": {"tag": "API", "services": ["HandlerService"]}}`, true},
		{"api tag empty", `{"api": {"services": ["HandlerService"]}}`, true},
		{"api tag renamed with matching inbound", `{"api": {"tag": "mgmt", "services": ["HandlerService"]}, "inbounds": [{"tag": "mgmt", "listen": "0.0.0.0", "port": 62789, "protocol": "socks"}], "outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "mgmt"}}], "routing": {"rules": [{"type": "field", "inboundTag": ["mgmt"], "outboundTag": "mgmt"}]}}`, true},

		// H-1 (2026-12-15 audit): routing into the api outbound.
		// Commander registers itself as the "api" outbound handler, so
		// these rules deliver proxy traffic to the gRPC API.
		{"built-in api rule", `{"routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}}`, false},
		{"built-in api rule string inboundTag", `{"routing": {"rules": [{"type": "field", "inboundTag": "api", "outboundTag": "api"}]}}`, false},
		{"domain rule to api", `{"routing": {"rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "api"}]}}`, true},
		{"inbound rule to api", `{"routing": {"rules": [{"type": "field", "inboundTag": ["vless-in"], "outboundTag": "api"}]}}`, true},
		{"api plus other inbound to api", `{"routing": {"rules": [{"type": "field", "inboundTag": ["api", "vless-in"], "outboundTag": "api"}]}}`, true},
		{"catch-all rule to api", `{"routing": {"rules": [{"type": "field", "outboundTag": "api"}]}}`, true},
		{"loopback plus rule to api", `{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "relay-in"}}], "routing": {"rules": [{"type": "field", "inboundTag": ["relay-in"], "outboundTag": "api"}]}}`, true},
		{"rule to API uppercase is a different handler", `{"routing": {"rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "API"}]}}`, false},
		{"balancer selector api", `{"routing": {"balancers": [{"tag": "b1", "selector": ["api"]}], "rules": [{"type": "field", "domain": ["example.com"], "balancerTag": "b1"}]}}`, true},
		{"balancer selector prefix a", `{"routing": {"balancers": [{"tag": "b1", "selector": ["a"]}], "rules": [{"type": "field", "balancerTag": "b1"}]}}`, true},
		{"balancer selector prefix ap", `{"routing": {"balancers": [{"tag": "b1", "selector": ["ap"]}]}}`, true},
		{"balancer selector empty matches all", `{"routing": {"balancers": [{"tag": "b1", "selector": [""]}]}}`, true},
		{"balancer fallbackTag api", `{"routing": {"balancers": [{"tag": "b1", "selector": ["direct"], "fallbackTag": "api"}]}}`, true},
		{"balancer selector api2 cannot match api", `{"routing": {"balancers": [{"tag": "b1", "selector": ["api2"]}], "rules": [{"type": "field", "balancerTag": "b1"}]}}`, false},
		{"balancer selector uppercase A cannot match api", `{"routing": {"balancers": [{"tag": "b1", "selector": ["A1", "A2"]}], "rules": [{"type": "field", "balancerTag": "b1"}]}}`, false},
		{"balancer benign", `{"routing": {"balancers": [{"tag": "b1", "selector": ["direct", "proxy"], "fallbackTag": "direct"}], "rules": [{"type": "field", "domain": ["example.com"], "balancerTag": "b1"}]}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateXrayTemplateConfig(tc.cfg)
			if tc.wantErr && err == nil {
				t.Errorf("expected rejection, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("expected pass, got %v", err)
			}
		})
	}
}

// The runtime check (used by xray.Process.Start on the merged config)
// skips only the inbound-protocol rule: panel-managed DB inbounds may
// legitimately use "tunnel". Everything else must behave identically.
func TestValidateXrayRuntimeConfig(t *testing.T) {
	dbTunnel := `{"inbounds": [{"tag": "tun1", "listen": "0.0.0.0", "port": 10000, "protocol": "tunnel", "settings": {"address": "8.8.8.8", "port": 53}}]}`
	if err := ValidateXrayTemplateConfig(dbTunnel); err == nil {
		t.Fatalf("template check should reject a non-api tunnel inbound")
	}
	if err := ValidateXrayRuntimeConfig(dbTunnel); err != nil {
		t.Fatalf("runtime check should allow a panel-managed tunnel inbound, got %v", err)
	}

	// But the runtime check still closes the api / metrics / routing holes.
	for _, cfg := range []string{
		`{"inbounds": [{"tag": "api", "port": 62789}]}`, // empty listen
		`{"inbounds": [{"tag": "api", "listen": "0.0.0.0", "port": 62789}]}`,
		`{"metrics": {"listen": "0.0.0.0:11111"}}`,
		`{"reverse": {"bridges": [{"tag": "b"}]}}`,
		`{"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["geoip:private"]}]}}`,
		`{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:8080"}}]}`,
		`{"outbounds": [{"tag": "lb", "protocol": "loopback", "settings": {"inboundTag": "api"}}]}`,
		`{"log": {"access": "/tmp/evil.log"}}`,
		`{"api": {"tag": "api", "listen": "0.0.0.0:62789"}}`,
		`{"api": {"tag": "mgmt"}}`,
		`{"routing": {"rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "api"}]}}`,
		`{"routing": {"balancers": [{"tag": "b1", "selector": ["api"]}]}}`,
		`{"outbounds": [{"tag": "d2", "protocol": "direct", "settings": {"redirect": "127.0.0.1:2053"}}]}`,
		`{"outbounds": [{"tag": "x", "protocol": "tun"}]}`,
		`{"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}, {"tag": "api", "listen": "127.0.0.1", "port": 62790}]}`,
	} {
		if err := ValidateXrayRuntimeConfig(cfg); err == nil {
			t.Errorf("runtime check should reject: %s", cfg)
		}
	}
}

// Deep-scan hardening: dialerProxy="api" at any depth, routing/dns
// Lua script, xdrive transport, api.services allowlist, template
// inbound protocol allowlist, freedom firewall allow-private.
// Normal configurations (dialerProxy to a real outbound, WARP local
// socks, finalmask, empty script/services) must keep passing.
func TestValidateXrayDeepScan(t *testing.T) {
	cases := []struct {
		name    string
		cfg     string
		wantErr bool
	}{
		{"dialerProxy api in outbound streamSettings", `{"outbounds": [{"tag": "x", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "api"}}}]}`, true},
		{"dialerProxy api at streamSettings root (DB inbound blob shape)", `{"network": "tcp", "sockopt": {"dialerProxy": "api"}}`, true},
		{"dialerProxy api nested in finalmask", `{"outbounds": [{"tag": "x", "protocol": "freedom", "streamSettings": {"finalmask": {"udp": [{"type": "noise", "settings": {"sockopt": {"dialerProxy": "api"}}}]}}}]}`, true},
		{"dialerProxy to normal outbound", `{"outbounds": [{"tag": "x", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "warp-out"}}}]}`, false},
		{"routing script", `{"routing": {"script": "return 'api'"}}`, true},
		{"dns script", `{"dns": {"script": "function f() end"}}`, true},
		{"empty routing script", `{"routing": {"script": ""}}`, false},
		{"xdrive network", `{"inbounds": [{"tag": "x", "protocol": "vless", "streamSettings": {"network": "xdrive"}}]}`, true},
		{"xdriveSettings key", `{"outbounds": [{"tag": "x", "protocol": "vless", "streamSettings": {"xdriveSettings": {"path": "/tmp"}}}]}`, true},
		{"normal network", `{"inbounds": [{"tag": "x", "protocol": "vless", "streamSettings": {"network": "ws"}}]}`, false},
		{"api services allowlisted", `{"api": {"tag": "api", "services": ["HandlerService", "LoggerService", "StatsService"]}}`, false},
		{"api services empty", `{"api": {"tag": "api", "services": []}}`, false},
		{"api services unknown", `{"api": {"tag": "api", "services": ["HandlerService", "RoutingService"]}}`, true},
		{"template inbound tun", `{"inbounds": [{"tag": "x", "protocol": "tun"}]}`, true},
		{"template inbound masque", `{"inbounds": [{"tag": "x", "protocol": "masque"}]}`, true},
		{"template inbound dokodemo-door", `{"inbounds": [{"tag": "x", "protocol": "dokodemo-door"}]}`, true},
		{"template inbound unknown protocol", `{"inbounds": [{"tag": "x", "protocol": "unknown"}]}`, true},
		{"template inbound socks", `{"inbounds": [{"tag": "x", "protocol": "socks"}]}`, false},
		{"template inbound hysteria2", `{"inbounds": [{"tag": "x", "protocol": "hysteria2"}]}`, false},
		{"template inbound mixed", `{"inbounds": [{"tag": "x", "protocol": "mixed"}]}`, false},
		{"freedom firewall allow private", `{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow", "ip": ["geoip:private"]}]}}]}`, true},
		{"direct firewall allow private CIDR", `{"outbounds": [{"tag": "direct", "protocol": "direct", "settings": {"firewall": [{"action": "allow", "ip": ["192.168.0.0/16"]}]}}]}`, true},
		{"freedom firewall block private", `{"outbounds": [{"tag": "blocked", "protocol": "freedom", "settings": {"firewall": [{"action": "block", "ip": ["geoip:private"]}]}}]}`, false},
		{"freedom firewall allow public", `{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow", "ip": ["8.8.8.8/32"]}]}}]}`, false},
		{"warp local socks outbound", `{"outbounds": [{"tag": "warp", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]}}]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateXrayTemplateConfig(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got pass")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected pass, got %v", err)
			}
		})
	}

	// Runtime validation must still allow DB tunnel inbounds, but
	// the deep scan applies there too.
	if err := ValidateXrayRuntimeConfig(`{"inbounds": [{"tag": "panel", "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}]}`); err != nil {
		t.Fatalf("runtime tunnel inbound should pass, got %v", err)
	}
	if err := ValidateXrayRuntimeConfig(`{"inbounds": [{"tag": "panel", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "api"}}}]}`); err == nil {
		t.Fatalf("runtime dialerProxy api should be rejected")
	}
	// Standalone blob scan (DB inbound settings/streamSettings).
	if err := ValidateXrayJSONSafety(`{"clients": [], "sockopt": {"dialerProxy": "api"}}`); err == nil {
		t.Fatalf("blob dialerProxy api should be rejected")
	}
	if err := ValidateXrayJSONSafety(`{"network": "tcp", "sockopt": {"dialerProxy": "warp-out"}}`); err != nil {
		t.Fatalf("blob normal dialerProxy should pass, got %v", err)
	}
}
