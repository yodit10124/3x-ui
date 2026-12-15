package model

import (
	"encoding/json"
	"testing"
)

func TestIsHysteria(t *testing.T) {
	cases := []struct {
		in   Protocol
		want bool
	}{
		{Hysteria, true},
		{Hysteria2, true},
		{VLESS, false},
		{Shadowsocks, false},
		{Protocol(""), false},
		{Protocol("hysteria3"), false},
	}
	for _, c := range cases {
		if got := IsHysteria(c.in); got != c.want {
			t.Errorf("IsHysteria(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// L-12 (2026-12-15 audit): GenXrayInboundConfig must JSON-escape the
// listen value. A listen containing a quote used to break out of the
// hand-quoted string and inject arbitrary fields into the merged
// runtime config; now it round-trips as one plain string.
func TestGenXrayInboundConfigListenEscaping(t *testing.T) {
	cases := []struct {
		listen string
		want   string
	}{
		{"", "0.0.0.0"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{`127.0.0.1", "protocol": "tunnel`, `127.0.0.1", "protocol": "tunnel`},
		{`a"b\c`, `a"b\c`},
		{"line\nbreak", "line\nbreak"},
	}
	for _, c := range cases {
		in := &Inbound{Listen: c.listen, Port: 443, Protocol: VLESS, Tag: "t"}
		cfg := in.GenXrayInboundConfig()
		var got string
		if err := json.Unmarshal(cfg.Listen, &got); err != nil {
			t.Errorf("listen %q: generated RawMessage %s is not a JSON string: %v", c.listen, cfg.Listen, err)
			continue
		}
		if got != c.want {
			t.Errorf("listen %q: round-trip = %q, want %q", c.listen, got, c.want)
		}
		// The whole inbound object must stay valid JSON with the
		// protocol the model carries, not an injected one.
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal inbound config: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Errorf("listen %q: inbound config is not valid JSON: %v (%s)", c.listen, err, raw)
			continue
		}
		if obj["protocol"] != string(VLESS) {
			t.Errorf("listen %q: protocol = %v, want %v", c.listen, obj["protocol"], VLESS)
		}
	}
}
