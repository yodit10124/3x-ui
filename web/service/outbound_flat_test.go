package service

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func decodeOutboundTestJSON(t *testing.T, raw []byte) any {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	var result any

	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("decode test JSON: %v", err)
	}

	return result
}

func TestNormalizeOutboundConfigs(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name: "legacy warp socks without authentication",
			input: `[
				{
					"tag": "warp",
					"protocol": "socks",
					"settings": {
						"servers": [{
							"address": "127.0.0.1",
							"port": 40000,
							"users": []
						}]
					}
				}
			]`,
			want: `[
				{
					"tag": "warp",
					"protocol": "socks",
					"settings": {
						"address": "127.0.0.1",
						"port": 40000
					}
				}
			]`,
		},
		{
			name: "legacy socks authentication",
			input: `[
				{
					"protocol": "socks",
					"settings": {
						"servers": [{
							"address": "example.com",
							"port": 1080,
							"users": [{
								"user": "test",
								"pass": "example",
								"level": 0,
								"email": "test@example.com"
							}]
						}]
					}
				}
			]`,
			want: `[
				{
					"protocol": "socks",
					"settings": {
						"address": "example.com",
						"port": 1080,
						"user": "test",
						"pass": "example",
						"level": 0,
						"email": "test@example.com"
					}
				}
			]`,
		},
		{
			name: "legacy http",
			input: `[
				{
					"protocol": "http",
					"settings": {
						"servers": [{
							"address": "example.com",
							"port": 8080
						}]
					}
				}
			]`,
			want: `[
				{
					"protocol": "http",
					"settings": {
						"address": "example.com",
						"port": 8080
					}
				}
			]`,
		},
		{
			name: "legacy vmess",
			input: `[
				{
					"protocol": "vmess",
					"settings": {
						"vnext": [{
							"address": "example.com",
							"port": 443,
							"users": [{
								"id": "example-id",
								"security": "auto",
								"alterId": 0,
								"level": 0
							}]
						}]
					}
				}
			]`,
			want: `[
				{
					"protocol": "vmess",
					"settings": {
						"address": "example.com",
						"port": 443,
						"id": "example-id",
						"security": "auto",
						"alterId": 0,
						"level": 0
					}
				}
			]`,
		},
		{
			name: "legacy vless",
			input: `[
				{
					"protocol": "vless",
					"settings": {
						"vnext": [{
							"address": "example.com",
							"port": 443,
							"users": [{
								"id": "example-id",
								"flow": "example-flow",
								"encryption": "none",
								"level": 0
							}]
						}],
						"reverse": {
							"tag": "example-reverse"
						}
					}
				}
			]`,
			want: `[
				{
					"protocol": "vless",
					"settings": {
						"address": "example.com",
						"port": 443,
						"id": "example-id",
						"flow": "example-flow",
						"encryption": "none",
						"level": 0,
						"reverse": {
							"tag": "example-reverse"
						}
					}
				}
			]`,
		},
		{
			name: "legacy trojan",
			input: `[
				{
					"protocol": "trojan",
					"settings": {
						"servers": [{
							"address": "example.com",
							"port": 443,
							"password": "example",
							"level": 0
						}]
					}
				}
			]`,
			want: `[
				{
					"protocol": "trojan",
					"settings": {
						"address": "example.com",
						"port": 443,
						"password": "example",
						"level": 0
					}
				}
			]`,
		},
		{
			name: "shadowsocks preserves optional fields",
			input: `[
				{
					"protocol": "shadowsocks",
					"settings": {
						"servers": [{
							"address": "example.com",
							"port": 443,
							"method": "example-method",
							"password": "example",
							"uot": false,
							"UoTVersion": 2,
							"custom": 123
						}]
					}
				}
			]`,
			want: `[
				{
					"protocol": "shadowsocks",
					"settings": {
						"address": "example.com",
						"port": 443,
						"method": "example-method",
						"password": "example",
						"uot": false,
						"UoTVersion": 2,
						"custom": 123
					}
				}
			]`,
		},
		{
			name: "freedom migration preserves sockopt",
			input: `[
				{
					"protocol": "freedom",
					"settings": {
						"domainStrategy": "UseIPv4",
						"redirect": ""
					},
					"streamSettings": {
						"sockopt": {
							"mark": 100
						}
					}
				}
			]`,
			want: `[
				{
					"protocol": "freedom",
					"settings": {
						"redirect": ""
					},
					"streamSettings": {
						"sockopt": {
							"mark": 100,
							"domainStrategy": "UseIPv4"
						}
					}
				}
			]`,
		},
		{
			name: "new freedom strategy wins",
			input: `[
				{
					"protocol": "freedom",
					"settings": {
						"domainStrategy": "UseIPv4"
					},
					"streamSettings": {
						"sockopt": {
							"domainStrategy": "UseIPv6"
						}
					}
				}
			]`,
			want: `[
				{
					"protocol": "freedom",
					"settings": {},
					"streamSettings": {
						"sockopt": {
							"domainStrategy": "UseIPv6"
						}
					}
				}
			]`,
		},
		{
			name: "already flat",
			input: `[
				{
					"protocol": "socks",
					"settings": {
						"address": "127.0.0.1",
						"port": 40000,
						"custom": {
							"value": 9007199254740993
						}
					}
				}
			]`,
			want: `[
				{
					"protocol": "socks",
					"settings": {
						"address": "127.0.0.1",
						"port": 40000,
						"custom": {
							"value": 9007199254740993
						}
					}
				}
			]`,
		},
		{
			name: "unrelated protocol untouched",
			input: `[
				{
					"protocol": "wireguard",
					"settings": {
						"domainStrategy": "ForceIP",
						"peers": []
					}
				}
			]`,
			want: `[
				{
					"protocol": "wireguard",
					"settings": {
						"domainStrategy": "ForceIP",
						"peers": []
					}
				}
			]`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &xray.Config{
				OutboundConfigs: json_util.RawMessage(
					[]byte(tt.input),
				),
			}

			if err := normalizeOutboundConfigs(cfg); err != nil {
				t.Fatalf("normalize failed: %v", err)
			}

			got := decodeOutboundTestJSON(
				t,
				[]byte(cfg.OutboundConfigs),
			)

			want := decodeOutboundTestJSON(
				t,
				[]byte(tt.want),
			)

			if !reflect.DeepEqual(got, want) {
				t.Fatal("normalized outbound differs from expected JSON")
			}

			// A second normalization must not change the result.
			first := append(
				[]byte(nil),
				[]byte(cfg.OutboundConfigs)...,
			)

			if err := normalizeOutboundConfigs(cfg); err != nil {
				t.Fatalf("second normalize failed: %v", err)
			}

			if !bytes.Equal(first, []byte(cfg.OutboundConfigs)) {
				t.Fatal("normalization is not idempotent")
			}
		})
	}
}

func TestNormalizeOutboundConfigsErrors(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		contains string
	}{
		{
			name: "multiple socks servers",
			input: `[
				{
					"tag": "multiple",
					"protocol": "socks",
					"settings": {
						"servers": [
							{"address":"a.example","port":1080},
							{"address":"b.example","port":1080}
						]
					}
				}
			]`,
			contains: "contains 2 endpoints",
		},
		{
			name: "multiple vmess users",
			input: `[
				{
					"protocol": "vmess",
					"settings": {
						"vnext": [{
							"address":"example.com",
							"port":443,
							"users":[
								{"id":"one"},
								{"id":"two"}
							]
						}]
					}
				}
			]`,
			contains: "contains 2 users",
		},
		{
			name: "conflicting flat address",
			input: `[
				{
					"protocol": "http",
					"settings": {
						"address":"a.example",
						"servers":[{
							"address":"b.example",
							"port":8080
						}]
					}
				}
			]`,
			contains: "conflicting field",
		},
		{
			name: "invalid servers type",
			input: `[
				{
					"protocol":"socks",
					"settings":{
						"servers":{}
					}
				}
			]`,
			contains: "must be an array",
		},
		{
			name: "empty legacy endpoint",
			input: `[
				{
					"protocol":"trojan",
					"settings":{
						"servers":[]
					}
				}
			]`,
			contains: "is empty",
		},
		{
			name: "invalid freedom sockopt",
			input: `[
				{
					"protocol":"freedom",
					"settings":{
						"domainStrategy":"UseIPv4"
					},
					"streamSettings":{
						"sockopt":false
					}
				}
			]`,
			contains: "must be an object",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &xray.Config{
				OutboundConfigs: json_util.RawMessage(
					[]byte(tt.input),
				),
			}

			original := append(
				[]byte(nil),
				[]byte(cfg.OutboundConfigs)...,
			)

			err := normalizeOutboundConfigs(cfg)

			if err == nil {
				t.Fatal("expected normalization error")
			}

			if !strings.Contains(err.Error(), tt.contains) {
				t.Fatalf("unexpected error: %v", err)
			}

			// Failed normalization must not modify the original raw config.
			if !bytes.Equal(original, []byte(cfg.OutboundConfigs)) {
				t.Fatal("failed normalization modified original config")
			}
		})
	}
}
