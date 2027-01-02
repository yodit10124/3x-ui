package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// normalizeOutboundConfigs converts legacy outbound settings into the flat
// format expected by newer Xray versions.
//
// The original config is only updated after all outbounds have been
// successfully normalized.
func normalizeOutboundConfigs(cfg *xray.Config) error {
	if cfg == nil {
		return fmt.Errorf("cannot normalize nil Xray config")
	}

	raw := bytes.TrimSpace([]byte(cfg.OutboundConfigs))

	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	var outbounds []map[string]any

	if err := decoder.Decode(&outbounds); err != nil {
		return fmt.Errorf("decode Xray outbounds: %w", err)
	}

	// Reject trailing JSON values.
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("invalid trailing data in Xray outbounds")
	}

	for i, outbound := range outbounds {
		if outbound == nil {
			return fmt.Errorf("outbounds[%d]: expected an object", i)
		}

		tag, _ := outbound["tag"].(string)
		protocol, _ := outbound["protocol"].(string)

		if err := normalizeOutbound(outbound); err != nil {
			return fmt.Errorf(
				"outbounds[%d] (tag=%q, protocol=%q): %w",
				i,
				tag,
				protocol,
				err,
			)
		}
	}

	normalized, err := json.Marshal(outbounds)
	if err != nil {
		return fmt.Errorf("encode normalized Xray outbounds: %w", err)
	}

	cfg.OutboundConfigs = json_util.RawMessage(normalized)

	return nil
}

// normalizeOutbound normalizes one outbound without changing unrelated
// protocols or outbound-level fields.
func normalizeOutbound(outbound map[string]any) error {
	protocol, _ := outbound["protocol"].(string)
	protocol = strings.ToLower(protocol)

	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks",
		"socks", "http", "freedom":
		// Supported migration targets.
	default:
		return nil
	}

	rawSettings, exists := outbound["settings"]

	if !exists || rawSettings == nil {
		return nil
	}

	settings, ok := rawSettings.(map[string]any)
	if !ok {
		return fmt.Errorf("settings must be an object")
	}

	switch protocol {
	case "vless", "vmess":
		return flattenOutboundEndpoint(
			settings,
			"vnext",
			true,
		)

	case "trojan", "shadowsocks":
		return flattenOutboundEndpoint(
			settings,
			"servers",
			false,
		)

	case "socks", "http":
		return flattenOutboundEndpoint(
			settings,
			"servers",
			true,
		)

	case "freedom":
		return migrateFreedomDomainStrategy(
			outbound,
			settings,
		)
	}

	return nil
}

// flattenOutboundEndpoint promotes fields from a legacy endpoint and,
// when applicable, its single user into the settings object.
//
// Unknown endpoint/user fields are preserved. Conflicting fields are
// rejected instead of silently overwritten.
func flattenOutboundEndpoint(
	settings map[string]any,
	containerKey string,
	flattenUsers bool,
) error {
	rawEndpoints, exists := settings[containerKey]

	// Already flat.
	if !exists {
		return nil
	}

	endpoints, ok := rawEndpoints.([]any)

	if !ok {
		return fmt.Errorf(
			"settings.%s must be an array",
			containerKey,
		)
	}

	switch len(endpoints) {
	case 0:
		// Some old editors may leave an empty legacy container
		// next to an otherwise valid flat endpoint.
		if hasFlatOutboundEndpoint(settings) {
			delete(settings, containerKey)
			return nil
		}

		return fmt.Errorf(
			"settings.%s is empty and no flat endpoint exists",
			containerKey,
		)

	case 1:
		// Supported, continue below.

	default:
		return fmt.Errorf(
			"settings.%s contains %d endpoints; "+
				"cannot migrate multiple endpoints into one flat outbound",
			containerKey,
			len(endpoints),
		)
	}

	endpoint, ok := endpoints[0].(map[string]any)

	if !ok {
		return fmt.Errorf(
			"settings.%s[0] must be an object",
			containerKey,
		)
	}

	var user map[string]any

	if flattenUsers {
		rawUsers, hasUsers := endpoint["users"]

		if hasUsers {
			users, ok := rawUsers.([]any)

			if !ok {
				return fmt.Errorf(
					"settings.%s[0].users must be an array",
					containerKey,
				)
			}

			switch len(users) {
			case 0:
				// No authentication.
			case 1:
				user, ok = users[0].(map[string]any)

				if !ok {
					return fmt.Errorf(
						"settings.%s[0].users[0] must be an object",
						containerKey,
					)
				}

			default:
				return fmt.Errorf(
					"settings.%s[0].users contains %d users; "+
						"cannot migrate multiple users into one flat outbound",
					containerKey,
					len(users),
				)
			}

			delete(endpoint, "users")
		}
	}

	// Do not allow nested data to reintroduce the legacy
	// container during promotion.
	if _, exists := endpoint[containerKey]; exists {
		return fmt.Errorf(
			"unexpected nested %s in endpoint",
			containerKey,
		)
	}

	if user != nil {
		if _, exists := user[containerKey]; exists {
			return fmt.Errorf(
				"unexpected nested %s in user",
				containerKey,
			)
		}

		if _, exists := user["users"]; exists {
			return fmt.Errorf("unexpected nested users in user")
		}
	}

	if err := mergeOutboundFields(
		settings,
		endpoint,
		"settings."+containerKey+"[0]",
	); err != nil {
		return err
	}

	if user != nil {
		if err := mergeOutboundFields(
			settings,
			user,
			"settings."+containerKey+"[0].users[0]",
		); err != nil {
			return err
		}
	}

	if !hasFlatOutboundEndpoint(settings) {
		return fmt.Errorf(
			"settings.%s[0] does not provide a complete address and port",
			containerKey,
		)
	}

	delete(settings, containerKey)

	return nil
}

// hasFlatOutboundEndpoint checks whether the endpoint fields exist.
// Protocol-specific validation remains the responsibility of Xray.
func hasFlatOutboundEndpoint(settings map[string]any) bool {
	address, hasAddress := settings["address"]
	port, hasPort := settings["port"]

	return hasAddress &&
		address != nil &&
		hasPort &&
		port != nil
}

// mergeOutboundFields promotes JSON fields without losing unknown fields.
//
// Existing identical fields are accepted. Conflicting fields must be
// resolved explicitly; neither side is silently discarded.
func mergeOutboundFields(
	dst map[string]any,
	src map[string]any,
	sourcePath string,
) error {
	for key, value := range src {
		if existing, exists := dst[key]; exists {
			if !reflect.DeepEqual(existing, value) {
				return fmt.Errorf(
					"conflicting field settings.%s and %s.%s",
					key,
					sourcePath,
					key,
				)
			}

			continue
		}

		dst[key] = value
	}

	return nil
}

// migrateFreedomDomainStrategy moves the deprecated freedom
// settings.domainStrategy into streamSettings.sockopt.domainStrategy.
//
// An explicitly configured non-empty sockopt.domainStrategy takes
// precedence over the legacy freedom setting.
func migrateFreedomDomainStrategy(
	outbound map[string]any,
	settings map[string]any,
) error {
	rawStrategy, exists := settings["domainStrategy"]

	if !exists {
		return nil
	}

	// Empty legacy values carry no meaningful strategy.
	if rawStrategy == nil {
		delete(settings, "domainStrategy")
		return nil
	}

	legacyStrategy, ok := rawStrategy.(string)

	if !ok {
		return fmt.Errorf(
			"settings.domainStrategy must be a string",
		)
	}

	if legacyStrategy == "" {
		delete(settings, "domainStrategy")
		return nil
	}

	streamSettings, err := outboundObjectField(
		outbound,
		"streamSettings",
		"streamSettings",
	)

	if err != nil {
		return err
	}

	sockopt, err := outboundObjectField(
		streamSettings,
		"sockopt",
		"streamSettings.sockopt",
	)

	if err != nil {
		return err
	}

	rawCurrent, hasCurrent := sockopt["domainStrategy"]

	if hasCurrent && rawCurrent != nil {
		current, ok := rawCurrent.(string)

		if !ok {
			return fmt.Errorf(
				"streamSettings.sockopt.domainStrategy must be a string",
			)
		}

		// Explicit new-format value wins.
		if current != "" {
			delete(settings, "domainStrategy")
			return nil
		}
	}

	sockopt["domainStrategy"] = legacyStrategy

	delete(settings, "domainStrategy")

	return nil
}

// outboundObjectField returns an existing JSON object or creates one
// when the field is absent/null. Invalid non-object values are rejected.
func outboundObjectField(
	parent map[string]any,
	key string,
	path string,
) (map[string]any, error) {
	raw, exists := parent[key]

	if !exists || raw == nil {
		obj := make(map[string]any)
		parent[key] = obj

		return obj, nil
	}

	obj, ok := raw.(map[string]any)

	if !ok {
		return nil, fmt.Errorf("%s must be an object", path)
	}

	return obj, nil
}
