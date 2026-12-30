package service

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// BalancerProbeResult is one outbound's result in a balancer URL test.
type BalancerProbeResult struct {
	Tag        string `json:"tag"`
	Success    bool   `json:"success"`
	Delay      int64  `json:"delay"`
	StatusCode int    `json:"statusCode,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TestBalancerURL tests every outbound matched by a balancer's selectors
// against a caller-specified URL, one at a time, reusing TestOutbound.
// Selector matching follows Xray semantics: an outbound matches when its
// tag starts with any selector string.
func (s *OutboundService) TestBalancerURL(selectorsJSON string, allOutboundsJSON string, testURL string) ([]BalancerProbeResult, error) {
	if testURL == "" {
		testURL = "https://www.google.com/generate_204"
	}
	parsed, err := url.Parse(testURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid test URL: %s", testURL)
	}

	var selectors []string
	if err := json.Unmarshal([]byte(selectorsJSON), &selectors); err != nil {
		return nil, fmt.Errorf("invalid selectors: %v", err)
	}
	var allOutbounds []map[string]any
	if err := json.Unmarshal([]byte(allOutboundsJSON), &allOutbounds); err != nil {
		return nil, fmt.Errorf("invalid outbounds: %v", err)
	}

	results := []BalancerProbeResult{}
	for _, outbound := range allOutbounds {
		tag, _ := outbound["tag"].(string)
		if tag == "" || !matchesSelector(tag, selectors) {
			continue
		}
		if protocol, _ := outbound["protocol"].(string); protocol == "blackhole" || tag == "blocked" {
			results = append(results, BalancerProbeResult{
				Tag:   tag,
				Error: "Blocked/blackhole outbound cannot be tested",
			})
			continue
		}
		outboundJSON, err := json.Marshal(outbound)
		if err != nil {
			results = append(results, BalancerProbeResult{Tag: tag, Error: err.Error()})
			continue
		}
		result, err := s.TestOutbound(string(outboundJSON), testURL, allOutboundsJSON)
		if err != nil {
			results = append(results, BalancerProbeResult{Tag: tag, Error: err.Error()})
			continue
		}
		results = append(results, BalancerProbeResult{
			Tag:        tag,
			Success:    result.Success,
			Delay:      result.Delay,
			StatusCode: result.StatusCode,
			Error:      result.Error,
		})
	}
	return results, nil
}

func matchesSelector(tag string, selectors []string) bool {
	for _, selector := range selectors {
		if selector != "" && strings.HasPrefix(tag, selector) {
			return true
		}
	}
	return false
}
