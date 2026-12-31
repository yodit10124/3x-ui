// Package service provides business logic services for the 3x-ui web panel,
// including inbound/outbound management, user administration, settings, and Xray integration.
package service

import (
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
	"net"
	"strings"
)

// InboundService provides business logic for managing Xray inbound configurations.
// It handles CRUD operations for inbounds, client management, traffic monitoring,
// and integration with the Xray API for real-time updates.
type InboundService struct {
	xrayApi xray.XrayAPI
}

type CopyClientsResult struct {
	Added   []string `json:"added"`
	Skipped []string `json:"skipped"`
	Errors  []string `json:"errors"`
}

// GetInbounds retrieves all inbounds for a specific user.
// Returns a slice of inbound models with their associated client statistics.
func (s *InboundService) GetInbounds(userId int) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Preload("ClientStats").Where("user_id = ?", userId).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	// Enrich client stats with UUID from inbound settings
	for _, inbound := range inbounds {
		clients, _ := s.GetClients(inbound)
		if len(clients) == 0 || len(inbound.ClientStats) == 0 {
			continue
		}
		// Build a map email -> client
		cMap := make(map[string]model.Client, len(clients))
		for _, c := range clients {
			cMap[strings.ToLower(c.Email)] = c
		}
		for i := range inbound.ClientStats {
			email := strings.ToLower(inbound.ClientStats[i].Email)
			if c, ok := cMap[email]; ok {
				inbound.ClientStats[i].UUID = c.ID
			}
		}
	}
	return inbounds, nil
}

// GetAllInbounds retrieves all inbounds from the database.
// Returns a slice of all inbound models with their associated client statistics.
func (s *InboundService) GetAllInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Preload("ClientStats").Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	// Enrich client stats with UUID from inbound settings
	for _, inbound := range inbounds {
		clients, _ := s.GetClients(inbound)
		if len(clients) == 0 || len(inbound.ClientStats) == 0 {
			continue
		}
		cMap := make(map[string]model.Client, len(clients))
		for _, c := range clients {
			cMap[strings.ToLower(c.Email)] = c
		}
		for i := range inbound.ClientStats {
			email := strings.ToLower(inbound.ClientStats[i].Email)
			if c, ok := cMap[email]; ok {
				inbound.ClientStats[i].UUID = c.ID
			}
		}
	}
	return inbounds, nil
}

func (s *InboundService) GetInboundsByTrafficReset(period string) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("traffic_reset = ?", period).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	return inbounds, nil
}

func (s *InboundService) checkPortExist(listen string, port int, ignoreId int) (bool, error) {
	db := database.GetDB()
	if listen == "" || listen == "0.0.0.0" || listen == "::" || listen == "::0" {
		db = db.Model(model.Inbound{}).Where("port = ?", port)
	} else {
		db = db.Model(model.Inbound{}).
			Where("port = ?", port).
			Where(
				db.Model(model.Inbound{}).Where(
					"listen = ?", listen,
				).Or(
					"listen = \"\"",
				).Or(
					"listen = \"0.0.0.0\"",
				).Or(
					"listen = \"::\"",
				).Or(
					"listen = \"::0\""))
	}
	if ignoreId > 0 {
		db = db.Where("id != ?", ignoreId)
	}
	var count int64
	err := db.Count(&count).Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *InboundService) GetClients(inbound *model.Inbound) ([]model.Client, error) {
	if strings.TrimSpace(inbound.Settings) == "" {
		return nil, nil
	}
	// Decode only the clients field: settings also carry scalar
	// fields (vless "decryption": "none", shadowsocks "method", ...)
	// that a map[string][]model.Client decode rejects.
	var settings struct {
		Clients []model.Client `json:"clients"`
	}
	// L-10: surface malformed settings instead of treating them as
	// "no clients". In updateClientTraffics that misreading marked
	// every existing client as removed and deleted their stats rows.
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		return nil, err
	}

	clients := settings.Clients
	if clients == nil {
		return nil, nil
	}
	return clients, nil
}

// settingsClients extracts the "clients" array from a parsed inbound
// settings object (L-10). Stored settings can carry a non-array
// clients value (written before write-side validation, or edited by
// hand); the unchecked type assertions this replaces panicked — a
// 500 in request paths, a crashed process in the traffic jobs.
func settingsClients(settings map[string]any) ([]any, bool) {
	clients, ok := settings["clients"].([]any)
	return clients, ok
}

// validateInboundFields checks the scalar fields and JSON blobs
// shared by AddInbound and UpdateInbound (L-10/L-12), aligned with
// the import path's per-row checks
// (database.ValidateImportedXrayConfig): port 1-65535, listen empty
// or a literal IP (a crafted listen could otherwise break out of
// the generated Xray config JSON), and settings/streamSettings/
// sniffing, when present, a JSON object — garbage stored here only
// exploded at the next Xray restart. A port equal to the panel's
// own is deliberately not rejected: with different listen addresses
// the two can legitimately coexist, and checkPortExist already
// guards inbound-vs-inbound collisions.
func validateInboundFields(inbound *model.Inbound) error {
	if inbound.Port < 1 || inbound.Port > 65535 {
		return common.NewErrorf("invalid inbound port %d", inbound.Port)
	}
	if inbound.Listen != "" && net.ParseIP(inbound.Listen) == nil {
		return common.NewErrorf("invalid inbound listen address %q", inbound.Listen)
	}
	for _, field := range []struct{ name, value string }{
		{"settings", inbound.Settings},
		{"streamSettings", inbound.StreamSettings},
		{"sniffing", inbound.Sniffing},
	} {
		if strings.TrimSpace(field.value) == "" {
			continue
		}
		if !json.Valid([]byte(field.value)) || !strings.HasPrefix(strings.TrimSpace(field.value), "{") {
			return common.NewErrorf("invalid inbound %s: must be a JSON object", field.name)
		}
		// Deep-scan the blob for the same escape hatches the template
		// validator rejects (dialerProxy="api", routing/dns script,
		// xdrive): a DB inbound is hot-added to the running Xray
		// through the API, bypassing the runtime config check that
		// only runs at process start.
		if err := config.ValidateXrayJSONSafety(field.value); err != nil {
			return common.NewErrorf("invalid inbound %s: %v", field.name, err)
		}
	}
	return nil
}

func (s *InboundService) getAllEmails() ([]string, error) {
	db := database.GetDB()
	var emails []string
	err := db.Raw(`
		SELECT JSON_EXTRACT(client.value, '$.email')
		FROM inbounds,
			JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		`).Scan(&emails).Error
	if err != nil {
		return nil, err
	}
	return emails, nil
}

func (s *InboundService) contains(slice []string, str string) bool {
	lowerStr := strings.ToLower(str)
	for _, s := range slice {
		if strings.ToLower(s) == lowerStr {
			return true
		}
	}
	return false
}

func (s *InboundService) checkEmailsExistForClients(clients []model.Client) (string, error) {
	allEmails, err := s.getAllEmails()
	if err != nil {
		return "", err
	}
	var emails []string
	for _, client := range clients {
		if client.Email != "" {
			if s.contains(emails, client.Email) {
				return client.Email, nil
			}
			if s.contains(allEmails, client.Email) {
				return client.Email, nil
			}
			emails = append(emails, client.Email)
		}
	}
	return "", nil
}

// validateClientEmails rejects client emails outside the plain
// address-or-token-label shape (L-8). A crafted email containing a
// newline or "||" could otherwise forge [LIMIT_IP] lines in the
// fail2ban log and get arbitrary IPs banned. Empty emails are left
// to the caller's own required-field checks.
func validateClientEmails(clients []model.Client) error {
	for _, client := range clients {
		if client.Email != "" && !model.IsValidClientEmail(client.Email) {
			return common.NewErrorf("invalid client email %q", client.Email)
		}
	}
	return nil
}

// validateInboundSettingsEmails validates the "clients" emails in a
// raw inbound settings JSON blob. Unparseable settings are left to
// the caller's later error handling.
func validateInboundSettingsEmails(settingsJSON string) error {
	var settings map[string]any
	if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
		return nil
	}
	rawClients, ok := settings["clients"].([]any)
	if !ok {
		return nil
	}
	for _, raw := range rawClients {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		email, _ := m["email"].(string)
		if email != "" && !model.IsValidClientEmail(email) {
			return common.NewErrorf("invalid client email %q", email)
		}
	}
	return nil
}

func (s *InboundService) checkEmailExistForInbound(inbound *model.Inbound) (string, error) {
	clients, err := s.GetClients(inbound)
	if err != nil {
		return "", err
	}
	allEmails, err := s.getAllEmails()
	if err != nil {
		return "", err
	}
	var emails []string
	for _, client := range clients {
		if client.Email != "" {
			if s.contains(emails, client.Email) {
				return client.Email, nil
			}
			if s.contains(allEmails, client.Email) {
				return client.Email, nil
			}
			emails = append(emails, client.Email)
		}
	}
	return "", nil
}
