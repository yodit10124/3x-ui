package service

import (
	"encoding/json"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// N-2: InboundService.GetOnlineClients dereferenced the package-global
// Xray process pointer without a nil guard. With Xray never started it
// must return nil instead of panicking.
func TestInboundGetOnlineClientsWithNilXrayProcess(t *testing.T) {
	oldP := p
	p = nil
	t.Cleanup(func() { p = oldP })
	if got := (&InboundService{}).GetOnlineClients(); got != nil {
		t.Fatalf("GetOnlineClients with nil Xray process returned %v, want nil", got)
	}
}

// TestAddInboundRejectsUnknownProtocol (L-4): protocols the panel
// does not offer (notably dokodemo-door, which the template checks
// forbid) must not enter through the API.
func TestAddInboundRejectsUnknownProtocol(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	svc := &InboundService{}
	for _, protocol := range []model.Protocol{"dokodemo-door", "freedom", "blackhole", "tun", ""} {
		_, _, err := svc.AddInbound(&model.Inbound{
			Protocol: protocol, Port: 10000, Listen: "0.0.0.0",
			Settings: "{}", Tag: "t-" + string(protocol),
		})
		if err == nil {
			t.Fatalf("AddInbound(%q) accepted, want an error", protocol)
		}
	}

	// Every protocol the panel offers must pass the allowlist gate
	// (the call proceeds past it; it may fail later for other
	// reasons, e.g. Xray not running — that is not the gate).
	for _, protocol := range []model.Protocol{"vmess", "vless", "trojan", "shadowsocks", "wireguard", "hysteria", "hysteria2", "mixed", "http", "tunnel"} {
		_, _, err := svc.AddInbound(&model.Inbound{
			Protocol: protocol, Port: 10001, Listen: "0.0.0.0",
			Settings: "{}", Tag: "t-" + string(protocol),
		})
		if err != nil && strings.Contains(err.Error(), "Unsupported protocol") {
			t.Fatalf("AddInbound(%q) rejected by the allowlist, want it to pass the gate", protocol)
		}
	}
}

// TestUpdateInboundRejectsUnknownProtocol (L-4): same allowlist on update.
func TestUpdateInboundRejectsUnknownProtocol(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	_, _, err := (&InboundService{}).UpdateInbound(&model.Inbound{
		Id: 1, Protocol: "dokodemo-door", Port: 10000, Listen: "0.0.0.0",
		Settings: "{}", Tag: "t-dokodemo",
	})
	if err == nil {
		t.Fatal("UpdateInbound(dokodemo-door) accepted, want an error")
	}
}

// TestAddInboundRejectsInvalidEmail (L-8): a client email containing
// a newline or "||" could forge [LIMIT_IP] lines in the fail2ban log.
// It must be rejected at creation; a plain address or token label
// passes the gate.
func TestAddInboundRejectsInvalidEmail(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	svc := &InboundService{}
	for _, bad := range []string{
		"evil\n|| 1.2.3.4",
		"a@b.com\r\n[LIMIT_IP] x",
		"has space@example.com",
		"quote\"@example.com",
	} {
		settings := `{"clients":[{"email":"` + strings.ReplaceAll(strings.ReplaceAll(bad, `\`, `\\`), `"`, `\"`) + `","id":"550e8400-e29b-41d4-a716-446655440000","enable":true}]}`
		// The newline must survive as a JSON escape, not a raw byte.
		settings = strings.ReplaceAll(settings, "\n", `\n`)
		settings = strings.ReplaceAll(settings, "\r", `\r`)
		_, _, err := svc.AddInbound(&model.Inbound{
			Protocol: "vless", Port: 10000, Listen: "0.0.0.0",
			Settings: settings, Tag: "t-bad", Enable: false,
		})
		if err == nil || !strings.Contains(err.Error(), "invalid client email") {
			t.Fatalf("AddInbound(email %q) err = %v, want an invalid-client-email error", bad, err)
		}
	}

	// Valid emails pass the gate (Enable=false, so no Xray is touched).
	for i, good := range []string{"alice@example.com", "pr4091-abuse"} {
		settings := `{"clients":[{"email":"` + good + `","id":"550e8400-e29b-41d4-a716-446655440000","enable":true}]}`
		if _, _, err := svc.AddInbound(&model.Inbound{
			Protocol: "vless", Port: 10001 + i, Listen: "0.0.0.0",
			Settings: settings, Tag: "t-" + good, Enable: false,
		}); err != nil {
			t.Fatalf("AddInbound(email %q) err = %v, want it accepted", good, err)
		}
	}
}

// TestUpdateInboundRejectsInvalidEmail (L-8): same gate on update.
func TestUpdateInboundRejectsInvalidEmail(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	seed := &model.Inbound{
		Protocol: "vless", Port: 10000, Listen: "0.0.0.0",
		Settings: `{"clients":[{"email":"alice@example.com","id":"550e8400-e29b-41d4-a716-446655440000","enable":true}]}`,
		Tag:      "t-seed", Enable: false,
	}
	if err := database.GetDB().Create(seed).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	_, _, err := (&InboundService{}).UpdateInbound(&model.Inbound{
		Id: seed.Id, Protocol: "vless", Port: 10000, Listen: "0.0.0.0",
		Settings: `{"clients":[{"email":"evil\n|| 1.2.3.4","id":"550e8400-e29b-41d4-a716-446655440000","enable":true}]}`,
		Tag:      "t-seed", Enable: false,
	})
	if err == nil || !strings.Contains(err.Error(), "invalid client email") {
		t.Fatalf("UpdateInbound(bad email) err = %v, want an invalid-client-email error", err)
	}
}

// TestUpdateInboundClientWithNilXrayProcess (leftover 1): with Xray
// never started (p is nil), a legit client update must persist the
// change instead of panicking on p.GetAPIPort(), same class as H-2.
func TestUpdateInboundClientWithNilXrayProcess(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	oldP := p
	p = nil
	t.Cleanup(func() { p = oldP })

	svc := &InboundService{}
	const clientID = "11111111-1111-4111-8111-111111111111"
	created, _, err := svc.AddInbound(&model.Inbound{
		Protocol: "vmess", Port: 10002, Listen: "0.0.0.0",
		Settings: `{"clients":[{"id":"` + clientID + `","email":"old@example.com","enable":true}]}`,
	})
	if err != nil {
		t.Fatalf("AddInbound: %v", err)
	}

	// Same client, only a comment attached.
	updated := *created
	updated.Settings = `{"clients":[{"id":"` + clientID + `","email":"old@example.com","enable":true,"comment":"nil-xray"}]}`
	needRestart, err := svc.UpdateInboundClient(&updated, clientID)
	if err != nil {
		t.Fatalf("UpdateInboundClient with nil Xray process: %v", err)
	}
	if needRestart {
		t.Fatalf("UpdateInboundClient with nil Xray process returned needRestart=true, want false (Xray reads the DB on its next start)")
	}

	stored, err := svc.GetInbound(created.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(stored.Settings), &settings); err != nil {
		t.Fatalf("stored settings are not JSON: %v", err)
	}
	clients, _ := settings["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("stored clients = %d, want 1", len(clients))
	}
	client, _ := clients[0].(map[string]any)
	if got, _ := client["comment"].(string); got != "nil-xray" {
		t.Fatalf("stored comment = %v, want nil-xray (change was not persisted)", client["comment"])
	}
}

// TestUpdateInboundClientRejectsInvalidEmail (L-7, 2026-12-15
// audit): UpdateInboundClient was the one client write path without
// the email gate, so a newline/"||" email could still be stored
// here and forge fail2ban [LIMIT_IP] lines.
func TestUpdateInboundClientRejectsInvalidEmail(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	oldP := p
	p = nil
	t.Cleanup(func() { p = oldP })

	svc := &InboundService{}
	const clientID = "22222222-2222-4222-8222-222222222222"
	created, _, err := svc.AddInbound(&model.Inbound{
		Protocol: "vmess", Port: 10003, Listen: "0.0.0.0",
		Settings: `{"clients":[{"id":"` + clientID + `","email":"old@example.com","enable":true}]}`,
	})
	if err != nil {
		t.Fatalf("AddInbound: %v", err)
	}

	updated := *created
	updated.Settings = `{"clients":[{"id":"` + clientID + `","email":"evil\n|| 1.2.3.4","enable":true}]}`
	if _, err := svc.UpdateInboundClient(&updated, clientID); err == nil ||
		!strings.Contains(err.Error(), "invalid client email") {
		t.Fatalf("UpdateInboundClient(bad email) err = %v, want an invalid-client-email error", err)
	}

	stored, err := svc.GetInbound(created.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if !strings.Contains(stored.Settings, "old@example.com") {
		t.Fatalf("stored settings changed despite rejection: %s", stored.Settings)
	}
}

// TestUpdateInboundClientNoClients (L-10): an empty or malformed
// clients list must return an error, not panic on clients[0] or an
// unchecked type assertion.
func TestUpdateInboundClientNoClients(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	svc := &InboundService{}
	for _, settings := range []string{
		`{"clients":[]}`,
		`{"clients":"not-an-array"}`,
		`{}`,
		`not json`,
	} {
		if _, err := svc.UpdateInboundClient(&model.Inbound{Id: 1, Settings: settings}, "x"); err == nil {
			t.Fatalf("UpdateInboundClient(settings %s) accepted, want an error", settings)
		}
	}
}

// TestAddInboundRejectsInvalidFields (L-10/L-12): port range, listen
// shape (empty or literal IP, aligned with the import path), and
// settings/streamSettings/sniffing JSON-object validity are checked
// before anything is stored.
func TestAddInboundRejectsInvalidFields(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	svc := &InboundService{}
	base := func() *model.Inbound {
		return &model.Inbound{
			Protocol: "vless", Port: 10010, Listen: "0.0.0.0",
			Settings: `{"clients":[]}`, StreamSettings: `{}`, Sniffing: `{}`,
			Tag: "t-fields", Enable: false,
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*model.Inbound)
	}{
		{"port zero", func(in *model.Inbound) { in.Port = 0 }},
		{"port negative", func(in *model.Inbound) { in.Port = -1 }},
		{"port too large", func(in *model.Inbound) { in.Port = 65536 }},
		{"listen hostname", func(in *model.Inbound) { in.Listen = "example.com" }},
		{"listen json injection", func(in *model.Inbound) { in.Listen = `127.0.0.1","port":1` }},
		{"settings not json", func(in *model.Inbound) { in.Settings = "not json" }},
		{"settings array", func(in *model.Inbound) { in.Settings = "[]" }},
		{"streamSettings not json", func(in *model.Inbound) { in.StreamSettings = "{" }},
		{"sniffing not object", func(in *model.Inbound) { in.Sniffing = `"x"` }},
	} {
		in := base()
		tc.mutate(in)
		if _, _, err := svc.AddInbound(in); err == nil {
			t.Fatalf("AddInbound(%s) accepted, want an error", tc.name)
		}
	}

	// Legitimate shapes still pass: empty listen, IPv6 loopback,
	// empty JSON blobs.
	for i, listen := range []string{"", "::1", "127.0.0.1"} {
		in := base()
		in.Listen = listen
		in.Port = 10020 + i
		in.Tag = "t-ok-" + listen
		in.StreamSettings = ""
		in.Sniffing = ""
		if _, _, err := svc.AddInbound(in); err != nil {
			t.Fatalf("AddInbound(listen %q) err = %v, want it accepted", listen, err)
		}
	}
}

// TestUpdateInboundRejectsInvalidFields (L-10/L-12): same gates on
// update, and the stored row is untouched on rejection.
func TestUpdateInboundRejectsInvalidFields(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	seed := &model.Inbound{
		Protocol: "vless", Port: 10030, Listen: "0.0.0.0",
		Settings: `{"clients":[]}`, Tag: "t-upd", Enable: false,
	}
	if err := database.GetDB().Create(seed).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}
	for _, tc := range []struct {
		name   string
		mutate func(*model.Inbound)
	}{
		{"port zero", func(in *model.Inbound) { in.Port = 0 }},
		{"listen hostname", func(in *model.Inbound) { in.Listen = "example.com" }},
		{"settings garbage", func(in *model.Inbound) { in.Settings = "garbage" }},
	} {
		in := *seed
		tc.mutate(&in)
		if _, _, err := svc.UpdateInbound(&in); err == nil {
			t.Fatalf("UpdateInbound(%s) accepted, want an error", tc.name)
		}
	}
	stored, err := svc.GetInbound(seed.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if stored.Port != 10030 || stored.Listen != "0.0.0.0" {
		t.Fatalf("stored inbound changed despite rejections: port %d listen %q", stored.Port, stored.Listen)
	}
}

// TestAddInboundIgnoresSuppliedID (L-8): a caller-supplied Id must
// not turn the create into an upsert overwriting that row.
func TestAddInboundIgnoresSuppliedID(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	seed := &model.Inbound{
		Protocol: "vless", Port: 10040, Listen: "0.0.0.0",
		Settings: `{"clients":[]}`, Tag: "t-seed", Remark: "original", Enable: false,
	}
	if err := database.GetDB().Create(seed).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}
	created, _, err := svc.AddInbound(&model.Inbound{
		Id: seed.Id, Protocol: "vless", Port: 10041, Listen: "0.0.0.0",
		Settings: `{"clients":[]}`, Tag: "t-new", Remark: "attacker", Enable: false,
	})
	if err != nil {
		t.Fatalf("AddInbound: %v", err)
	}
	if created.Id == seed.Id {
		t.Fatalf("AddInbound reused supplied id %d, want a fresh row", seed.Id)
	}
	stored, err := svc.GetInbound(seed.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if stored.Remark != "original" || stored.Port != 10040 {
		t.Fatalf("seed inbound overwritten: remark %q port %d", stored.Remark, stored.Port)
	}
}

// TestGetClientsMalformedSettings (L-10): malformed settings surface
// as an error instead of silently reading as "no clients".
func TestGetClientsMalformedSettings(t *testing.T) {
	svc := &InboundService{}
	for _, settings := range []string{"not json", `{"clients":"x"}`, `{"clients":[{"email":123}]}`} {
		if _, err := svc.GetClients(&model.Inbound{Settings: settings}); err == nil {
			t.Fatalf("GetClients(%s) accepted, want an error", settings)
		}
	}
	// Scalar sibling fields (vless decryption, shadowsocks method)
	// are normal settings, not malformed ones.
	clients, err := svc.GetClients(&model.Inbound{Settings: `{"clients":[{"email":"a@example.com"}],"decryption":"none","fallbacks":[]}`})
	if err != nil || len(clients) != 1 || clients[0].Email != "a@example.com" {
		t.Fatalf("GetClients with scalar siblings = %v, %v; want one client, no error", clients, err)
	}
	for _, settings := range []string{"", "{}", `{"clients":[]}`} {
		clients, err := svc.GetClients(&model.Inbound{Settings: settings})
		if err != nil || len(clients) != 0 {
			t.Fatalf("GetClients(%q) = %v, %v; want no clients, no error", settings, clients, err)
		}
	}
}

// TestUpdateClientTrafficByEmailRejectsNegative (L-10): negative or
// overflowing counters are refused and the stored row is untouched.
func TestUpdateClientTrafficByEmailRejectsNegative(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })

	row := &xray.ClientTraffic{InboundId: 1, Email: "a@example.com", Enable: true, Up: 10, Down: 20, AllTime: 30}
	if err := database.GetDB().Create(row).Error; err != nil {
		t.Fatalf("seed client traffic: %v", err)
	}

	svc := &InboundService{}
	for _, tc := range []struct{ up, down int64 }{
		{-1, 0},
		{0, -5},
		{math.MaxInt64, 1},
	} {
		if err := svc.UpdateClientTrafficByEmail("a@example.com", tc.up, tc.down); err == nil {
			t.Fatalf("UpdateClientTrafficByEmail(%d, %d) accepted, want an error", tc.up, tc.down)
		}
	}
	var stored xray.ClientTraffic
	if err := database.GetDB().Where("email = ?", "a@example.com").First(&stored).Error; err != nil {
		t.Fatalf("read back: %v", err)
	}
	if stored.Up != 10 || stored.Down != 20 || stored.AllTime != 30 {
		t.Fatalf("row changed despite rejections: up %d down %d allTime %d", stored.Up, stored.Down, stored.AllTime)
	}

	if err := svc.UpdateClientTrafficByEmail("a@example.com", 30, 40); err != nil {
		t.Fatalf("valid update rejected: %v", err)
	}
	if err := database.GetDB().Where("email = ?", "a@example.com").First(&stored).Error; err != nil {
		t.Fatalf("read back: %v", err)
	}
	if stored.Up != 30 || stored.Down != 40 || stored.AllTime != 70 {
		t.Fatalf("valid update not applied: up %d down %d allTime %d", stored.Up, stored.Down, stored.AllTime)
	}
}

// DelDepletedClients runs in one transaction: depleted clients are
// removed from settings and traffic, active clients stay, an
// inbound left empty is deleted with its traffic and IP rows.
func TestDelDepletedClients(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	svc := &InboundService{}

	inbound1 := model.Inbound{Tag: "depleted-test-1", Enable: false, Settings: `{"clients":[{"email":"used"},{"email":"active"}]}`}
	if err := db.Create(&inbound1).Error; err != nil {
		t.Fatal(err)
	}
	inbound2 := model.Inbound{Tag: "depleted-test-2", Enable: false, Settings: `{"clients":[{"email":"only"}]}`}
	if err := db.Create(&inbound2).Error; err != nil {
		t.Fatal(err)
	}
	stats := []xray.ClientTraffic{
		{InboundId: inbound1.Id, Email: "used", Reset: 0, Total: 100, Up: 60, Down: 40},
		{InboundId: inbound1.Id, Email: "active", Reset: 0, Total: 100, Up: 10, Down: 10},
		{InboundId: inbound2.Id, Email: "only", Reset: 0, Total: 100, Up: 100},
	}
	for i := range stats {
		if err := db.Create(&stats[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.InboundClientIps{ClientEmail: "only", Ips: "1.2.3.4"}).Error; err != nil {
		t.Fatal(err)
	}

	if _, err := svc.DelDepletedClients(-1); err != nil {
		t.Fatalf("DelDepletedClients: %v", err)
	}

	var got1 model.Inbound
	if err := db.First(&got1, inbound1.Id).Error; err != nil {
		t.Fatalf("inbound with active client should remain: %v", err)
	}
	var settings1 map[string]any
	if err := json.Unmarshal([]byte(got1.Settings), &settings1); err != nil {
		t.Fatal(err)
	}
	clients1, ok := settingsClients(settings1)
	if !ok || len(clients1) != 1 {
		t.Fatalf("remaining clients = %v, want one", settings1["clients"])
	}
	if email, _ := clients1[0].(map[string]any)["email"].(string); email != "active" {
		t.Fatalf("remaining client = %q, want active", email)
	}

	var got2 model.Inbound
	if err := db.First(&got2, inbound2.Id).Error; err == nil {
		t.Fatal("inbound with no remaining clients should be deleted")
	}
	var ipCount int64
	db.Model(&model.InboundClientIps{}).Where("client_email = ?", "only").Count(&ipCount)
	if ipCount != 0 {
		t.Fatalf("client IP rows for deleted inbound = %d, want 0", ipCount)
	}

	var traffic []xray.ClientTraffic
	if err := db.Find(&traffic).Error; err != nil {
		t.Fatal(err)
	}
	if len(traffic) != 1 || traffic[0].Email != "active" {
		t.Fatalf("remaining traffic = %+v, want only active", traffic)
	}
}

// A failure mid-cleanup (malformed stored settings) must roll the
// whole transaction back: no traffic row or inbound is deleted.
func TestDelDepletedClientsMalformedSettingsRollsBack(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "x-ui.db")
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	svc := &InboundService{}

	good := model.Inbound{Tag: "depleted-good", Enable: false, Settings: `{"clients":[{"email":"gone"},{"email":"stay"}]}`}
	if err := db.Create(&good).Error; err != nil {
		t.Fatal(err)
	}
	bad := model.Inbound{Tag: "depleted-bad", Enable: false, Settings: `not-json`}
	if err := db.Create(&bad).Error; err != nil {
		t.Fatal(err)
	}
	for _, stat := range []xray.ClientTraffic{
		{InboundId: good.Id, Email: "gone", Reset: 0, Total: 100, Up: 100},
		{InboundId: bad.Id, Email: "used", Reset: 0, Total: 100, Up: 100},
	} {
		s := stat
		if err := db.Create(&s).Error; err != nil {
			t.Fatal(err)
		}
	}

	if _, err := svc.DelDepletedClients(-1); err == nil {
		t.Fatal("expected malformed settings error")
	}

	// Nothing may be half-deleted: both inbounds and both traffic
	// rows survive, good inbound's settings untouched.
	var inboundCount, trafficCount int64
	db.Model(&model.Inbound{}).Count(&inboundCount)
	db.Model(&xray.ClientTraffic{}).Count(&trafficCount)
	if inboundCount != 2 || trafficCount != 2 {
		t.Fatalf("after rollback inbounds=%d traffic=%d, want 2/2", inboundCount, trafficCount)
	}
	var gotGood model.Inbound
	if err := db.First(&gotGood, good.Id).Error; err != nil {
		t.Fatal(err)
	}
	if gotGood.Settings != good.Settings {
		t.Fatalf("good inbound settings changed despite rollback: %q", gotGood.Settings)
	}
}
