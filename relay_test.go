package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRelayProc is an in-memory relayProcess for tests.
type fakeRelayProc struct {
	mu      sync.Mutex
	running bool
	starts  int
	stops   int
	exited  chan struct{}
}

func (f *fakeRelayProc) Start(binPath, configPath, logPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := os.Stat(configPath); err != nil {
		return err
	}
	f.running = true
	f.starts++
	f.exited = make(chan struct{})
	return nil
}

func (f *fakeRelayProc) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running {
		close(f.exited)
	}
	f.running = false
	f.stops++
	return nil
}

func (f *fakeRelayProc) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func (f *fakeRelayProc) Exited() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exited
}

func setupRelay(t *testing.T, srv *Server) (*relayEngine, *fakeRelayProc, map[string][2]int64) {
	t.Helper()
	_ = srv.store.SetKV("public_base_url", "https://sub.example.com")
	e := newRelayEngine(srv)
	bin := "/fake/xray"
	e.binaryOverride = &bin
	fp := &fakeRelayProc{}
	e.proc = fp
	e.debounce = 0
	e.configDir = t.TempDir()
	stats := map[string][2]int64{}
	e.statsQuery = func(apiPort int) (map[string][2]int64, error) { return stats, nil }
	srv.relay = e
	return e, fp, stats
}

func makeRelaySub(t *testing.T, srv *Server, expiry int64, limitBytes int64) (*Node, *Subscription) {
	t.Helper()
	links := "vless://11111111-1111-1111-1111-111111111111@upstream1.example.com:443?security=tls&sni=upstream1.example.com&type=ws&host=upstream1.example.com&path=%2Fws#Up1\n" +
		"vless://22222222-2222-2222-2222-222222222222@upstream2.example.com:8443?security=reality&sni=www.microsoft.com&type=tcp&pbk=PK&sid=ab#Up2"
	node := &Node{Kind: "static", Name: "relay-static", Enabled: true, StaticLink: links, RelayEnabled: true}
	if err := srv.store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "relay-sub", Token: randomToken(),
		ExpiryAt: expiry, TrafficLimitBytes: limitBytes,
		Enabled: true, State: "active", NodeIDs: []int64{node.ID},
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	return node, sub
}

func TestSpecKey(t *testing.T) {
	s := &NodeSpec{Host: "a.example.com", Port: 443, UUID: "u", Network: "ws", Path: "/x", Security: "tls"}
	k := specKeyOf(s)
	if len(k) != 16 {
		t.Fatalf("spec key length = %d, want 16", len(k))
	}
	if specKeyOf(s) != k {
		t.Fatal("spec key not stable")
	}
	s2 := *s
	s2.Port = 8443
	if specKeyOf(&s2) == k {
		t.Fatal("different port must yield different key")
	}
}

func TestRelayConfigRouting(t *testing.T) {
	st := relaySettings{Host: "sub.example.com", Path: "/relay-ws", Port: 18090, APIPort: 18091}
	spec1 := &NodeSpec{Host: "up1.example.com", Port: 443, UUID: "u1", Network: "ws", Security: "tls", SNI: "up1.example.com", HostHeader: "up1.example.com", Path: "/ws"}
	spec2 := &NodeSpec{Host: "up2.example.com", Port: 8443, UUID: "u2", Network: "tcp", Security: "reality", SNI: "www.microsoft.com", PublicKey: "PK", ShortID: "ab", Flow: "xtls-rprx-vision"}
	k1, k2 := specKeyOf(spec1), specKeyOf(spec2)
	clients := []*RelayClient{
		{Email: "relay-a", UUID: "ru1", SpecKey: k1},
		{Email: "relay-b", UUID: "ru2", SpecKey: k2},
	}
	cfgBytes, err := buildRelayConfig(st, clients, map[string]*NodeSpec{k1: spec1, k2: spec2})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	// unmatched users fall through to the first outbound = blackhole
	if cfg.Outbounds[0]["tag"] != "blocked" || cfg.Outbounds[0]["protocol"] != "blackhole" {
		t.Fatalf("first outbound must be blackhole, got %v", cfg.Outbounds[0])
	}
	// api rule first
	if len(cfg.Routing.Rules) == 0 || cfg.Routing.Rules[0]["outboundTag"] != "api" {
		t.Fatalf("first routing rule must route api inbound, got %v", cfg.Routing.Rules)
	}
	byUser := map[string]string{}
	for _, r := range cfg.Routing.Rules {
		if users, ok := r["user"].([]any); ok && len(users) == 1 {
			byUser[users[0].(string)] = r["outboundTag"].(string)
		}
	}
	if byUser["relay-a"] != "out-"+k1 || byUser["relay-b"] != "out-"+k2 {
		t.Fatalf("user routing wrong: %v", byUser)
	}
	// main inbound: vless+ws on relay port/path with both clients
	var mainIn map[string]any
	for _, in := range cfg.Inbounds {
		if in["tag"] == relayInboundTag {
			mainIn = in
		}
	}
	if mainIn == nil {
		t.Fatal("relay inbound missing")
	}
	if int(mainIn["port"].(float64)) != 18090 {
		t.Fatalf("relay inbound port = %v", mainIn["port"])
	}
	ss := mainIn["streamSettings"].(map[string]any)
	if ss["wsSettings"].(map[string]any)["path"] != "/relay-ws" {
		t.Fatalf("ws path wrong: %v", ss)
	}
	inClients := mainIn["settings"].(map[string]any)["clients"].([]any)
	if len(inClients) != 2 {
		t.Fatalf("inbound clients = %d, want 2", len(inClients))
	}
	// outbounds carry upstream stream settings
	outs := map[string]map[string]any{}
	for _, o := range cfg.Outbounds {
		outs[o["tag"].(string)] = o
	}
	o1ss := outs["out-"+k1]["streamSettings"].(map[string]any)
	if o1ss["wsSettings"].(map[string]any)["path"] != "/ws" {
		t.Fatalf("ws outbound path wrong: %v", o1ss)
	}
	if o1ss["tlsSettings"].(map[string]any)["serverName"] != "up1.example.com" {
		t.Fatalf("tls outbound sni wrong: %v", o1ss)
	}
	o2ss := outs["out-"+k2]["streamSettings"].(map[string]any)
	if o2ss["realitySettings"].(map[string]any)["publicKey"] != "PK" {
		t.Fatalf("reality outbound wrong: %v", o2ss)
	}
	users := outs["out-"+k2]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["users"].([]any)
	if users[0].(map[string]any)["flow"] != "xtls-rprx-vision" {
		t.Fatalf("reality flow missing: %v", users)
	}
}

func TestRelayLifecycle(t *testing.T) {
	srv, _ := newTestServer(t)
	e, fp, _ := setupRelay(t, srv)
	now := time.Now().Unix()
	_, sub := makeRelaySub(t, srv, now+86400, 0)

	e.reconcile()
	clients, err := srv.store.ListRelayClientsBySub(sub.ID)
	if err != nil || len(clients) != 2 {
		t.Fatalf("relay clients = %v, err=%v", clients, err)
	}
	uuids := map[string]string{}
	for _, c := range clients {
		if !c.Enabled {
			t.Fatalf("client %s should be enabled", c.Email)
		}
		uuids[c.Email] = c.UUID
	}
	if !fp.Running() {
		t.Fatal("xray should be running after reconcile")
	}
	cfgData, err := os.ReadFile(e.configPath())
	if err != nil {
		t.Fatal(err)
	}
	for email := range uuids {
		if !strings.Contains(string(cfgData), email) {
			t.Fatalf("config missing client %s", email)
		}
	}
	// subView reports relay nodes
	view := srv.subView(sub, httptest.NewRequest("GET", "/", nil))
	if view["hasRelayNodes"] != true {
		t.Fatalf("subView hasRelayNodes = %v", view["hasRelayNodes"])
	}

	// expire the subscription → clients disabled, xray stopped
	sub.ExpiryAt = now - 10
	sub.State = "active"
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	srv.expireSweep()
	clients, _ = srv.store.ListRelayClientsBySub(sub.ID)
	for _, c := range clients {
		if c.Enabled {
			t.Fatalf("client %s should be disabled after expiry", c.Email)
		}
	}
	if fp.Running() {
		t.Fatal("xray should stop when no enabled clients remain")
	}

	// renew → clients re-enabled with the same UUIDs
	sub.ExpiryAt = now + 86400
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	_ = srv.store.UpdateSubState(sub.ID, "active", true)
	e.reconcile()
	clients, _ = srv.store.ListRelayClientsBySub(sub.ID)
	for _, c := range clients {
		if !c.Enabled {
			t.Fatalf("client %s should be re-enabled after renew", c.Email)
		}
		if uuids[c.Email] != c.UUID {
			t.Fatalf("client %s uuid changed across renew", c.Email)
		}
	}
	if !fp.Running() {
		t.Fatal("xray should restart after renew")
	}
}

func TestRelayStatsDelta(t *testing.T) {
	srv, _ := newTestServer(t)
	e, _, stats := setupRelay(t, srv)
	now := time.Now().Unix()
	_, sub := makeRelaySub(t, srv, now+86400, 0)
	e.reconcile()
	clients, _ := srv.store.ListRelayClientsBySub(sub.ID)
	email := clients[0].Email

	total := func() int64 {
		fresh, _ := srv.store.GetSub(sub.ID)
		return fresh.TrafficUp + fresh.TrafficDown
	}

	stats[email] = [2]int64{100, 200}
	e.tick()
	if total() != 300 {
		t.Fatalf("after first poll total = %d, want 300", total())
	}
	stats[email] = [2]int64{150, 260}
	e.tick()
	if total() != 410 {
		t.Fatalf("after second poll total = %d, want 410", total())
	}
	// reset rebases counters: only post-reset deltas count
	srv.resetSubTraffic(sub)
	if total() != 0 {
		t.Fatalf("after reset total = %d, want 0", total())
	}
	stats[email] = [2]int64{160, 270}
	e.tick()
	if total() != 20 {
		t.Fatalf("after reset+poll total = %d, want 20", total())
	}
	// counter reset (xray restarted): raw smaller than baseline counts in full
	stats[email] = [2]int64{5, 5}
	e.tick()
	if total() != 30 {
		t.Fatalf("after counter reset total = %d, want 30", total())
	}
}

func TestRelayOverLimit(t *testing.T) {
	srv, _ := newTestServer(t)
	e, fp, stats := setupRelay(t, srv)
	now := time.Now().Unix()
	_, sub := makeRelaySub(t, srv, now+86400, 1000)
	e.reconcile()
	clients, _ := srv.store.ListRelayClientsBySub(sub.ID)
	email := clients[0].Email

	stats[email] = [2]int64{600, 600}
	e.tick()
	fresh, _ := srv.store.GetSub(sub.ID)
	if fresh.TrafficUp+fresh.TrafficDown != 1200 {
		t.Fatalf("total = %d, want 1200", fresh.TrafficUp+fresh.TrafficDown)
	}
	clients, _ = srv.store.ListRelayClientsBySub(sub.ID)
	for _, c := range clients {
		if c.Enabled {
			t.Fatalf("client %s should be disabled over limit", c.Email)
		}
	}
	if fp.Running() {
		t.Fatal("xray should stop when all clients are over limit")
	}

	// reset traffic → re-enabled
	srv.resetSubTraffic(sub)
	e.reconcile()
	clients, _ = srv.store.ListRelayClientsBySub(sub.ID)
	for _, c := range clients {
		if !c.Enabled {
			t.Fatalf("client %s should be re-enabled after reset", c.Email)
		}
	}
	stats[email] = [2]int64{50, 50}
	e.tick()
	fresh, _ = srv.store.GetSub(sub.ID)
	if fresh.TrafficUp+fresh.TrafficDown != 100 {
		t.Fatalf("total after reset+poll = %d, want 100", fresh.TrafficUp+fresh.TrafficDown)
	}
}

func TestRelaySpecOutput(t *testing.T) {
	srv, _ := newTestServer(t)
	e, _, _ := setupRelay(t, srv)
	now := time.Now().Unix()
	_, sub := makeRelaySub(t, srv, now+86400, 0)
	e.reconcile()
	clients, _ := srv.store.ListRelayClientsBySub(sub.ID)
	uuidSet := map[string]bool{}
	for _, c := range clients {
		uuidSet[c.UUID] = true
	}

	specs, links, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || len(links) != 2 {
		t.Fatalf("specs=%d links=%d, want 2/2", len(specs), len(links))
	}
	for _, s := range specs {
		if s.Host != "sub.example.com" || s.Port != 443 || s.Network != "ws" || s.Security != "tls" {
			t.Fatalf("relay spec params wrong: %+v", s)
		}
		if s.SNI != "sub.example.com" || s.Path != "/relay-ws" {
			t.Fatalf("relay spec sni/path wrong: %+v", s)
		}
		if !uuidSet[s.UUID] {
			t.Fatalf("relay spec uuid %s not a relay client uuid", s.UUID)
		}
	}
	for _, l := range links {
		if !strings.Contains(l, "@sub.example.com:443") {
			t.Fatalf("relay link wrong: %s", l)
		}
	}
}

func TestRelayFallbackNoBinary(t *testing.T) {
	srv, _ := newTestServer(t)
	e, _, _ := setupRelay(t, srv)
	empty := ""
	e.binaryOverride = &empty
	now := time.Now().Unix()
	_, sub := makeRelaySub(t, srv, now+86400, 0)

	if ok, reason := e.available(); ok || !strings.Contains(reason, "未找到 xray") {
		t.Fatalf("available = %v, %q", ok, reason)
	}
	specs, _, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 {
		t.Fatalf("specs = %d, want 2", len(specs))
	}
	hosts := map[string]bool{}
	for _, s := range specs {
		hosts[s.Host] = true
	}
	if !hosts["upstream1.example.com"] || !hosts["upstream2.example.com"] {
		t.Fatalf("fallback must emit direct upstream specs, got %v", hosts)
	}
}

func TestParseXrayStats(t *testing.T) {
	jsonOut := []byte(`{"stat":[{"name":"user>>>relay-a>>>traffic>>>uplink","value":"123"},{"name":"user>>>relay-a>>>traffic>>>downlink","value":456}]}`)
	got, err := parseXrayStatsOutput(jsonOut)
	if err != nil || got["relay-a"] != [2]int64{123, 456} {
		t.Fatalf("json parse: %v err=%v", got, err)
	}
	// real xray 26.5.9 output: zero counters omit the value field entirely
	realOut := []byte("{\n    \"stat\": [\n        {\"name\": \"user>>>relay-ws>>>traffic>>>downlink\", \"value\": 149},\n        {\"name\": \"user>>>relay-tcp>>>traffic>>>downlink\"},\n        {\"name\": \"user>>>relay-tcp>>>traffic>>>uplink\", \"value\": 860}\n    ]\n}")
	got, err = parseXrayStatsOutput(realOut)
	if err != nil || got["relay-ws"] != [2]int64{0, 149} || got["relay-tcp"] != [2]int64{860, 0} {
		t.Fatalf("real parse: %v err=%v", got, err)
	}
	textOut := []byte("name: \"user>>>relay-b>>>traffic>>>uplink\" value: 77\nname: \"user>>>relay-b>>>traffic>>>downlink\" value: 88\n")
	got, err = parseXrayStatsOutput(textOut)
	if err != nil || got["relay-b"] != [2]int64{77, 88} {
		t.Fatalf("text parse: %v err=%v", got, err)
	}
}
