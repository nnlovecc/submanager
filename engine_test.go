package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockPanel implements PanelAPI in memory.
type mockPanel struct {
	mu       sync.Mutex
	inbounds map[int64]*XUIInbound
	clients  map[string]*XUIClient // key: email
	nodes    []*XUINode
	added    []*XUIClient
	updated  []*XUIClient
	deleted  []string
	failAll  bool
}

func newMockPanel() *mockPanel {
	m := &mockPanel{inbounds: map[int64]*XUIInbound{}, clients: map[string]*XUIClient{}}
	var in XUIInbound
	_ = json.Unmarshal([]byte(realityInboundJSON), &in)
	m.inbounds[in.ID] = &in
	// pre-existing client not managed by us
	existing := in.FindClient("existing@example.com", "")
	if existing != nil {
		cp := *existing
		m.clients[cp.Email] = &cp
	}
	return m
}

func (m *mockPanel) syncSettingsLocked() {
	for _, in := range m.inbounds {
		clients := []*XUIClient{}
		for _, c := range m.clients {
			clients = append(clients, c)
		}
		data, _ := json.Marshal(map[string]any{"clients": clients, "decryption": "none"})
		in.Settings = flexString(data)
	}
}

func (m *mockPanel) ListInbounds() ([]*XUIInbound, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return nil, fmt.Errorf("panel down")
	}
	out := []*XUIInbound{}
	for _, in := range m.inbounds {
		out = append(out, in)
	}
	return out, nil
}

func (m *mockPanel) GetInbound(id int64) (*XUIInbound, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return nil, fmt.Errorf("panel down")
	}
	in, ok := m.inbounds[id]
	if !ok {
		return nil, fmt.Errorf("inbound not found")
	}
	cp := *in
	return &cp, nil
}

func (m *mockPanel) AddClient(inboundID int64, client *XUIClient) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return fmt.Errorf("panel down")
	}
	cp := *client
	m.clients[cp.Email] = &cp
	m.added = append(m.added, &cp)
	m.syncSettingsLocked()
	return nil
}

func (m *mockPanel) UpdateClient(inboundID int64, client *XUIClient) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return fmt.Errorf("panel down")
	}
	cp := *client
	m.clients[cp.Email] = &cp
	m.updated = append(m.updated, &cp)
	m.syncSettingsLocked()
	return nil
}

func (m *mockPanel) DelClient(inboundID int64, email, uuid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return fmt.Errorf("panel down")
	}
	for email, c := range m.clients {
		if c.ID == uuid {
			delete(m.clients, email)
			m.deleted = append(m.deleted, uuid)
		}
	}
	m.syncSettingsLocked()
	return nil
}

func (m *mockPanel) GetClientTraffics(email string) (*XUIClientTraffic, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return nil, fmt.Errorf("panel down")
	}
	c, ok := m.clients[email]
	if !ok {
		return nil, fmt.Errorf("client not found")
	}
	return &XUIClientTraffic{InboundID: 1, Enable: c.Enable, Email: email, Up: 1000, Down: 2000, Total: c.TotalGB, ExpiryTime: c.ExpiryTime}, nil
}

func (m *mockPanel) ResetClientTraffic(inboundID int64, email string) error {
	if m.failAll {
		return fmt.Errorf("panel down")
	}
	return nil
}

func (m *mockPanel) ListNodes() ([]*XUINode, error) {
	return m.nodes, nil
}

func (m *mockPanel) client(email string) *XUIClient {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clients[email]
}

func newTestServer(t *testing.T) (*Server, *mockPanel) {
	t.Helper()
	initServerKey("test-secret")
	stubGeoFailFast(t)
	store, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		cfg:           Config{Listen: "127.0.0.1:0", Timezone: "Asia/Urumqi"},
		store:         store,
		loc:           time.UTC,
		limiter:       newLoginLimiter(),
		panels:        newPanelPool(store),
		panelOverride: map[int64]PanelAPI{},
	}
	panel := &Panel{Name: "test-panel", BaseURL: "https://panel.example.com:522/knight", AuthMode: "token", TokenEnc: mustEncrypt(t, "tok")}
	if err := store.SavePanel(panel); err != nil {
		t.Fatal(err)
	}
	mock := newMockPanel()
	srv.panelOverride[panel.ID] = mock
	node := &Node{Kind: "panel", Name: "Tokyo Reality", Enabled: true, PanelID: panel.ID, InboundID: 1}
	if err := store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	return srv, mock
}

func mustEncrypt(t *testing.T, s string) string {
	t.Helper()
	enc, err := encryptBlob(s)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func makeSub(t *testing.T, srv *Server, expiry int64, trafficGB float64) *Subscription {
	t.Helper()
	nodes, _ := srv.store.ListNodes()
	sub := &Subscription{
		Code: randomCode(8), Name: "test-sub", Token: randomToken(),
		ExpiryAt: expiry, TrafficLimitBytes: int64(trafficGB * 1024 * 1024 * 1024),
		Enabled: true, State: "active", NodeIDs: []int64{nodes[0].ID},
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	return fresh
}

func TestEnsureCreatesClientWithExpiryAndTraffic(t *testing.T) {
	srv, mock := newTestServer(t)
	expiry := time.Now().Add(30 * 24 * time.Hour).Unix()
	sub := makeSub(t, srv, expiry, 100)
	srv.ensureSubClients(sub)

	email := subClientEmail(sub, sub.NodeIDs[0])
	c := mock.client(email)
	if c == nil {
		t.Fatalf("client %s not created", email)
	}
	if c.ExpiryTime != expiry*1000 {
		t.Errorf("expiryTime = %d, want %d", c.ExpiryTime, expiry*1000)
	}
	if c.TotalGB != 100*1024*1024*1024 {
		t.Errorf("totalGB = %d", c.TotalGB)
	}
	if !c.Enable {
		t.Error("client should be enabled")
	}
	if c.Flow != "xtls-rprx-vision" {
		t.Errorf("flow = %q", c.Flow)
	}
	// pre-existing unmanaged client must be untouched
	existing := mock.client("existing@example.com")
	if existing == nil || !existing.Enable || existing.ExpiryTime != 0 {
		t.Errorf("unmanaged client was modified: %+v", existing)
	}
	if len(mock.updated) != 0 {
		t.Errorf("expected no updates on first ensure, got %d", len(mock.updated))
	}
}

func TestExpiryDisablesAndRenewReenables(t *testing.T) {
	srv, mock := newTestServer(t)
	expiry := time.Now().Add(24 * time.Hour).Unix()
	sub := makeSub(t, srv, expiry, 0)
	srv.ensureSubClients(sub)
	email := subClientEmail(sub, sub.NodeIDs[0])
	if c := mock.client(email); c == nil || !c.Enable {
		t.Fatalf("client not enabled after ensure: %+v", c)
	}

	// simulate expiry: move expiry into the past, sweep
	_ = srv.store.UpdateSubExpiry(sub.ID, time.Now().Add(-time.Hour).Unix())
	srv.expireSweep()
	if c := mock.client(email); c == nil || c.Enable {
		t.Fatalf("client should be disabled after expiry: %+v", c)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	if fresh.State != "expired" {
		t.Fatalf("state = %q, want expired", fresh.State)
	}

	// renew: extend expiry, re-enable via ensure (mirrors handler flow)
	newExpiry := time.Now().Add(30 * 24 * time.Hour).Unix()
	_ = srv.store.UpdateSubExpiry(sub.ID, newExpiry)
	_ = srv.store.UpdateSubState(sub.ID, "active", true)
	fresh, _ = srv.store.GetSub(sub.ID)
	srv.ensureSubClients(fresh)
	c := mock.client(email)
	if c == nil || !c.Enable {
		t.Fatalf("client should be re-enabled after renew: %+v", c)
	}
	if c.ExpiryTime != newExpiry*1000 {
		t.Errorf("expiryTime after renew = %d, want %d", c.ExpiryTime, newExpiry*1000)
	}
}

func TestDeleteSubRemovesOnlyManagedClient(t *testing.T) {
	srv, mock := newTestServer(t)
	sub := makeSub(t, srv, time.Now().Add(24*time.Hour).Unix(), 0)
	srv.ensureSubClients(sub)
	srv.deleteSubClients(sub)
	email := subClientEmail(sub, sub.NodeIDs[0])
	if mock.client(email) != nil {
		t.Error("managed client should be deleted")
	}
	if mock.client("existing@example.com") == nil {
		t.Error("unmanaged client must survive")
	}
}

func TestPanelDownDoesNotCrash(t *testing.T) {
	srv, mock := newTestServer(t)
	mock.failAll = true
	sub := makeSub(t, srv, time.Now().Add(24*time.Hour).Unix(), 0)
	srv.ensureSubClients(sub) // must not panic
	srv.expireSweep()
	srv.syncTraffic()
	srv.refreshSnapshots()
	binding, _ := srv.store.GetSubClient(sub.ID, sub.NodeIDs[0])
	if binding == nil || binding.LastError == "" {
		t.Errorf("binding should record panel error: %+v", binding)
	}
}

func TestSubEndpoint(t *testing.T) {
	srv, _ := newTestServer(t)
	sub := makeSub(t, srv, time.Now().Add(24*time.Hour).Unix(), 50)
	srv.ensureSubClients(sub)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /sub/{token}", srv.handleSubEndpoint)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// valid base64
	resp, err := http.Get(ts.URL + "/sub/" + sub.Token)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Subscription-Userinfo"), "expire=") {
		t.Errorf("missing Subscription-Userinfo: %v", resp.Header)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil || !strings.Contains(string(decoded), "vless://") {
		t.Errorf("base64 body unexpected: %s (decoded: %s)", body, decoded)
	}

	// clash by UA
	req, _ := http.NewRequest("GET", ts.URL+"/sub/"+sub.Token, nil)
	req.Header.Set("User-Agent", "clash.meta/1.0")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body = readAll(t, resp)
	if !strings.Contains(body, "type: vless") || !strings.Contains(body, "reality-opts:") {
		t.Errorf("clash body wrong:\n%s", body)
	}

	// singbox by format param
	resp, err = http.Get(ts.URL + "/sub/" + sub.Token + "?format=singbox")
	if err != nil {
		t.Fatal(err)
	}
	body = readAll(t, resp)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("singbox not json: %v", err)
	}

	// expired -> 403
	_ = srv.store.UpdateSubExpiry(sub.ID, time.Now().Add(-time.Hour).Unix())
	resp, err = http.Get(ts.URL + "/sub/" + sub.Token)
	if err != nil {
		t.Fatal(err)
	}
	_ = readAll(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired status = %d, want 403", resp.StatusCode)
	}

	// unknown token -> 404
	resp, err = http.Get(ts.URL + "/sub/deadbeef")
	if err != nil {
		t.Fatal(err)
	}
	_ = readAll(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown status = %d, want 404", resp.StatusCode)
	}
}

func TestSubEndpointIPLimit(t *testing.T) {
	srv, _ := newTestServer(t)
	sub := makeSub(t, srv, time.Now().Add(24*time.Hour).Unix(), 0)
	sub.IPLimit = 1
	_ = srv.store.SaveSub(sub)
	srv.ensureSubClients(sub)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /sub/{token}", srv.handleSubEndpoint)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	fetch := func(ip string) int {
		req, _ := http.NewRequest("GET", ts.URL+"/sub/"+sub.Token, nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(t, resp)
		return resp.StatusCode
	}
	if code := fetch("203.0.113.1"); code != 200 {
		t.Fatalf("first fetch = %d", code)
	}
	if code := fetch("203.0.113.1"); code != 200 {
		t.Fatalf("same IP refetch = %d", code)
	}
	if code := fetch("203.0.113.2"); code != http.StatusForbidden {
		t.Fatalf("second IP = %d, want 403", code)
	}
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return string(buf)
}
