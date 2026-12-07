package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const remoteLink1 = "vless://11111111-2222-3333-4444-555555555555@jp1.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY1&sid=ab12&type=tcp&flow=xtls-rprx-vision#Tokyo-01"
const remoteLink2 = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@sg1.example.com:8443?encryption=none&security=tls&sni=sg1.example.com&type=ws&path=%2Fws&host=sg1.example.com#Singapore-01"

func TestParseSubscriptionBase64(t *testing.T) {
	plain := remoteLink1 + "\n" + remoteLink2 + "\nvmess://eyJ2IjoiMiJ9\n"
	body := base64.StdEncoding.EncodeToString([]byte(plain))
	// insert line breaks like some airports do
	body = body[:20] + "\n" + body[20:]
	links, skipped, err := parseSubscriptionBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 {
		t.Fatalf("links = %d, want 2 (%v)", len(links), links)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1 (vmess)", skipped)
	}
	if links[0] != remoteLink1 || links[1] != remoteLink2 {
		t.Errorf("links mismatch: %v", links)
	}
}

func TestParseSubscriptionBase64Raw(t *testing.T) {
	body := base64.RawStdEncoding.EncodeToString([]byte(remoteLink1))
	links, _, err := parseSubscriptionBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0] != remoteLink1 {
		t.Fatalf("links = %v", links)
	}
}

func TestParseSubscriptionPlainLines(t *testing.T) {
	body := "# airport remarks\n" + remoteLink1 + "\n\ntrojan://pass@x.example.com:443#T1\n" + remoteLink2 + "\n"
	links, skipped, err := parseSubscriptionBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 {
		t.Fatalf("links = %d, want 2", len(links))
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1 (trojan)", skipped)
	}
}

const clashYAMLFixture = `
proxies:
  - name: "HK Reality"
    type: vless
    server: hk1.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: PUBKEYHK
      short-id: ab12
  - name: "JP WS"
    type: vless
    server: jp2.example.com
    port: 8443
    uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    network: ws
    tls: true
    servername: jp2.example.com
    skip-cert-verify: true
    alpn:
      - h2
      - http/1.1
    ws-opts:
      path: /ray
      headers:
        Host: cdn.example.com
  - name: "US gRPC"
    type: vless
    server: us1.example.com
    port: 443
    uuid: 99999999-8888-7777-6666-555555555555
    network: grpc
    tls: true
    servername: us1.example.com
    grpc-opts:
      grpc-service-name: GunService
  - name: "SS Node"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
`

func TestParseClashYAML(t *testing.T) {
	links, skipped, err := parseSubscriptionBody([]byte(clashYAMLFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 3 {
		t.Fatalf("links = %d, want 3 (%v)", len(links), links)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1 (ss)", skipped)
	}

	reality, err := ParseVLESSLink(links[0])
	if err != nil {
		t.Fatal(err)
	}
	if reality.Security != "reality" || reality.PublicKey != "PUBKEYHK" || reality.ShortID != "ab12" ||
		reality.SNI != "www.microsoft.com" || reality.Flow != "xtls-rprx-vision" || reality.Name != "HK Reality" {
		t.Errorf("reality spec wrong: %+v", reality)
	}

	ws, err := ParseVLESSLink(links[1])
	if err != nil {
		t.Fatal(err)
	}
	if ws.Network != "ws" || ws.Path != "/ray" || ws.HostHeader != "cdn.example.com" ||
		!ws.AllowInsecure || len(ws.ALPN) != 2 || ws.Flow != "" {
		t.Errorf("ws spec wrong: %+v", ws)
	}

	grpc, err := ParseVLESSLink(links[2])
	if err != nil {
		t.Fatal(err)
	}
	if grpc.Network != "grpc" || grpc.ServiceName != "GunService" || grpc.Security != "tls" {
		t.Errorf("grpc spec wrong: %+v", grpc)
	}
}

func TestParseSubscriptionUserinfo(t *testing.T) {
	info := parseSubscriptionUserinfo("upload=1024; download=2048; total=107374182400; expire=1798761600")
	if info == nil {
		t.Fatal("userinfo nil")
	}
	if info.Upload != 1024 || info.Download != 2048 || info.Total != 107374182400 || info.Expire != 1798761600 {
		t.Errorf("userinfo wrong: %+v", info)
	}
	if parseSubscriptionUserinfo("") != nil {
		t.Error("empty header should give nil")
	}
	if parseSubscriptionUserinfo("garbage") != nil {
		t.Error("garbage header should give nil")
	}
}

func TestFetchRemoteAndPersist(t *testing.T) {
	srv, _ := newTestServer(t)
	var gotUA string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1798761600")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(remoteLink1 + "\n" + remoteLink2))))
	}))
	defer ts.Close()

	node := &Node{
		Kind: "remote", Name: "Airport A", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, ts.URL+"/sub?token=SECRETTOKEN"),
	}
	if err := srv.store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	if err := srv.refreshRemoteNode(node); err != nil {
		t.Fatal(err)
	}
	if gotUA != "v2rayN/6.0" {
		t.Errorf("UA = %q, want v2rayN/6.0", gotUA)
	}
	fresh, err := srv.store.GetNode(node.ID)
	if err != nil || fresh == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if fresh.RemoteNodeCount != 2 || fresh.RemoteSkipped != 0 || fresh.RemoteError != "" {
		t.Errorf("state wrong: count=%d skipped=%d err=%q", fresh.RemoteNodeCount, fresh.RemoteSkipped, fresh.RemoteError)
	}
	if fresh.RemoteUpdatedAt == 0 {
		t.Error("updatedAt not stamped")
	}
	var snapshot []string
	if err := json.Unmarshal([]byte(fresh.RemoteSnapshot), &snapshot); err != nil || len(snapshot) != 2 {
		t.Errorf("snapshot wrong: %v %v", snapshot, err)
	}
	if fresh.RemoteInfo == nil || fresh.RemoteInfo.Total != 1000 || fresh.RemoteInfo.Expire != 1798761600 {
		t.Errorf("userinfo wrong: %+v", fresh.RemoteInfo)
	}
	fullURL := ts.URL + "/sub?token=SECRETTOKEN"
	if fresh.RemoteURLMask != maskRemoteURL(fullURL) || strings.Contains(fresh.RemoteURLMask, "SECRETTOKEN") || !strings.HasSuffix(fresh.RemoteURLMask, "…") {
		t.Errorf("mask leaks or wrong: %q", fresh.RemoteURLMask)
	}
}

func TestFetchRemoteFailureKeepsSnapshotAndHidesURL(t *testing.T) {
	srv, _ := newTestServer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer ts.Close()

	node := &Node{
		Kind: "remote", Name: "Airport B", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, ts.URL+"/sub?token=SECRETTOKEN"),
	}
	if err := srv.store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	// seed an old snapshot
	if err := srv.store.SetRemoteState(node.ID, `["`+remoteLink1+`"]`, "", 1, 0); err != nil {
		t.Fatal(err)
	}
	err := srv.refreshRemoteNode(node)
	if err == nil {
		t.Fatal("expected fetch error")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") || strings.Contains(err.Error(), "/sub?") {
		t.Errorf("error leaks URL: %v", err)
	}
	fresh, _ := srv.store.GetNode(node.ID)
	if fresh.RemoteNodeCount != 1 || !strings.Contains(fresh.RemoteSnapshot, "Tokyo-01") {
		t.Errorf("old snapshot not kept: %+v", fresh)
	}
	if fresh.RemoteError == "" {
		t.Error("remoteError not recorded")
	}
}

func TestBuildSubSpecsWithRemoteAndDedupe(t *testing.T) {
	srv, _ := newTestServer(t)
	dup1 := strings.Replace(remoteLink1, "#Tokyo-01", "#Same Name", 1)
	dup2 := strings.Replace(remoteLink2, "#Singapore-01", "#Same Name", 1)
	snapshot, _ := json.Marshal([]string{dup1, dup2})
	remote := &Node{
		Kind: "remote", Name: "Airport A", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 2, 0); err != nil {
		t.Fatal(err)
	}

	nodes, _ := srv.store.ListNodes()
	panelNodeID := nodes[0].ID
	sub := &Subscription{
		Code: randomCode(8), Name: "remote-sub", Token: randomToken(),
		Enabled: true, State: "active", NodeIDs: []int64{panelNodeID, remote.ID},
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	specs, links, err := srv.buildSubSpecs(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 || len(links) != 3 {
		t.Fatalf("specs=%d links=%d, want 3/3", len(specs), len(links))
	}
	names := map[string]bool{}
	for _, s := range specs {
		if names[s.Name] {
			t.Errorf("duplicate name %q", s.Name)
		}
		names[s.Name] = true
	}
	if !names["Same Name"] || !names["Same Name-2"] {
		t.Errorf("dedupe suffix missing: %v", names)
	}
	// links are reserialized with the deduped names
	found := false
	for _, l := range links {
		if strings.Contains(l, "Same%20Name-2") || strings.Contains(l, "Same+Name-2") || strings.Contains(l, "Same Name-2") {
			found = true
		}
	}
	if !found {
		t.Errorf("deduped name not in links: %v", links)
	}
	clash := RenderClash(specs)
	if !strings.Contains(clash, "Same Name-2") {
		t.Errorf("clash output missing deduped name:\n%s", clash)
	}
}

func TestRemoteNameTemplate(t *testing.T) {
	srv, _ := newTestServer(t)
	snapshot, _ := json.Marshal([]string{remoteLink1})
	remote := &Node{
		Kind: "remote", Name: "Airport A", Enabled: true, NameTemplate: "[{node}] {name} ({sub})",
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 1, 0); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "mysub", Token: randomToken(),
		Enabled: true, State: "active", NodeIDs: []int64{remote.ID},
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	specs, _, err := srv.buildSubSpecs(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 1 || specs[0].Name != "[Airport A] Tokyo-01 (mysub)" {
		t.Fatalf("template name wrong: %+v", specs)
	}
}

func TestRefreshDueRemoteNodes(t *testing.T) {
	srv, _ := newTestServer(t)
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(remoteLink1))
	}))
	defer ts.Close()

	node := &Node{Kind: "remote", Name: "Airport C", Enabled: true, RemoteURLEnc: mustEncrypt(t, ts.URL)}
	if err := srv.store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	// never fetched -> due
	srv.refreshDueRemoteNodes()
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}
	// just fetched -> not due
	srv.refreshDueRemoteNodes()
	if hits != 1 {
		t.Fatalf("hits = %d, want still 1", hits)
	}
	// backdate beyond 6h -> due again
	if _, err := srv.store.db.Exec(`UPDATE nodes SET remote_updated_at=? WHERE id=?`, nowUnix()-7*3600, node.ID); err != nil {
		t.Fatal(err)
	}
	srv.refreshDueRemoteNodes()
	if hits != 2 {
		t.Fatalf("hits = %d, want 2", hits)
	}
	// error state: retry after 30min, not before
	if _, err := srv.store.db.Exec(`UPDATE nodes SET remote_error='boom', remote_updated_at=? WHERE id=?`, nowUnix()-10*60, node.ID); err != nil {
		t.Fatal(err)
	}
	srv.refreshDueRemoteNodes()
	if hits != 2 {
		t.Fatalf("hits = %d, want still 2 (error retry window)", hits)
	}
	if _, err := srv.store.db.Exec(`UPDATE nodes SET remote_updated_at=? WHERE id=?`, nowUnix()-31*60, node.ID); err != nil {
		t.Fatal(err)
	}
	srv.refreshDueRemoteNodes()
	if hits != 3 {
		t.Fatalf("hits = %d, want 3", hits)
	}
}
