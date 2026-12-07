package main

import (
	"encoding/json"
	"testing"
)

func TestParseInfoKeywords(t *testing.T) {
	got := parseInfoKeywords("剩余流量，套餐到期\n官网; 通知：\r\n,")
	want := []string{"剩余流量", "套餐到期", "官网", "通知："}
	if len(got) != len(want) {
		t.Fatalf("parseInfoKeywords = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseInfoKeywords = %v, want %v", got, want)
		}
	}
	if kws := parseInfoKeywords("  "); len(kws) != 0 {
		t.Fatalf("blank keywords = %v, want empty", kws)
	}
}

func TestIsInfoEntry(t *testing.T) {
	kws := defaultInfoKeywords
	cases := []struct {
		name, host string
		want       bool
	}{
		{"剩余流量：100 GB", "hk1.airport.example", true},
		{"套餐到期：2027-01-01", "hk1.airport.example", true},
		{"官网：airport.example", "127.0.0.1", true},
		{"香港高速01", "127.0.0.1", true}, // placeholder host
		{"香港高速01", "example.com", true},
		{"香港高速01", "node.example.invalid", true},
		{"Expire: 2027-01-01", "hk1.airport.example", true}, // case-insensitive
		{"🇭🇰香港高速01|BGP|CMCU", "hk1.airport.example", false},
		{"Tokyo-01", "jp1.example.com", false}, // subdomain must not match example.com
		{"美国洛杉矶 01", "us1.airport.example", false},
	}
	for _, c := range cases {
		if got := isInfoEntry(c.name, c.host, kws); got != c.want {
			t.Errorf("isInfoEntry(%q, %q) = %v, want %v", c.name, c.host, got, c.want)
		}
	}
}

func TestStripLeadingFlag(t *testing.T) {
	cases := map[string]string{
		"🇭🇰香港高速01":     "香港高速01",
		"🇯🇵 Tokyo-01":   "Tokyo-01",
		"Tokyo-01":       "Tokyo-01",
		"🇺🇸":             "",
		"  🇸🇬 SG-01  ": "SG-01",
	}
	for in, want := range cases {
		if got := stripLeadingFlag(in); got != want {
			t.Errorf("stripLeadingFlag(%q) = %q, want %q", in, got, want)
		}
	}
}

func infoTestLinks() []string {
	mk := func(name, host string) string {
		spec := &NodeSpec{
			Name: name, UUID: "11111111-2222-3333-4444-555555555555",
			Host: host, Port: 443, Network: "tcp", Security: "tls", SNI: host,
		}
		return spec.BuildLink()
	}
	return []string{
		remoteLink1,
		mk("剩余流量：100 GB", "hk1.airport.example"),
		mk("官网：airport.example", "127.0.0.1"),
		mk("🇭🇰香港高速01|BGP|CMCU", "hk1.airport.example"),
	}
}

func setupInfoFilterSub(t *testing.T, srv *Server) *Subscription {
	t.Helper()
	snapshot, _ := json.Marshal(infoTestLinks())
	remote := &Node{
		Kind: "remote", Name: "良心云", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 4, 0); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "filter-sub", Token: randomToken(),
		Enabled: true, State: "active", NodeIDs: []int64{remote.ID},
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	return fresh
}

func TestBuildSubSpecsFiltersRemoteInfoEntries(t *testing.T) {
	srv, _ := newTestServer(t)
	stubGeoJP(t)
	sub := setupInfoFilterSub(t, srv)
	specs, links, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || len(links) != 2 {
		t.Fatalf("specs = %d links = %d, want 2/2 (info entries filtered)", len(specs), len(links))
	}
	if specs[0].Name != "🇯🇵 日本 · Tokyo-01" {
		t.Errorf("spec0 name = %q", specs[0].Name)
	}
	// original HK flag stripped, template flag kept: exactly one flag
	if specs[1].Name != "🇯🇵 日本 · 香港高速01|BGP|CMCU" {
		t.Errorf("spec1 name = %q, want single-flag name", specs[1].Name)
	}
}

func TestBuildSubSpecsInfoFilterDisabled(t *testing.T) {
	srv, _ := newTestServer(t)
	stubGeoJP(t)
	if err := srv.store.SetKV("remote_info_filter_enabled", "0"); err != nil {
		t.Fatal(err)
	}
	sub := setupInfoFilterSub(t, srv)
	specs, _, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 4 {
		t.Fatalf("specs = %d, want 4 with filter disabled", len(specs))
	}
}

func TestBuildSubSpecsInfoFilterCustomKeywords(t *testing.T) {
	srv, _ := newTestServer(t)
	stubGeoJP(t)
	// custom list replaces defaults: only 香港高速 filtered now
	if err := srv.store.SetKV("remote_info_keywords", "香港高速"); err != nil {
		t.Fatal(err)
	}
	sub := setupInfoFilterSub(t, srv)
	specs, _, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	// 剩余流量 passes (not in custom list), 官网 still filtered by placeholder host
	if len(specs) != 2 {
		t.Fatalf("specs = %d, want 2", len(specs))
	}
}
