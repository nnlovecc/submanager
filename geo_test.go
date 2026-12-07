package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// stubGeoFailFast makes geo resolution fail instantly (no real DNS/HTTP),
// so name rendering falls back to empty geo variables.
func stubGeoFailFast(t *testing.T) {
	t.Helper()
	oldResolve, oldAPI, oldWho := geoResolveHost, geoIPAPIURL, geoIPWhoURL
	geoResolveHost = func(ctx context.Context, host string) (string, error) {
		return "", fmt.Errorf("stubbed DNS failure")
	}
	geoIPAPIURL = "http://127.0.0.1:1/"
	geoIPWhoURL = "http://127.0.0.1:1/"
	t.Cleanup(func() {
		geoResolveHost, geoIPAPIURL, geoIPWhoURL = oldResolve, oldAPI, oldWho
	})
}

// stubGeoJP points geo resolution at a local stub returning Japan/Tokyo.
func stubGeoJP(t *testing.T) *int {
	t.Helper()
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success", "country": "Japan", "countryCode": "JP",
			"regionName": "Tokyo", "city": "Tokyo",
		})
	}))
	t.Cleanup(ts.Close)
	oldResolve, oldAPI, oldWho := geoResolveHost, geoIPAPIURL, geoIPWhoURL
	geoResolveHost = func(ctx context.Context, host string) (string, error) {
		return "203.0.113.10", nil
	}
	geoIPAPIURL = ts.URL + "/"
	geoIPWhoURL = "http://127.0.0.1:1/"
	t.Cleanup(func() {
		geoResolveHost, geoIPAPIURL, geoIPWhoURL = oldResolve, oldAPI, oldWho
	})
	return &hits
}

func TestFlagEmoji(t *testing.T) {
	cases := map[string]string{
		"JP": "🇯🇵", "US": "🇺🇸", "jp": "🇯🇵", "SG": "🇸🇬",
		"": "", "J": "", "JPN": "", "12": "", "J1": "",
	}
	for in, want := range cases {
		if got := flagEmoji(in); got != want {
			t.Errorf("flagEmoji(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderNameTemplate(t *testing.T) {
	full := nameTemplateVars{
		Flag: "🇯🇵", Country: "日本", Region: "东京都", City: "东京",
		IP: "203.0.113.10", Host: "jp1.example.com", Name: "Tokyo-01",
		Node: "机场A", Sub: "我的订阅", Index: "01", Port: "443",
	}
	cases := []struct {
		tmpl string
		vars nameTemplateVars
		want string
	}{
		{"{flag} {country} · {name}", full, "🇯🇵 日本 · Tokyo-01"},
		{"{flag} {country} · {name}", nameTemplateVars{Name: "Tokyo-01"}, "Tokyo-01"},
		{"{name} - {city}", nameTemplateVars{Name: "Tokyo-01"}, "Tokyo-01"},
		{"{name} - {city}", full, "Tokyo-01 - 东京"},
		{"[{node}] {name} ({sub})", full, "[机场A] Tokyo-01 (我的订阅)"},
		{"{sub} {node} {index}", full, "我的订阅 机场A 01"},
		{"{country} {region} {city} {ip} {host} {port}", full, "日本 东京都 东京 203.0.113.10 jp1.example.com 443"},
		{"{flag}·{name}", nameTemplateVars{Name: "Tokyo-01"}, "Tokyo-01"},
		{"{name} · · {city}", full, "Tokyo-01 · 东京"},
		{"{unknown} {name}", full, "{unknown} Tokyo-01"},
		{"{flag} {country} · {name}", nameTemplateVars{}, ""},
	}
	for _, c := range cases {
		if got := renderNameTemplate(c.tmpl, c.vars); got != c.want {
			t.Errorf("render(%q) = %q, want %q", c.tmpl, got, c.want)
		}
	}
	// index formatting is two digits
	if got := fmt.Sprintf("%02d", 7); got != "07" {
		t.Errorf("index format broken: %s", got)
	}
}

func TestEffectiveNameTemplatePriority(t *testing.T) {
	sub := &Subscription{NameTemplate: "sub-tpl"}
	node := &Node{NameTemplate: "node-tpl"}
	if got := effectiveNameTemplate(sub, node, "global-tpl"); got != "sub-tpl" {
		t.Errorf("sub should win, got %q", got)
	}
	sub.NameTemplate = ""
	if got := effectiveNameTemplate(sub, node, "global-tpl"); got != "node-tpl" {
		t.Errorf("node should win, got %q", got)
	}
	node.NameTemplate = "  "
	if got := effectiveNameTemplate(sub, node, "global-tpl"); got != "global-tpl" {
		t.Errorf("global should win, got %q", got)
	}
	if got := effectiveNameTemplate(sub, node, ""); got != defaultNameTemplate {
		t.Errorf("builtin default expected, got %q", got)
	}
	if got := effectiveNameTemplate(nil, nil, ""); got != defaultNameTemplate {
		t.Errorf("nil-safe default expected, got %q", got)
	}
}

func TestGeoResolveAndCache(t *testing.T) {
	srv, _ := newTestServer(t)
	hits := stubGeoJP(t)

	info := srv.geoFor("jp1.example.com")
	if info.CountryCode != "JP" || info.Country != "日本" || info.City != "Tokyo" || info.IP != "203.0.113.10" {
		t.Fatalf("geo info wrong: %+v", info)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	// second call served from cache
	info2 := srv.geoFor("jp1.example.com")
	if info2.CountryCode != "JP" || *hits != 1 {
		t.Fatalf("cache miss: hits=%d info=%+v", *hits, info2)
	}
	// store round-trip
	stored, _, found, err := srv.store.GetGeo("jp1.example.com")
	if err != nil || !found || stored.CountryCode != "JP" {
		t.Fatalf("stored geo wrong: %+v found=%v err=%v", stored, found, err)
	}
}

func TestGeoFallbackToIPWho(t *testing.T) {
	srv, _ := newTestServer(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "fail", "message": "reserved range"})
	}))
	defer api.Close()
	who := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "country": "Singapore", "country_code": "SG",
			"region": "Singapore", "city": "Singapore",
		})
	}))
	defer who.Close()
	oldResolve, oldAPI, oldWho := geoResolveHost, geoIPAPIURL, geoIPWhoURL
	geoResolveHost = func(ctx context.Context, host string) (string, error) { return "203.0.113.20", nil }
	geoIPAPIURL = api.URL + "/"
	geoIPWhoURL = who.URL + "/"
	t.Cleanup(func() { geoResolveHost, geoIPAPIURL, geoIPWhoURL = oldResolve, oldAPI, oldWho })

	info := srv.geoFor("sg1.example.com")
	if info.CountryCode != "SG" || info.IP != "203.0.113.20" {
		t.Fatalf("fallback geo wrong: %+v", info)
	}
}

func TestGeoNegativeCache(t *testing.T) {
	srv, _ := newTestServer(t)
	// newTestServer already stubbed fail-fast geo
	info := srv.geoFor("nope.example.com")
	if info.CountryCode != "" || info.IP != "" {
		t.Fatalf("negative geo should be empty: %+v", info)
	}
	stored, _, found, _ := srv.store.GetGeo("nope.example.com")
	if !found || stored.CountryCode != "" {
		t.Fatalf("negative row not stored: %+v found=%v", stored, found)
	}
	// IP literal keeps IP even when lookup fails
	info = srv.geoFor("198.51.100.7")
	if info.IP != "198.51.100.7" {
		t.Fatalf("IP literal fallback wrong: %+v", info)
	}
}

func TestBuildSubSpecsRemoteGeoNames(t *testing.T) {
	srv, _ := newTestServer(t)
	stubGeoJP(t)
	snapshot, _ := json.Marshal([]string{remoteLink1, remoteLink2})
	remote := &Node{
		Kind: "remote", Name: "良心云", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 2, 0); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "geo-sub", Token: randomToken(),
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
	if len(specs) != 2 {
		t.Fatalf("specs = %d, want 2", len(specs))
	}
	// default template: "{flag} {country} · {name}" (stub returns Japan for both hosts)
	if specs[0].Name != "🇯🇵 日本 · Tokyo-01" {
		t.Errorf("spec0 name = %q", specs[0].Name)
	}
	if specs[1].Name != "🇯🇵 日本 · Singapore-01" {
		t.Errorf("spec1 name = %q", specs[1].Name)
	}
}

func TestBuildSubSpecsSubTemplatePriorityAndIndex(t *testing.T) {
	srv, _ := newTestServer(t)
	snapshot, _ := json.Marshal([]string{remoteLink1, remoteLink2})
	remote := &Node{
		Kind: "remote", Name: "Airport A", Enabled: true, NameTemplate: "node-{index}",
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 2, 0); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "mysub", Token: randomToken(),
		Enabled: true, State: "active", NodeIDs: []int64{remote.ID},
		NameTemplate: "{sub}-{node}-{index}",
	}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ := srv.store.GetSub(sub.ID)
	if fresh.NameTemplate != "{sub}-{node}-{index}" {
		t.Fatalf("sub nameTemplate not persisted: %q", fresh.NameTemplate)
	}
	specs, _, err := srv.buildSubSpecs(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || specs[0].Name != "mysub-Airport A-01" || specs[1].Name != "mysub-Airport A-02" {
		t.Fatalf("sub template names wrong: %+v", specs)
	}
	// dedupe still applies after rendering
	sub.NameTemplate = "{node}"
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	fresh, _ = srv.store.GetSub(sub.ID)
	specs, _, err = srv.buildSubSpecs(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || specs[0].Name != "Airport A" || specs[1].Name != "Airport A-2" {
		t.Fatalf("dedupe after render wrong: %+v", specs)
	}
}

func TestBuildSubSpecsGlobalTemplate(t *testing.T) {
	srv, _ := newTestServer(t)
	if err := srv.store.SetKV("global_name_template", "{name} [{host}:{port}]"); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal([]string{remoteLink1})
	remote := &Node{
		Kind: "remote", Name: "Airport A", Enabled: true,
		RemoteURLEnc: mustEncrypt(t, "https://airport.example.com/sub?token=x"),
	}
	if err := srv.store.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetRemoteState(remote.ID, string(snapshot), "", 1, 0); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		Code: randomCode(8), Name: "gsub", Token: randomToken(),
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
	if len(specs) != 1 || specs[0].Name != "Tokyo-01 [jp1.example.com:443]" {
		t.Fatalf("global template name wrong: %+v", specs)
	}
	if !strings.Contains(specs[0].BuildLink(), "Tokyo-01") {
		t.Errorf("link missing rendered name")
	}
}

func TestSplitVLESSLinksAndSanitize(t *testing.T) {
	text := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.2.3.4:443?security=tls#Node One\nvless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@5.6.7.8:443?security=tls#NodeTwo vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@9.9.9.9:443#Three"
	links := splitVLESSLinks(text)
	if len(links) != 3 {
		t.Fatalf("want 3 links, got %d: %v", len(links), links)
	}
	if got := sanitizeLinkName("Good Name\nvless://junk"); got != "Good Name" {
		t.Errorf("sanitize newline: %q", got)
	}
	if got := sanitizeLinkName("Name vless://aaaaaaaa@1.1.1.1:443#x"); got != "Name" {
		t.Errorf("sanitize embedded: %q", got)
	}
}

func TestStaticMultiLinkSpecs(t *testing.T) {
	srv, _ := newTestServer(t)
	node := &Node{Kind: "static", Name: "Bundle", Enabled: true, StaticLink: "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.2.3.4:443?encryption=none&security=tls&sni=example.com#Alpha\nvless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@5.6.7.8:443?encryption=none&security=tls&sni=example.com#Beta"}
	if err := srv.store.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{Name: "S", Enabled: true, NodeIDs: []int64{node.ID}}
	if err := srv.store.SaveSub(sub); err != nil {
		t.Fatal(err)
	}
	specs, links, err := srv.buildSubSpecs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || len(links) != 2 {
		t.Fatalf("want 2 specs/links, got %d/%d", len(specs), len(links))
	}
	if specs[0].Name == specs[1].Name {
		t.Errorf("names should differ: %q", specs[0].Name)
	}
}
