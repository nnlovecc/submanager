package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

const realityInboundJSON = `{
  "id": 1, "up": 0, "down": 0, "total": 0, "remark": "reality-node", "enable": true,
  "expiryTime": 0, "listen": "", "port": 443, "protocol": "vless",
  "settings": "{\"clients\":[{\"id\":\"11111111-2222-3333-4444-555555555555\",\"flow\":\"xtls-rprx-vision\",\"email\":\"existing@example.com\",\"limitIp\":0,\"totalGB\":0,\"expiryTime\":0,\"enable\":true,\"tgId\":0,\"subId\":\"\",\"comment\":\"\",\"reset\":0}],\"decryption\":\"none\",\"fallbacks\":[]}",
  "streamSettings": "{\"network\":\"tcp\",\"security\":\"reality\",\"tcpSettings\":{\"acceptProxyProtocol\":false,\"header\":{\"type\":\"none\"}},\"realitySettings\":{\"show\":false,\"xver\":0,\"dest\":\"www.microsoft.com:443\",\"serverNames\":[\"www.microsoft.com\"],\"privateKey\":\"PRIVATE\",\"shortIds\":[\"abcd1234\",\"\"],\"settings\":{\"publicKey\":\"PUBKEY123\",\"fingerprint\":\"chrome\",\"serverName\":\"www.microsoft.com\",\"spiderX\":\"/\"}}}",
  "tag": "inbound-443", "sniffing": "{}", "clientStats": []
}`

const wsInboundJSON = `{
  "id": 2, "remark": "ws-node", "enable": true, "port": 8443, "protocol": "vless",
  "settings": "{\"clients\":[],\"decryption\":\"none\"}",
  "streamSettings": "{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"acceptProxyProtocol\":false,\"path\":\"/ray\",\"host\":\"cdn.example.com\",\"headers\":{}},\"tlsSettings\":{\"serverName\":\"ws.example.com\",\"alpn\":[\"h2\",\"http/1.1\"],\"fingerprint\":\"firefox\"}}",
  "clientStats": []
}`

const grpcInboundJSON = `{
  "id": 3, "remark": "grpc-node", "enable": true, "port": 443, "protocol": "vless",
  "settings": "{\"clients\":[],\"decryption\":\"none\"}",
  "streamSettings": "{\"network\":\"grpc\",\"security\":\"tls\",\"grpcSettings\":{\"serviceName\":\"GunService\",\"multiMode\":true},\"tlsSettings\":{\"serverName\":\"grpc.example.com\"}}",
  "clientStats": []
}`

func mustInbound(t *testing.T, raw string) *XUIInbound {
	t.Helper()
	var in XUIInbound
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	return &in
}

func TestLinkGenReality(t *testing.T) {
	in := mustInbound(t, realityInboundJSON)
	client := &XUIClient{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Email: "sub-x-1", Flow: "xtls-rprx-vision"}
	spec, err := SpecFromInbound(in, client, "panel.example.com", "", "", "Tokyo Reality")
	if err != nil {
		t.Fatal(err)
	}
	link := spec.BuildLink()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "vless" || u.Host != "panel.example.com:443" {
		t.Fatalf("unexpected link host: %s", link)
	}
	if u.User.Username() != client.ID {
		t.Fatalf("uuid mismatch: %s", link)
	}
	q := u.Query()
	checks := map[string]string{
		"encryption": "none", "type": "tcp", "security": "reality",
		"flow": "xtls-rprx-vision", "sni": "www.microsoft.com",
		"pbk": "PUBKEY123", "sid": "abcd1234", "fp": "chrome", "spx": "/",
	}
	for k, want := range checks {
		if got := q.Get(k); got != want {
			t.Errorf("param %s = %q, want %q (link: %s)", k, got, want, link)
		}
	}
	if u.Fragment != "Tokyo Reality" {
		t.Errorf("fragment = %q", u.Fragment)
	}
}

func TestLinkGenWSTLS(t *testing.T) {
	in := mustInbound(t, wsInboundJSON)
	client := &XUIClient{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Flow: "xtls-rprx-vision"}
	spec, err := SpecFromInbound(in, client, "panel.example.com", "", "", "WS Node")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Flow != "" {
		t.Errorf("flow must be cleared for ws, got %q", spec.Flow)
	}
	u, _ := url.Parse(spec.BuildLink())
	q := u.Query()
	checks := map[string]string{
		"type": "ws", "security": "tls", "path": "/ray", "host": "cdn.example.com",
		"sni": "ws.example.com", "fp": "firefox", "alpn": "h2,http/1.1",
	}
	for k, want := range checks {
		if got := q.Get(k); got != want {
			t.Errorf("param %s = %q, want %q", k, got, want)
		}
	}
	if u.Host != "panel.example.com:8443" {
		t.Errorf("host = %s", u.Host)
	}
}

func TestLinkGenGRPC(t *testing.T) {
	in := mustInbound(t, grpcInboundJSON)
	client := &XUIClient{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
	spec, err := SpecFromInbound(in, client, "panel.example.com", "grpc-host.example.com", "", "gRPC")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Host != "grpc-host.example.com" {
		t.Errorf("host override not applied: %s", spec.Host)
	}
	u, _ := url.Parse(spec.BuildLink())
	q := u.Query()
	if q.Get("type") != "grpc" || q.Get("serviceName") != "GunService" || q.Get("mode") != "multi" {
		t.Errorf("grpc params wrong: %s", spec.BuildLink())
	}
	if q.Get("sni") != "grpc.example.com" || q.Get("security") != "tls" {
		t.Errorf("tls params wrong: %s", spec.BuildLink())
	}
}

func TestParseStaticLink(t *testing.T) {
	link := "vless://123e4567-e89b-12d3-a456-426614174000@203.0.113.10:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=ABC123&sid=ff01&spx=%2F&type=tcp&flow=xtls-rprx-vision#%E4%B8%9C%E4%BA%AC%20%E8%8A%82%E7%82%B9"
	spec, err := ParseVLESSLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Name != "东京 节点" {
		t.Errorf("name = %q", spec.Name)
	}
	if spec.Host != "203.0.113.10" || spec.Port != 443 || spec.Security != "reality" {
		t.Errorf("spec wrong: %+v", spec)
	}
	if spec.PublicKey != "ABC123" || spec.ShortID != "ff01" || spec.Flow != "xtls-rprx-vision" || spec.SpiderX != "/" {
		t.Errorf("reality params wrong: %+v", spec)
	}

	ws := "vless://123e4567-e89b-12d3-a456-426614174000@ws.example.com:8443?encryption=none&security=tls&sni=ws.example.com&type=ws&host=cdn.example.com&path=%2Fray#WS"
	spec2, err := ParseVLESSLink(ws)
	if err != nil {
		t.Fatal(err)
	}
	if spec2.Network != "ws" || spec2.Path != "/ray" || spec2.HostHeader != "cdn.example.com" {
		t.Errorf("ws parse wrong: %+v", spec2)
	}

	if _, err := ParseVLESSLink("trojan://x@example.com:443#x"); err == nil {
		t.Error("non-vless link must be rejected")
	}
}

func TestConvertClashSingBox(t *testing.T) {
	specs := []*NodeSpec{
		{Name: "Tokyo", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Host: "panel.example.com", Port: 443,
			Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision", SNI: "www.microsoft.com",
			Fingerprint: "chrome", PublicKey: "PUBKEY123", ShortID: "abcd1234"},
		{Name: "WS Node", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Host: "ws.example.com", Port: 8443,
			Network: "ws", Security: "tls", SNI: "ws.example.com", Path: "/ray", HostHeader: "cdn.example.com"},
		{Name: "Tokyo", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Host: "panel.example.com", Port: 443,
			Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision", SNI: "www.microsoft.com",
			Fingerprint: "chrome", PublicKey: "PUBKEY123", ShortID: "abcd1234"},
	}
	clash := RenderClash(specs)
	for _, want := range []string{"type: vless", "reality-opts:", "public-key: \"PUBKEY123\"", "short-id: \"abcd1234\"",
		"flow: \"xtls-rprx-vision\"", "ws-opts:", "path: \"/ray\"", "Host: \"cdn.example.com\"",
		"proxy-groups:", "MATCH,PROXY", "\"Tokyo-2\""} {
		if !strings.Contains(clash, want) {
			t.Errorf("clash output missing %q\n%s", want, clash)
		}
	}
	sb, err := RenderSingBox(specs)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := json.Unmarshal([]byte(sb), &parsed); err != nil {
		t.Fatalf("singbox json invalid: %v", err)
	}
	if len(parsed.Outbounds) != 4 {
		t.Fatalf("expected 4 outbounds, got %d", len(parsed.Outbounds))
	}
	if parsed.Route["final"] != "proxy" {
		t.Errorf("route final wrong: %v", parsed.Route)
	}
	// find reality outbound
	found := false
	for _, ob := range parsed.Outbounds {
		if ob["tag"] == "Tokyo" {
			tlsCfg := ob["tls"].(map[string]any)
			reality := tlsCfg["reality"].(map[string]any)
			if reality["public_key"] != "PUBKEY123" || reality["short_id"] != "abcd1234" {
				t.Errorf("reality wrong: %v", reality)
			}
			if ob["flow"] != "xtls-rprx-vision" {
				t.Errorf("flow wrong: %v", ob["flow"])
			}
			found = true
		}
	}
	if !found {
		t.Error("Tokyo outbound not found")
	}
}

func TestLinkGenNodeAddress(t *testing.T) {
	in := mustInbound(t, realityInboundJSON)
	in.NodeID = 12
	client := &XUIClient{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Flow: "xtls-rprx-vision"}
	spec, err := SpecFromInbound(in, client, "panel.example.com", "", "node.example.com", "Remote")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Host != "node.example.com" {
		t.Errorf("node address not applied: %s", spec.Host)
	}
	spec2, err := SpecFromInbound(in, client, "panel.example.com", "override.example.com", "node.example.com", "Remote")
	if err != nil {
		t.Fatal(err)
	}
	if spec2.Host != "override.example.com" {
		t.Errorf("host override should win: %s", spec2.Host)
	}
}
