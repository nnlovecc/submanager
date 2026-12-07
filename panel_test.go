package main

import (
	"encoding/json"
	"testing"
)

// 3x-ui v3.11 returns settings/streamSettings/sniffing as JSON objects.
func TestInboundObjectFormSettings(t *testing.T) {
	raw := `{"id":43,"port":41913,"protocol":"vless","tag":"ncc-vision-41913","enable":true,
	"settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555","email":"a@b","flow":"xtls-rprx-vision","enable":true}],"decryption":"none"},
	"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"x","shortIds":["abcd"],"settings":{"publicKey":"PK","fingerprint":"chrome","serverName":"www.microsoft.com"}}},
	"sniffing":{"enabled":true,"destOverride":["http","tls"]},
	"clientStats":[],"trafficReset":"never","lastTrafficResetTime":0}`
	var in XUIInbound
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatalf("unmarshal object-form inbound: %v", err)
	}
	clients, err := in.Clients()
	if err != nil {
		t.Fatalf("Clients(): %v", err)
	}
	if len(clients) != 1 || clients[0].Email != "a@b" {
		t.Fatalf("unexpected clients: %+v", clients)
	}
	ss, err := in.ParseStreamSettings()
	if err != nil {
		t.Fatalf("ParseStreamSettings(): %v", err)
	}
	if ss.Network != "tcp" || ss.Security != "reality" {
		t.Fatalf("unexpected stream: %+v", ss)
	}
}

// Older panels return the same fields as JSON strings.
func TestInboundStringFormSettings(t *testing.T) {
	raw := `{"id":1,"port":443,"protocol":"vless","enable":true,
	"settings":"{\"clients\":[],\"decryption\":\"none\"}",
	"streamSettings":"{\"network\":\"ws\",\"security\":\"tls\"}",
	"sniffing":"{\"enabled\":false}"}`
	var in XUIInbound
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatalf("unmarshal string-form inbound: %v", err)
	}
	ss, err := in.ParseStreamSettings()
	if err != nil || ss.Network != "ws" {
		t.Fatalf("unexpected stream: %+v err=%v", ss, err)
	}
}
