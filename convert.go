package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// RenderBase64 renders newline-joined links as standard base64 (v2ray subscription format).
func RenderBase64(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
}

// RenderRaw renders newline-joined links as plain text.
func RenderRaw(links []string) string {
	return strings.Join(links, "\n")
}

// dedupeNames ensures unique node names for clash/sing-box (both require unique tags).
func dedupeNames(specs []*NodeSpec) []*NodeSpec {
	seen := map[string]int{}
	out := make([]*NodeSpec, 0, len(specs))
	for _, s := range specs {
		cp := *s
		if n, ok := seen[cp.Name]; ok {
			seen[cp.Name] = n + 1
			cp.Name = fmt.Sprintf("%s-%d", cp.Name, n+1)
		} else {
			seen[cp.Name] = 1
		}
		out = append(out, &cp)
	}
	return out
}

func yamlQuote(s string) string {
	// YAML double-quoted scalar; strconv.Quote produces Go syntax which is
	// compatible for the ASCII/UTF-8 strings we emit (escapes are a subset).
	return strconv.Quote(s)
}

// RenderClash renders a mihomo/Clash.Meta YAML config.
func RenderClash(specs []*NodeSpec) string {
	specs = dedupeNames(specs)
	var b strings.Builder
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nproxies:\n")
	names := []string{}
	for _, s := range specs {
		names = append(names, s.Name)
		b.WriteString("  - name: " + yamlQuote(s.Name) + "\n")
		b.WriteString("    type: vless\n")
		b.WriteString("    server: " + yamlQuote(s.Host) + "\n")
		b.WriteString(fmt.Sprintf("    port: %d\n", s.Port))
		b.WriteString("    uuid: " + yamlQuote(s.UUID) + "\n")
		network := s.Network
		if network == "" {
			network = "tcp"
		}
		b.WriteString("    network: " + network + "\n")
		b.WriteString("    udp: true\n")
		if s.Flow != "" {
			b.WriteString("    flow: " + yamlQuote(s.Flow) + "\n")
		}
		if s.Security == "tls" || s.Security == "reality" {
			b.WriteString("    tls: true\n")
			if s.SNI != "" {
				b.WriteString("    servername: " + yamlQuote(s.SNI) + "\n")
			}
			fp := s.Fingerprint
			if fp == "" {
				fp = "chrome"
			}
			b.WriteString("    client-fingerprint: " + yamlQuote(fp) + "\n")
			if len(s.ALPN) > 0 {
				b.WriteString("    alpn:\n")
				for _, a := range s.ALPN {
					b.WriteString("      - " + yamlQuote(a) + "\n")
				}
			}
			if s.AllowInsecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
		}
		if s.Security == "reality" {
			b.WriteString("    reality-opts:\n")
			b.WriteString("      public-key: " + yamlQuote(s.PublicKey) + "\n")
			if s.ShortID != "" {
				b.WriteString("      short-id: " + yamlQuote(s.ShortID) + "\n")
			}
		}
		switch network {
		case "ws":
			b.WriteString("    ws-opts:\n")
			path := s.Path
			if path == "" {
				path = "/"
			}
			b.WriteString("      path: " + yamlQuote(path) + "\n")
			if s.HostHeader != "" {
				b.WriteString("      headers:\n        Host: " + yamlQuote(s.HostHeader) + "\n")
			}
		case "grpc":
			b.WriteString("    grpc-opts:\n")
			b.WriteString("      grpc-service-name: " + yamlQuote(s.ServiceName) + "\n")
		}
	}
	b.WriteString("proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n")
	for _, n := range names {
		b.WriteString("      - " + yamlQuote(n) + "\n")
	}
	b.WriteString("rules:\n  - MATCH,PROXY\n")
	return b.String()
}

// RenderSingBox renders a sing-box JSON config.
func RenderSingBox(specs []*NodeSpec) (string, error) {
	specs = dedupeNames(specs)
	tags := []string{}
	outbounds := []any{}
	for _, s := range specs {
		tags = append(tags, s.Name)
	}
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       "proxy",
		"outbounds": tags,
	})
	for _, s := range specs {
		ob := map[string]any{
			"type":        "vless",
			"tag":         s.Name,
			"server":      s.Host,
			"server_port": s.Port,
			"uuid":        s.UUID,
		}
		if s.Flow != "" {
			ob["flow"] = s.Flow
		}
		if s.Security == "tls" || s.Security == "reality" {
			fp := s.Fingerprint
			if fp == "" {
				fp = "chrome"
			}
			tlsCfg := map[string]any{
				"enabled": true,
				"utls":    map[string]any{"enabled": true, "fingerprint": fp},
			}
			if s.SNI != "" {
				tlsCfg["server_name"] = s.SNI
			}
			if len(s.ALPN) > 0 {
				tlsCfg["alpn"] = s.ALPN
			}
			if s.AllowInsecure {
				tlsCfg["insecure"] = true
			}
			if s.Security == "reality" {
				tlsCfg["reality"] = map[string]any{
					"enabled":    true,
					"public_key": s.PublicKey,
					"short_id":   s.ShortID,
				}
			}
			ob["tls"] = tlsCfg
		}
		switch s.Network {
		case "ws":
			tr := map[string]any{"type": "ws"}
			path := s.Path
			if path == "" {
				path = "/"
			}
			tr["path"] = path
			if s.HostHeader != "" {
				tr["headers"] = map[string]any{"Host": s.HostHeader}
			}
			ob["transport"] = tr
		case "grpc":
			ob["transport"] = map[string]any{"type": "grpc", "service_name": s.ServiceName}
		}
		outbounds = append(outbounds, ob)
	}
	cfg := map[string]any{
		"outbounds": outbounds,
		"route":     map[string]any{"final": "proxy"},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}
