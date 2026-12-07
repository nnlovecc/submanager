package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// defaultNameTemplate is used when no template is set at any level.
const defaultNameTemplate = "{flag} {country} · {name}"

// nameTemplateVars are the placeholders available in name templates.
type nameTemplateVars struct {
	Flag    string // {flag} 国旗 emoji
	Country string // {country} 国家
	Region  string // {region} 省/州
	City    string // {city} 城市
	IP      string // {ip} 解析到的 IP
	Host    string // {host} 原始 host
	Name    string // {name} 原名
	Node    string // {node} 来源名（节点名/机场名）
	Sub     string // {sub} 订阅名
	Index   string // {index} 同来源内序号（01 起）
	Port    string // {port} 端口
}

func (v nameTemplateVars) asMap() map[string]string {
	return map[string]string{
		"flag": v.Flag, "country": v.Country, "region": v.Region, "city": v.City,
		"ip": v.IP, "host": v.Host, "name": v.Name, "node": v.Node,
		"sub": v.Sub, "index": v.Index, "port": v.Port,
	}
}

// effectiveNameTemplate picks the template by priority:
// subscription > node > global setting > built-in default.
// An empty string at any level falls through to the next.
func effectiveNameTemplate(sub *Subscription, node *Node, global string) string {
	if sub != nil && strings.TrimSpace(sub.NameTemplate) != "" {
		return sub.NameTemplate
	}
	if node != nil && strings.TrimSpace(node.NameTemplate) != "" {
		return node.NameTemplate
	}
	if strings.TrimSpace(global) != "" {
		return global
	}
	return defaultNameTemplate
}

// renderNameTemplate substitutes known placeholders and cleans up artifacts
// left by empty values (orphan separators, collapsed whitespace).
// Unknown placeholders are left untouched.
func renderNameTemplate(tmpl string, vars nameTemplateVars) string {
	out := tmpl
	for k, val := range vars.asMap() {
		out = strings.ReplaceAll(out, "{"+k+"}", val)
	}
	return cleanRenderedName(out)
}

func isSeparatorToken(tok string) bool {
	return strings.Trim(tok, "·-|—•/") == ""
}

// cleanRenderedName removes orphan separators produced by empty variables:
// collapses whitespace, drops separator-only tokens at the edges and
// consecutive duplicates, then trims stray separators at both ends.
func cleanRenderedName(s string) string {
	fields := strings.Fields(s)
	var out []string
	for _, f := range fields {
		if isSeparatorToken(f) {
			if len(out) == 0 {
				continue // leading separator
			}
			if isSeparatorToken(out[len(out)-1]) {
				continue // consecutive separators
			}
		}
		out = append(out, f)
	}
	for len(out) > 0 && isSeparatorToken(out[len(out)-1]) {
		out = out[:len(out)-1]
	}
	res := strings.Join(out, " ")
	res = strings.Trim(res, " ·-|—•")
	return res
}

// stripLeadingFlag removes a leading flag emoji (a regional-indicator pair)
// plus following spaces, so a template that adds {flag} does not produce a
// doubled flag when the original name already carries one.
func stripLeadingFlag(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) >= 2 && isRegionalIndicator(r[0]) && isRegionalIndicator(r[1]) {
		return strings.TrimSpace(string(r[2:]))
	}
	return s
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

// renderSpecName renders the display name for one spec of a subscription,
// resolving geo attribution for the spec host. index is the 1-based sequence
// within the source node. Falls back to origName (then node name) when the
// rendered result is empty.
func (srv *Server) renderSpecName(sub *Subscription, node *Node, global string, spec *NodeSpec, origName string, index int) string {
	geo := srv.geoFor(spec.Host)
	tmpl := effectiveNameTemplate(sub, node, global)
	flag := flagEmoji(geo.CountryCode)
	nameVal := origName
	if flag != "" && strings.Contains(tmpl, "{flag}") {
		nameVal = stripLeadingFlag(origName)
	}
	vars := nameTemplateVars{
		Flag:    flag,
		Country: geo.Country,
		Region:  geo.Region,
		City:    geo.City,
		IP:      geo.IP,
		Host:    spec.Host,
		Name:    nameVal,
		Node:    node.Name,
		Sub:     sub.Name,
		Index:   fmt.Sprintf("%02d", index),
		Port:    strconv.Itoa(spec.Port),
	}
	name := renderNameTemplate(tmpl, vars)
	if name == "" {
		name = origName
	}
	if name == "" {
		name = node.Name
	}
	return name
}

// linkFragment returns the #name part of a share link ("" when absent).
func linkFragment(link string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return ""
	}
	return u.Fragment
}

// splitVLESSLinks extracts every vless:// link from free-form text, so a
// static node may hold a whole bundle of links (one per line or space
// separated), not just a single link.
func splitVLESSLinks(text string) []string {
	var out []string
	rest := text
	for {
		i := strings.Index(rest, "vless://")
		if i < 0 {
			break
		}
		rest = rest[i:]
		end := len(rest)
		for j, r := range rest {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				end = j
				break
			}
		}
		out = append(out, rest[:end])
		rest = rest[end:]
	}
	return out
}

// sanitizeLinkName keeps a link fragment usable as a display name: first
// line only, no embedded link text, length capped.
func sanitizeLinkName(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.IndexAny(name, "\r\n"); i >= 0 {
		name = strings.TrimSpace(name[:i])
	}
	if i := strings.Index(name, "vless://"); i >= 0 {
		name = strings.TrimSpace(name[:i])
	}
	if r := []rune(name); len(r) > 80 {
		name = string(r[:80])
	}
	return name
}

// globalNameTemplate reads the global default template from settings.
func (srv *Server) globalNameTemplate() string {
	v, _, _ := srv.store.GetKV("global_name_template")
	return v
}
