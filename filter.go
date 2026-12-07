package main

import "strings"

// Airports commonly embed non-node info entries in their subscriptions
// (remaining traffic, plan expiry, official-site notices). They parse as
// valid VLESS links but are not usable nodes, so remote-node output filters
// them by name keywords or placeholder hosts. The keyword list is editable
// in settings; an empty stored value falls back to these defaults.
var defaultInfoKeywords = []string{
	"剩余流量", "流量剩余", "套餐到期", "订阅到期", "到期时间",
	"剩余天数", "账户余额", "官网地址", "官网：", "官网:",
	"剩余：", "剩余:", "流量：", "流量:", "到期：", "到期:",
	"套餐：", "套餐:", "有效期至", "有效期：", "有效期:",
	"重置流量", "下次重置", "距离重置", "续费提醒",
	"公告：", "公告:", "通知：", "通知:",
	"expire", "remaining traffic", "traffic remaining",
	"official website", "announcement",
}

// placeholderHosts are exact hosts that can never be a real remote node;
// airports point info entries at them. Exact match only: subdomains such as
// jp1.example.com in tests/fixtures must not match "example.com".
var placeholderHosts = map[string]bool{
	"127.0.0.1":   true,
	"0.0.0.0":     true,
	"::1":         true,
	"localhost":   true,
	"example.com": true,
	"example.org": true,
	"example.net": true,
}

// parseInfoKeywords splits a settings value on commas, semicolons or
// newlines (half- and full-width), dropping empties.
func parseInfoKeywords(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', '，', ';', '；', '\n', '\r', '\t':
			return true
		}
		return false
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isPlaceholderHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if placeholderHosts[h] {
		return true
	}
	return strings.HasSuffix(h, ".invalid")
}

// isInfoEntry reports whether a remote spec looks like an airport info
// entry rather than a usable node.
func isInfoEntry(name, host string, keywords []string) bool {
	if isPlaceholderHost(host) {
		return true
	}
	lower := strings.ToLower(name)
	for _, kw := range keywords {
		if kw != "" && strings.Contains(lower, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

// infoFilterEnabled reads the settings switch; default on.
func (srv *Server) infoFilterEnabled() bool {
	v, _, _ := srv.store.GetKV("remote_info_filter_enabled")
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// infoFilterKeywords returns the configured keywords, or the defaults when
// the setting is empty.
func (srv *Server) infoFilterKeywords() []string {
	raw, _, _ := srv.store.GetKV("remote_info_keywords")
	if kws := parseInfoKeywords(raw); len(kws) > 0 {
		return kws
	}
	return defaultInfoKeywords
}
