package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// NodeSpec is the unified, format-neutral description of one VLESS node.
type NodeSpec struct {
	Name          string
	UUID          string
	Host          string
	Port          int
	Network       string // tcp | ws | grpc | httpupgrade | xhttp
	Security      string // none | tls | reality
	Flow          string
	SNI           string
	Fingerprint   string
	PublicKey     string
	ShortID       string
	SpiderX       string
	Path          string
	HostHeader    string
	ServiceName   string
	GRPCMode      string // "" | multi
	HeaderType    string // tcp header type: "" | http
	ALPN          []string
	AllowInsecure bool
}

// BuildLink serializes the spec as a vless:// share link.
func (s *NodeSpec) BuildLink() string {
	q := url.Values{}
	q.Set("encryption", "none")
	network := s.Network
	if network == "" {
		network = "tcp"
	}
	q.Set("type", network)
	security := s.Security
	if security == "" {
		security = "none"
	}
	q.Set("security", security)
	if s.Flow != "" {
		q.Set("flow", s.Flow)
	}
	switch security {
	case "tls":
		if s.SNI != "" {
			q.Set("sni", s.SNI)
		}
		if s.Fingerprint != "" {
			q.Set("fp", s.Fingerprint)
		}
		if len(s.ALPN) > 0 {
			q.Set("alpn", strings.Join(s.ALPN, ","))
		}
		if s.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
	case "reality":
		if s.SNI != "" {
			q.Set("sni", s.SNI)
		}
		fp := s.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		q.Set("fp", fp)
		if s.PublicKey != "" {
			q.Set("pbk", s.PublicKey)
		}
		if s.ShortID != "" {
			q.Set("sid", s.ShortID)
		}
		if s.SpiderX != "" {
			q.Set("spx", s.SpiderX)
		}
	}
	switch network {
	case "ws", "httpupgrade":
		if s.Path != "" {
			q.Set("path", s.Path)
		}
		if s.HostHeader != "" {
			q.Set("host", s.HostHeader)
		}
	case "grpc":
		if s.ServiceName != "" {
			q.Set("serviceName", s.ServiceName)
		}
		if s.GRPCMode != "" {
			q.Set("mode", s.GRPCMode)
		}
	case "tcp":
		if s.HeaderType == "http" {
			q.Set("headerType", "http")
			if s.HostHeader != "" {
				q.Set("host", s.HostHeader)
			}
			if s.Path != "" {
				q.Set("path", s.Path)
			}
		}
	}
	u := &url.URL{
		Scheme:   "vless",
		User:     url.User(s.UUID),
		Host:     hostPort(s.Host, s.Port),
		RawQuery: q.Encode(),
		Fragment: s.Name,
	}
	return u.String()
}

func hostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		// IPv6 literal
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// ParseVLESSLink parses a vless:// share link into a NodeSpec.
func ParseVLESSLink(link string) (*NodeSpec, error) {
	link = strings.TrimSpace(link)
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("链接解析失败：%w", err)
	}
	if u.Scheme != "vless" {
		return nil, fmt.Errorf("仅支持 vless:// 链接")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("链接缺少 UUID")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 {
		return nil, fmt.Errorf("链接端口无效")
	}
	q := u.Query()
	spec := &NodeSpec{
		Name:        u.Fragment,
		UUID:        u.User.Username(),
		Host:        u.Hostname(),
		Port:        port,
		Network:     firstNonEmpty(q.Get("type"), "tcp"),
		Security:    firstNonEmpty(q.Get("security"), "none"),
		Flow:        q.Get("flow"),
		SNI:         q.Get("sni"),
		Fingerprint: q.Get("fp"),
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		SpiderX:     q.Get("spx"),
		Path:        q.Get("path"),
		HostHeader:  q.Get("host"),
		ServiceName: q.Get("serviceName"),
		GRPCMode:    q.Get("mode"),
		HeaderType:  q.Get("headerType"),
	}
	if alpn := q.Get("alpn"); alpn != "" {
		spec.ALPN = strings.Split(alpn, ",")
	}
	if v := q.Get("allowInsecure"); v == "1" || v == "true" {
		spec.AllowInsecure = true
	}
	if spec.Name == "" {
		spec.Name = spec.Host
	}
	return spec, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// SpecFromInbound builds a NodeSpec for one client of a 3x-ui VLESS inbound.
// panelHost is the hostname/IP from the panel base URL, used when no override/external proxy applies.
func SpecFromInbound(in *XUIInbound, client *XUIClient, panelHost, hostOverride, nodeAddress, name string) (*NodeSpec, error) {
	if in.Protocol != "vless" {
		return nil, fmt.Errorf("入站协议为 %s，仅支持 vless", in.Protocol)
	}
	ss, err := in.ParseStreamSettings()
	if err != nil {
		return nil, err
	}
	spec := &NodeSpec{
		Name:     name,
		UUID:     client.ID,
		Port:     in.Port,
		Network:  firstNonEmpty(ss.Network, "tcp"),
		Security: firstNonEmpty(ss.Security, "none"),
		Flow:     client.Flow,
	}
	// address resolution: host override > externalProxy dest > node address > panel host
	spec.Host = panelHost
	if nodeAddress != "" {
		spec.Host = nodeAddress
	}
	if len(ss.ExternalProxy) > 0 && ss.ExternalProxy[0].Dest != "" {
		spec.Host = ss.ExternalProxy[0].Dest
		if ss.ExternalProxy[0].Port > 0 {
			spec.Port = ss.ExternalProxy[0].Port
		}
		if ss.ExternalProxy[0].ForceTLS == "tls" && spec.Security == "none" {
			spec.Security = "tls"
		}
	}
	if hostOverride != "" {
		spec.Host = hostOverride
	}
	switch spec.Security {
	case "tls":
		if ss.TLSSettings != nil {
			spec.SNI = ss.TLSSettings.ServerName
			spec.Fingerprint = ss.TLSSettings.Fingerprint
			spec.ALPN = ss.TLSSettings.ALPN
		}
		if spec.SNI == "" {
			spec.SNI = spec.Host
		}
	case "reality":
		if ss.RealitySettings != nil {
			rs := ss.RealitySettings
			spec.PublicKey = rs.Settings.PublicKey
			spec.Fingerprint = rs.Settings.Fingerprint
			spec.SpiderX = rs.Settings.SpiderX
			spec.SNI = rs.Settings.ServerName
			if spec.SNI == "" && len(rs.ServerNames) > 0 {
				spec.SNI = rs.ServerNames[0]
			}
			if len(rs.ShortIDs) > 0 {
				spec.ShortID = rs.ShortIDs[0]
			}
		}
	}
	switch spec.Network {
	case "ws":
		if ss.WSSettings != nil {
			spec.Path = ss.WSSettings.Path
			spec.HostHeader = ss.WSSettings.Host
			if spec.HostHeader == "" && ss.WSSettings.Headers != nil {
				spec.HostHeader = ss.WSSettings.Headers["Host"]
			}
		}
		if spec.Path == "" {
			spec.Path = "/"
		}
	case "httpupgrade":
		if ss.WSSettings != nil {
			spec.Path = ss.WSSettings.Path
			spec.HostHeader = ss.WSSettings.Host
		}
	case "grpc":
		if ss.GRPCSettings != nil {
			spec.ServiceName = ss.GRPCSettings.ServiceName
			if ss.GRPCSettings.MultiMode {
				spec.GRPCMode = "multi"
			}
		}
	case "tcp":
		if ss.TCPSettings != nil && ss.TCPSettings.Header.Type == "http" {
			spec.HeaderType = "http"
			// best-effort host/path extraction from the http header template
			spec.HostHeader, spec.Path = parseTCPHTTPHeader(ss.TCPSettings.Header.Request)
		}
	}
	// flow is only valid for tcp + tls/reality
	if spec.Network != "tcp" || spec.Security == "none" {
		spec.Flow = ""
	}
	return spec, nil
}

func parseTCPHTTPHeader(raw []byte) (host, path string) {
	if len(raw) == 0 {
		return "", ""
	}
	var req struct {
		Path    []string            `json:"path"`
		Headers map[string][]string `json:"headers"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return "", ""
	}
	if len(req.Path) > 0 {
		path = req.Path[0]
	}
	for k, vs := range req.Headers {
		if strings.EqualFold(k, "host") && len(vs) > 0 {
			host = vs[0]
		}
	}
	return host, path
}

// DesiredFlow returns the flow a managed client should carry for an inbound.
func DesiredFlow(in *XUIInbound) string {
	ss, err := in.ParseStreamSettings()
	if err != nil {
		return ""
	}
	network := firstNonEmpty(ss.Network, "tcp")
	security := firstNonEmpty(ss.Security, "none")
	if network == "tcp" && (security == "tls" || security == "reality") {
		return "xtls-rprx-vision"
	}
	return ""
}

// PanelHost extracts the hostname from a panel base URL.
func PanelHost(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
