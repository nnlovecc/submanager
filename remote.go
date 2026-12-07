package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// RemoteUserinfo mirrors the Subscription-Userinfo response header of an upstream airport.
type RemoteUserinfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"` // unix seconds, 0 = unknown
}

const (
	remoteFetchTimeout  = 15 * time.Second
	remoteMaxBody       = 4 << 20 // 4MB
	remoteRefreshEvery  = 6 * time.Hour
	remoteRetryAfterErr = 30 * time.Minute
)

// fillRemoteMeta derives API-facing remote fields (masked URL, parsed userinfo) on a node.
func fillRemoteMeta(n *Node) {
	if n.Kind != "remote" {
		return
	}
	if n.RemoteURLEnc != "" {
		if plain, err := decryptBlob(n.RemoteURLEnc); err == nil {
			n.RemoteURLMask = maskRemoteURL(plain)
		}
	}
	if n.RemoteUserinfo != "" {
		var info RemoteUserinfo
		if err := json.Unmarshal([]byte(n.RemoteUserinfo), &info); err == nil {
			n.RemoteInfo = &info
		}
	}
}

// maskRemoteURL shows only the first 24 chars of a subscription URL (tokens live in the tail).
func maskRemoteURL(raw string) string {
	r := []rune(raw)
	if len(r) <= 24 {
		return raw
	}
	return string(r[:24]) + "…"
}

// remoteHost extracts just the host of a URL for logs/errors (never log full URLs).
func remoteHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "未知主机"
	}
	return u.Host
}

// validateRemoteURL checks a user-supplied airport subscription URL.
func validateRemoteURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("订阅链接无效")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("订阅链接仅支持 http/https")
	}
	if u.Host == "" {
		return fmt.Errorf("订阅链接缺少主机名")
	}
	return nil
}

type remoteFetchResult struct {
	Links    []string
	Skipped  int
	Userinfo *RemoteUserinfo
}

// fetchRemoteSubscription downloads and parses an upstream subscription.
// Error messages only ever mention the host, never the full URL.
func fetchRemoteSubscription(rawURL string) (*remoteFetchResult, error) {
	if err := validateRemoteURL(rawURL); err != nil {
		return nil, err
	}
	host := remoteHost(rawURL)
	client := &http.Client{Timeout: remoteFetchTimeout}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("订阅链接无效")
	}
	req.Header.Set("User-Agent", "v2rayN/6.0")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取失败（%s）：%s", host, sanitizeFetchErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取失败（%s）：上游返回 HTTP %d", host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, remoteMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("拉取失败（%s）：读取响应出错", host)
	}
	if len(body) > remoteMaxBody {
		return nil, fmt.Errorf("拉取失败（%s）：响应超过 4MB 上限", host)
	}
	links, skipped, err := parseSubscriptionBody(body)
	if err != nil {
		return nil, fmt.Errorf("解析失败（%s）：%v", host, err)
	}
	if len(links) == 0 {
		return nil, fmt.Errorf("解析失败（%s）：未找到 VLESS 节点", host)
	}
	return &remoteFetchResult{
		Links:    links,
		Skipped:  skipped,
		Userinfo: parseSubscriptionUserinfo(resp.Header.Get("Subscription-Userinfo")),
	}, nil
}

// sanitizeFetchErr strips the URL out of transport errors (url.Error embeds it).
func sanitizeFetchErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "网络错误"
}

// parseSubscriptionUserinfo parses "upload=..; download=..; total=..; expire=..".
func parseSubscriptionUserinfo(header string) *RemoteUserinfo {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil
	}
	info := &RemoteUserinfo{}
	found := false
	for _, part := range strings.Split(header, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			info.Upload = v
			found = true
		case "download":
			info.Download = v
			found = true
		case "total":
			info.Total = v
			found = true
		case "expire":
			info.Expire = v
			found = true
		}
	}
	if !found {
		return nil
	}
	return info
}

// parseSubscriptionBody extracts vless:// links from an upstream body:
// Clash YAML, base64 blob, or plain link lines.
func parseSubscriptionBody(body []byte) (links []string, skipped int, err error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil, 0, fmt.Errorf("响应为空")
	}
	if strings.Contains(text, "proxies:") {
		return parseClashYAML(text)
	}
	candidate := text
	if decoded, ok := tryBase64Decode(text); ok {
		candidate = decoded
		if strings.Contains(candidate, "proxies:") {
			return parseClashYAML(candidate)
		}
	}
	for _, line := range strings.Split(candidate, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "vless://") {
			if _, err := ParseVLESSLink(line); err != nil {
				skipped++
				continue
			}
			links = append(links, line)
		} else if strings.Contains(line, "://") {
			skipped++ // vmess/trojan/ss/... not supported here
		}
		// other lines (remarks, blanks) are ignored
	}
	return links, skipped, nil
}

// tryBase64Decode tolerates whitespace/newlines and Std/RawStd (+URL-safe variants).
func tryBase64Decode(text string) (string, bool) {
	compact := strings.Join(strings.Fields(text), "")
	if compact == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(compact); err == nil && len(decoded) > 0 {
			return string(decoded), true
		}
	}
	return "", false
}

// ---- Clash YAML ----

type clashSub struct {
	Proxies []clashProxy `yaml:"proxies"`
}

type stringList []string

func (s *stringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.SequenceNode {
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		*s = list
		return nil
	}
	var single string
	if err := value.Decode(&single); err != nil {
		return err
	}
	if single != "" {
		*s = []string{single}
	}
	return nil
}

type clashProxy struct {
	Name              string     `yaml:"name"`
	Type              string     `yaml:"type"`
	Server            string     `yaml:"server"`
	Port              int        `yaml:"port"`
	UUID              string     `yaml:"uuid"`
	Network           string     `yaml:"network"`
	TLS               bool       `yaml:"tls"`
	Flow              string     `yaml:"flow"`
	ServerName        string     `yaml:"servername"`
	SNI               string     `yaml:"sni"`
	Fingerprint       string     `yaml:"fingerprint"`
	ClientFingerprint string     `yaml:"client-fingerprint"`
	ALPN              stringList `yaml:"alpn"`
	SkipCertVerify    bool       `yaml:"skip-cert-verify"`
	RealityOpts       *struct {
		PublicKey string `yaml:"public-key"`
		ShortID   string `yaml:"short-id"`
	} `yaml:"reality-opts"`
	WSOpts *struct {
		Path    string            `yaml:"path"`
		Headers map[string]string `yaml:"headers"`
	} `yaml:"ws-opts"`
	GRPCOpts *struct {
		ServiceName string `yaml:"grpc-service-name"`
	} `yaml:"grpc-opts"`
}

// parseClashYAML converts vless entries of a Clash config into vless:// links.
func parseClashYAML(text string) (links []string, skipped int, err error) {
	var sub clashSub
	if err := yaml.Unmarshal([]byte(text), &sub); err != nil {
		return nil, 0, fmt.Errorf("Clash YAML 解析失败")
	}
	for _, p := range sub.Proxies {
		if !strings.EqualFold(p.Type, "vless") {
			skipped++
			continue
		}
		spec, err := clashProxyToSpec(&p)
		if err != nil {
			skipped++
			continue
		}
		links = append(links, spec.BuildLink())
	}
	return links, skipped, nil
}

func clashProxyToSpec(p *clashProxy) (*NodeSpec, error) {
	if p.Server == "" || p.Port <= 0 || p.UUID == "" {
		return nil, fmt.Errorf("clash 条目缺少 server/port/uuid")
	}
	spec := &NodeSpec{
		Name:          p.Name,
		UUID:          p.UUID,
		Host:          p.Server,
		Port:          p.Port,
		Network:       firstNonEmpty(p.Network, "tcp"),
		Flow:          p.Flow,
		SNI:           firstNonEmpty(p.ServerName, p.SNI),
		Fingerprint:   firstNonEmpty(p.ClientFingerprint, p.Fingerprint),
		ALPN:          []string(p.ALPN),
		AllowInsecure: p.SkipCertVerify,
	}
	switch {
	case p.RealityOpts != nil && p.RealityOpts.PublicKey != "":
		spec.Security = "reality"
		spec.PublicKey = p.RealityOpts.PublicKey
		spec.ShortID = p.RealityOpts.ShortID
	case p.TLS:
		spec.Security = "tls"
	default:
		spec.Security = "none"
	}
	switch spec.Network {
	case "ws":
		if p.WSOpts != nil {
			spec.Path = p.WSOpts.Path
			for k, v := range p.WSOpts.Headers {
				if strings.EqualFold(k, "host") {
					spec.HostHeader = v
				}
			}
		}
		if spec.Path == "" {
			spec.Path = "/"
		}
	case "grpc":
		if p.GRPCOpts != nil {
			spec.ServiceName = p.GRPCOpts.ServiceName
		}
	}
	if spec.Network != "tcp" || spec.Security == "none" {
		spec.Flow = ""
	}
	if spec.Name == "" {
		spec.Name = spec.Host
	}
	return spec, nil
}

// ---- refresh ----

// refreshRemoteNode fetches one remote node and persists snapshot or error.
func (srv *Server) refreshRemoteNode(node *Node) error {
	srv.remoteMu.Lock()
	defer srv.remoteMu.Unlock()
	rawURL, err := decryptBlob(node.RemoteURLEnc)
	if err != nil || rawURL == "" {
		msg := "远程订阅链接无法读取（加密数据损坏）"
		_ = srv.store.SetRemoteError(node.ID, msg)
		return fmt.Errorf("%s", msg)
	}
	res, err := fetchRemoteSubscription(rawURL)
	if err != nil {
		_ = srv.store.SetRemoteError(node.ID, err.Error())
		log.Printf("远程节点 %d（%s）拉取失败：%v", node.ID, remoteHost(rawURL), err)
		return err
	}
	snapshot, _ := json.Marshal(res.Links)
	userinfo := ""
	if res.Userinfo != nil {
		data, _ := json.Marshal(res.Userinfo)
		userinfo = string(data)
	}
	if err := srv.store.SetRemoteState(node.ID, string(snapshot), userinfo, len(res.Links), res.Skipped); err != nil {
		return err
	}
	log.Printf("远程节点 %d（%s）已刷新：%d 个 VLESS 节点，跳过 %d 个", node.ID, remoteHost(rawURL), len(res.Links), res.Skipped)
	// pre-resolve geo attribution for the new snapshot hosts (background)
	hosts := make([]string, 0, len(res.Links))
	for _, link := range res.Links {
		if spec, err := ParseVLESSLink(link); err == nil {
			hosts = append(hosts, spec.Host)
		}
	}
	go srv.warmGeoHosts(hosts)
	// relay clients follow snapshot changes
	go srv.relayEng().reconcile()
	return nil
}

func (srv *Server) refreshRemoteNodeByID(nodeID int64) {
	node, err := srv.store.GetNode(nodeID)
	if err != nil || node == nil || node.Kind != "remote" {
		return
	}
	_ = srv.refreshRemoteNode(node)
}

// refreshDueRemoteNodes refreshes enabled remote nodes on schedule:
// every 6h after success, 30min after a failure, immediately if never fetched.
func (srv *Server) refreshDueRemoteNodes() {
	nodes, err := srv.store.ListNodes()
	if err != nil {
		return
	}
	now := nowUnix()
	for _, node := range nodes {
		if node.Kind != "remote" || !node.Enabled {
			continue
		}
		due := false
		switch {
		case node.RemoteUpdatedAt == 0:
			due = true
		case node.RemoteError != "":
			due = now-node.RemoteUpdatedAt >= int64(remoteRetryAfterErr/time.Second)
		default:
			due = now-node.RemoteUpdatedAt >= int64(remoteRefreshEvery/time.Second)
		}
		if due {
			_ = srv.refreshRemoteNode(node)
		}
	}
}

