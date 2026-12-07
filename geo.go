package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// GeoInfo is the resolved geographic attribution of a node host.
type GeoInfo struct {
	Country     string
	CountryCode string
	Region      string
	City        string
	IP          string
}

const (
	geoCacheTTL      = 30 * 24 * time.Hour // successful lookups
	geoNegativeTTL   = time.Hour           // failed lookups: retry after 1h
	geoResolveBudget = 6 * time.Second     // total cap for one synchronous resolve
	geoWarmWorkers   = 4
)

// Injectable endpoints/resolver for tests.
var (
	geoIPAPIURL = "http://ip-api.com/json/"
	geoIPWhoURL = "https://ipwho.is/"
	// geoResolveHost resolves a hostname to its first IPv4 address.
	geoResolveHost = defaultResolveHost
)

func defaultResolveHost(ctx context.Context, host string) (string, error) {
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IPv4 address for %s", host)
	}
	return ips[0].String(), nil
}

// flagEmoji converts an ISO 3166-1 alpha-2 country code to a flag emoji.
// Invalid codes yield "".
func flagEmoji(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 {
		return ""
	}
	var b strings.Builder
	for _, c := range code {
		if c < 'A' || c > 'Z' {
			return ""
		}
		b.WriteRune(0x1F1E6 + (c - 'A'))
	}
	return b.String()
}

type ipAPIResponse struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	RegionName  string `json:"regionName"`
	City        string `json:"city"`
}

type ipWhoResponse struct {
	Success     bool   `json:"success"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
}

func geoHTTPGet(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "submanager/1.0")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// resolveGeo resolves host -> IP -> geo attribution. Primary source is
// ip-api.com, falling back to ipwho.is.
func resolveGeo(ctx context.Context, host string) (*GeoInfo, error) {
	ip := host
	if net.ParseIP(host) == nil {
		resolved, err := geoResolveHost(ctx, host)
		if err != nil {
			return nil, err
		}
		ip = resolved
	}
	var api ipAPIResponse
	url := geoIPAPIURL + ip + "?fields=status,country,countryCode,regionName,city&lang=zh-CN"
	if err := geoHTTPGet(ctx, url, &api); err == nil && api.Status == "success" && api.CountryCode != "" {
		return &GeoInfo{
			Country: chineseCountry(api.CountryCode, api.Country), CountryCode: api.CountryCode,
			Region: api.RegionName, City: api.City, IP: ip,
		}, nil
	}
	var who ipWhoResponse
	if err := geoHTTPGet(ctx, geoIPWhoURL+ip, &who); err == nil && who.Success && who.CountryCode != "" {
		return &GeoInfo{
			Country: chineseCountry(who.CountryCode, who.Country), CountryCode: who.CountryCode,
			Region: who.Region, City: who.City, IP: ip,
		}, nil
	}
	return nil, fmt.Errorf("geo lookup failed for %s", ip)
}

// geoFor returns geo info for host, using the DB cache. On a cache miss it
// resolves synchronously (bounded by geoResolveBudget) and caches the result;
// failures are negatively cached for geoNegativeTTL. Concurrent calls for the
// same host share one in-flight resolution.
func (srv *Server) geoFor(host string) *GeoInfo {
	host = strings.TrimSpace(host)
	if host == "" {
		return &GeoInfo{}
	}
	if info, fresh := srv.geoCacheLookup(host); fresh {
		return info
	}

	srv.geoMu.Lock()
	if srv.geoInflight == nil {
		srv.geoInflight = map[string]chan struct{}{}
	}
	if ch, ok := srv.geoInflight[host]; ok {
		srv.geoMu.Unlock()
		<-ch
		if info, _ := srv.geoCacheLookup(host); info != nil {
			return info
		}
		return srv.geoFallback(host)
	}
	ch := make(chan struct{})
	srv.geoInflight[host] = ch
	srv.geoMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), geoResolveBudget)
	info, err := resolveGeo(ctx, host)
	cancel()
	if err != nil {
		neg := srv.geoFallback(host)
		_ = srv.store.PutGeo(host, neg)
		info = neg
	} else {
		_ = srv.store.PutGeo(host, info)
	}

	srv.geoMu.Lock()
	delete(srv.geoInflight, host)
	close(ch)
	srv.geoMu.Unlock()
	return info
}

// geoCacheLookup returns the cached info and whether it is still fresh
// (positive: 30d, negative: 1h). A nil info with fresh=false means "resolve".
func (srv *Server) geoCacheLookup(host string) (*GeoInfo, bool) {
	info, updatedAt, found, err := srv.store.GetGeo(host)
	if err != nil || !found {
		return nil, false
	}
	age := time.Since(time.Unix(updatedAt, 0))
	if info.CountryCode != "" {
		if age < geoCacheTTL {
			return info, true
		}
		return info, false
	}
	if age < geoNegativeTTL {
		return info, true
	}
	return info, false
}

// geoFallback builds the best-effort info when resolution failed:
// IP is filled when the host itself is an IP literal.
func (srv *Server) geoFallback(host string) *GeoInfo {
	info := &GeoInfo{}
	if net.ParseIP(host) != nil {
		info.IP = host
	}
	return info
}

// warmGeoHosts resolves geo for the given hosts with bounded concurrency.
func (srv *Server) warmGeoHosts(hosts []string) {
	seen := map[string]bool{}
	var uniq []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		uniq = append(uniq, h)
	}
	if len(uniq) == 0 {
		return
	}
	sem := make(chan struct{}, geoWarmWorkers)
	var wg sync.WaitGroup
	for _, h := range uniq {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			srv.geoFor(host)
		}(h)
	}
	wg.Wait()
}

// nodeHosts extracts the effective host(s) of a node for geo warming.
// Panel nodes use the snapshot inbound (node-address resolution needs a live
// panel call, so the panel host is the fallback; buildSubSpecs resolves the
// exact host lazily on first subscription fetch).
func (srv *Server) nodeHosts(node *Node) []string {
	switch node.Kind {
	case "static":
		if spec, err := ParseVLESSLink(node.StaticLink); err == nil {
			return []string{spec.Host}
		}
	case "remote":
		var snapshot []string
		if node.RemoteSnapshot != "" {
			_ = json.Unmarshal([]byte(node.RemoteSnapshot), &snapshot)
		}
		var hosts []string
		for _, link := range snapshot {
			if spec, err := ParseVLESSLink(link); err == nil {
				hosts = append(hosts, spec.Host)
			}
		}
		return hosts
	case "panel":
		if node.InboundSnapshot == "" {
			return nil
		}
		var inbound XUIInbound
		if err := json.Unmarshal([]byte(node.InboundSnapshot), &inbound); err != nil {
			return nil
		}
		panel, err := srv.store.GetPanel(node.PanelID)
		if err != nil || panel == nil {
			return nil
		}
		spec, err := SpecFromInbound(&inbound, &XUIClient{}, PanelHost(panel.BaseURL), node.HostOverride, "", "")
		if err != nil {
			return nil
		}
		return []string{spec.Host}
	}
	return nil
}

func (srv *Server) warmNodeGeo(node *Node) {
	srv.warmGeoHosts(srv.nodeHosts(node))
}

// warmAllGeo pre-resolves geo for all existing nodes (startup warm-up).
func (srv *Server) warmAllGeo() {
	nodes, err := srv.store.ListNodes()
	if err != nil {
		return
	}
	var hosts []string
	for _, n := range nodes {
		hosts = append(hosts, srv.nodeHosts(n)...)
	}
	if len(hosts) > 0 {
		log.Printf("Geo 预热：解析 %d 个节点主机归属地", len(hosts))
	}
	srv.warmGeoHosts(hosts)
}

// chineseCountryNames maps ISO country codes to Chinese names for common
// node locations. ip-api is queried with lang=zh-CN, so this map mainly
// covers the ipwho.is fallback (English only) and any unlocalized reply.
var chineseCountryNames = map[string]string{
	"US": "美国", "HK": "香港", "TW": "台湾", "SG": "新加坡", "JP": "日本",
	"KR": "韩国", "CN": "中国", "MO": "澳门", "GB": "英国", "DE": "德国",
	"FR": "法国", "NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "RU": "俄罗斯",
	"IN": "印度", "VN": "越南", "TH": "泰国", "MY": "马来西亚", "ID": "印度尼西亚",
	"PH": "菲律宾", "TR": "土耳其", "AE": "阿联酋", "SA": "沙特阿拉伯", "IL": "以色列",
	"CH": "瑞士", "SE": "瑞典", "NO": "挪威", "FI": "芬兰", "DK": "丹麦",
	"IE": "爱尔兰", "ES": "西班牙", "IT": "意大利", "PL": "波兰", "CZ": "捷克",
	"AT": "奥地利", "BE": "比利时", "LU": "卢森堡", "RO": "罗马尼亚", "BG": "保加利亚",
	"UA": "乌克兰", "KZ": "哈萨克斯坦", "KG": "吉尔吉斯斯坦", "UZ": "乌兹别克斯坦",
	"BR": "巴西", "AR": "阿根廷", "MX": "墨西哥", "CL": "智利", "CO": "哥伦比亚",
	"ZA": "南非", "EG": "埃及", "NG": "尼日利亚", "KE": "肯尼亚",
	"NZ": "新西兰", "IS": "冰岛", "PT": "葡萄牙", "GR": "希腊", "HU": "匈牙利",
	"SK": "斯洛伐克", "HR": "克罗地亚", "RS": "塞尔维亚", "LT": "立陶宛", "LV": "拉脱维亚",
	"EE": "爱沙尼亚", "MD": "摩尔多瓦", "GE": "格鲁吉亚", "AM": "亚美尼亚", "AZ": "阿塞拜疆",
	"PK": "巴基斯坦", "BD": "孟加拉国", "LK": "斯里兰卡", "NP": "尼泊尔", "MM": "缅甸",
	"KH": "柬埔寨", "LA": "老挝", "MN": "蒙古", "QA": "卡塔尔", "KW": "科威特",
	"BH": "巴林", "OM": "阿曼", "JO": "约旦", "LB": "黎巴嫩", "IQ": "伊拉克",
	"IR": "伊朗", "AF": "阿富汗", "TJ": "塔吉克斯坦", "TM": "土库曼斯坦", "BY": "白俄罗斯",
}

// chineseCountry prefers the Chinese name for a country code, falling back
// to the provider's name when the code is unmapped.
func chineseCountry(code, providerName string) string {
	if zh, ok := chineseCountryNames[strings.ToUpper(code)]; ok {
		return zh
	}
	return providerName
}
