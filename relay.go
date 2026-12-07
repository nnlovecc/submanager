package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
)

// ---- relay settings ----

type relaySettings struct {
	Host     string
	Path     string
	Port     int
	APIPort  int
	XrayPath string // configured override ("" = auto-detect)
}

const (
	relayDefaultPath    = "/relay-ws"
	relayDefaultPort    = 18090
	relayDefaultAPIPort = 18091
	relayInboundTag     = "relay-in"
)

// relaySettings reads relay configuration from kv, deriving the host from
// public_base_url when relay_host is unset.
func (srv *Server) relaySettings() relaySettings {
	st := relaySettings{Path: relayDefaultPath, Port: relayDefaultPort, APIPort: relayDefaultAPIPort}
	if v, ok, _ := srv.store.GetKV("relay_host"); ok {
		st.Host = strings.TrimSpace(v)
	}
	if st.Host == "" {
		if base, ok, _ := srv.store.GetKV("public_base_url"); ok {
			if u, err := url.Parse(strings.TrimSpace(base)); err == nil {
				st.Host = u.Hostname()
			}
		}
	}
	if v, ok, _ := srv.store.GetKV("relay_path"); ok && strings.TrimSpace(v) != "" {
		st.Path = strings.TrimSpace(v)
	}
	if !strings.HasPrefix(st.Path, "/") {
		st.Path = "/" + st.Path
	}
	if v, ok, _ := srv.store.GetKV("relay_port"); ok {
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p > 0 && p < 65536 {
			st.Port = p
		}
	}
	if v, ok, _ := srv.store.GetKV("relay_api_port"); ok {
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p > 0 && p < 65536 {
			st.APIPort = p
		}
	}
	if v, ok, _ := srv.store.GetKV("relay_xray_path"); ok {
		st.XrayPath = strings.TrimSpace(v)
	}
	return st
}

// detectXrayBinary resolves the xray executable: configured path, then PATH,
// then the 3x-ui bundled locations.
func detectXrayBinary(configured string) string {
	if configured != "" {
		if _, err := os.Stat(configured); err == nil {
			return configured
		}
		return ""
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/local/x-ui/bin/xray-linux-arm64", "/usr/local/x-ui/bin/xray-linux-amd64"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// ---- upstream spec enumeration (shared by buildSubSpecs and relay) ----

type upstreamSpec struct {
	spec     *NodeSpec
	origName string
	link     string // original share link (static raw reuse)
	index    int    // 1-based sequence within the source node
}

// nodeUpstreamSpecs enumerates the concrete VLESS specs behind a static or
// remote node (panel nodes return nil).
func (srv *Server) nodeUpstreamSpecs(node *Node) []upstreamSpec {
	switch node.Kind {
	case "static":
		var out []upstreamSpec
		for i, link := range splitVLESSLinks(node.StaticLink) {
			spec, err := ParseVLESSLink(link)
			if err != nil {
				log.Printf("节点 %d 静态链接解析失败：%v", node.ID, err)
				continue
			}
			origName := sanitizeLinkName(linkFragment(link))
			if origName == "" {
				origName = node.Name
			}
			out = append(out, upstreamSpec{spec: spec, origName: origName, link: link, index: i + 1})
		}
		return out
	case "remote":
		var snapshot []string
		if node.RemoteSnapshot != "" {
			_ = json.Unmarshal([]byte(node.RemoteSnapshot), &snapshot)
		}
		if len(snapshot) == 0 {
			return nil
		}
		filterOn := srv.infoFilterEnabled()
		var keywords []string
		if filterOn {
			keywords = srv.infoFilterKeywords()
		}
		var out []upstreamSpec
		idx := 0
		filtered := 0
		for _, link := range snapshot {
			spec, err := ParseVLESSLink(link)
			if err != nil {
				log.Printf("远程节点 %d 快照链接解析失败：%v", node.ID, err)
				continue
			}
			if filterOn && isInfoEntry(spec.Name, spec.Host, keywords) {
				filtered++
				continue
			}
			idx++
			out = append(out, upstreamSpec{spec: spec, origName: spec.Name, link: link, index: idx})
		}
		if filtered > 0 {
			log.Printf("远程节点 %d 过滤机场信息条目 %d 条", node.ID, filtered)
		}
		return out
	}
	return nil
}

// specKeyOf identifies an upstream spec for relay client binding:
// sha256(host:port:uuid:network:path:security), first 16 hex chars.
func specKeyOf(spec *NodeSpec) string {
	raw := fmt.Sprintf("%s:%d:%s:%s:%s:%s", spec.Host, spec.Port, spec.UUID, spec.Network, spec.Path, spec.Security)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:16]
}

func relayClientEmail(sub *Subscription, nodeID int64, specKey string) string {
	return fmt.Sprintf("relay-%s-%d-%s", sub.Code, nodeID, specKey[:8])
}

// relaySpecFor converts an upstream spec into the client-facing relay spec
// (WSS via the public host on 443). Name is set by the caller.
func relaySpecFor(upstream *NodeSpec, rc *RelayClient, st relaySettings) *NodeSpec {
	out := *upstream
	out.Host = st.Host
	out.Port = 443
	out.Network = "ws"
	out.Security = "tls"
	out.SNI = st.Host
	out.HostHeader = st.Host
	out.Path = st.Path
	out.UUID = rc.UUID
	out.Flow = ""
	out.PublicKey = ""
	out.ShortID = ""
	out.SpiderX = ""
	out.Fingerprint = ""
	out.ALPN = []string{"http/1.1"}
	out.AllowInsecure = false
	out.ServiceName = ""
	out.GRPCMode = ""
	out.HeaderType = ""
	return &out
}

// ---- xray config generation ----

type xrayConfig struct {
	Log       map[string]any   `json:"log"`
	API       map[string]any   `json:"api"`
	Stats     map[string]any   `json:"stats"`
	Policy    map[string]any   `json:"policy"`
	Inbounds  []map[string]any `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	Routing   map[string]any   `json:"routing"`
}

// buildRelayConfig renders the relay xray configuration. The first outbound
// is blackhole so users without a matching routing rule get no egress.
func buildRelayConfig(st relaySettings, clients []*RelayClient, specs map[string]*NodeSpec) ([]byte, error) {
	sorted := append([]*RelayClient{}, clients...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Email < sorted[j].Email })

	inClients := []map[string]any{}
	rules := []map[string]any{
		{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
	}
	outTags := map[string]bool{}
	for _, c := range sorted {
		inClients = append(inClients, map[string]any{"id": c.UUID, "email": c.Email, "level": 0})
		tag := "out-" + c.SpecKey
		outTags[tag] = true
		rules = append(rules, map[string]any{"type": "field", "user": []string{c.Email}, "outboundTag": tag})
	}

	outbounds := []map[string]any{
		{"tag": "blocked", "protocol": "blackhole"},
		{"tag": "api", "protocol": "loopback", "settings": map[string]any{"inboundTag": "api"}},
		{"tag": "direct", "protocol": "freedom"},
	}
	tags := make([]string, 0, len(outTags))
	for t := range outTags {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		spec := specs[strings.TrimPrefix(tag, "out-")]
		if spec == nil {
			continue
		}
		outbounds = append(outbounds, specToOutbound(spec, tag))
	}

	cfg := xrayConfig{
		Log:   map[string]any{"loglevel": "warning"},
		API:   map[string]any{"tag": "api", "services": []string{"HandlerService", "StatsService"}},
		Stats: map[string]any{},
		Policy: map[string]any{
			"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}},
			"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
		Inbounds: []map[string]any{
			{
				"tag": "api", "listen": "127.0.0.1", "port": st.APIPort,
				"protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1"},
			},
			{
				"tag": relayInboundTag, "listen": "127.0.0.1", "port": st.Port,
				"protocol": "vless",
				"settings": map[string]any{"clients": inClients, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":    "ws",
					"wsSettings": map[string]any{"path": st.Path},
				},
			},
		},
		Outbounds: outbounds,
		Routing:   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func specToOutbound(spec *NodeSpec, tag string) map[string]any {
	user := map[string]any{"id": spec.UUID, "encryption": "none"}
	if spec.Flow != "" && spec.Network == "tcp" && (spec.Security == "tls" || spec.Security == "reality") {
		user["flow"] = spec.Flow
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{"address": spec.Host, "port": spec.Port, "users": []map[string]any{user}},
			},
		},
		"streamSettings": buildStreamSettings(spec),
	}
}

func buildStreamSettings(spec *NodeSpec) map[string]any {
	network := firstNonEmpty(spec.Network, "tcp")
	security := firstNonEmpty(spec.Security, "none")
	ss := map[string]any{"network": network, "security": security}
	switch security {
	case "tls":
		tls := map[string]any{"serverName": firstNonEmpty(spec.SNI, spec.Host)}
		if spec.Fingerprint != "" {
			tls["fingerprint"] = spec.Fingerprint
		}
		if len(spec.ALPN) > 0 {
			tls["alpn"] = spec.ALPN
		}
		if spec.AllowInsecure {
			tls["allowInsecure"] = true
		}
		ss["tlsSettings"] = tls
	case "reality":
		ss["realitySettings"] = map[string]any{
			"serverName":  firstNonEmpty(spec.SNI, spec.Host),
			"fingerprint": firstNonEmpty(spec.Fingerprint, "chrome"),
			"publicKey":   spec.PublicKey,
			"shortId":     spec.ShortID,
			"spiderX":     spec.SpiderX,
		}
	}
	switch network {
	case "ws":
		ws := map[string]any{"path": firstNonEmpty(spec.Path, "/")}
		if spec.HostHeader != "" {
			ws["host"] = spec.HostHeader
		}
		ss["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{"path": firstNonEmpty(spec.Path, "/")}
		if spec.HostHeader != "" {
			hu["host"] = spec.HostHeader
		}
		ss["httpupgradeSettings"] = hu
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": spec.ServiceName, "multiMode": spec.GRPCMode == "multi"}
	case "xhttp":
		xh := map[string]any{"path": firstNonEmpty(spec.Path, "/")}
		if spec.HostHeader != "" {
			xh["host"] = spec.HostHeader
		}
		ss["xhttpSettings"] = xh
	case "tcp":
		if spec.HeaderType == "http" {
			req := map[string]any{"path": []string{firstNonEmpty(spec.Path, "/")}}
			if spec.HostHeader != "" {
				req["headers"] = map[string]any{"Host": []string{spec.HostHeader}}
			}
			ss["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": req}}
		}
	}
	return ss
}

// ---- xray stats via CLI ----

// queryXrayStatsCLI runs `xray api statsquery` and returns per-email raw
// cumulative [uplink, downlink] counters.
func queryXrayStatsCLI(binPath string, apiPort int) (map[string][2]int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "api", "statsquery",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort), "-pattern", "user>>>")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("statsquery 失败：%v", err)
	}
	return parseXrayStatsOutput(out)
}

var xrayStatRe = regexp.MustCompile(`user>>>([^">]+?)>>>traffic>>>(uplink|downlink)[^0-9]{0,16}?(\d+)`)

func parseXrayStatsOutput(out []byte) (map[string][2]int64, error) {
	res := map[string][2]int64{}
	// JSON form: {"stat":[{"name":"user>>>EMAIL>>>traffic>>>uplink","value":"123"}]}
	var doc struct {
		Stat []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(out, &doc); err == nil && len(doc.Stat) > 0 {
		for _, s := range doc.Stat {
			email, dir, ok := parseStatName(s.Name)
			if !ok {
				continue
			}
			v := parseStatValue(s.Value)
			cur := res[email]
			if dir == "uplink" {
				cur[0] = v
			} else {
				cur[1] = v
			}
			res[email] = cur
		}
		return res, nil
	}
	// fallback: scan name/value pairs in free-form output
	for _, m := range xrayStatRe.FindAllSubmatch(out, -1) {
		email := string(m[1])
		v, _ := strconv.ParseInt(string(m[3]), 10, 64)
		cur := res[email]
		if string(m[2]) == "uplink" {
			cur[0] = v
		} else {
			cur[1] = v
		}
		res[email] = cur
	}
	return res, nil
}

func parseStatName(name string) (email, dir string, ok bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
		return "", "", false
	}
	return parts[1], parts[3], true
}

func parseStatValue(raw json.RawMessage) int64 {
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// ---- relay process management ----

type relayProcess interface {
	Start(binPath, configPath, logPath string) error
	Stop() error
	Running() bool
	Exited() <-chan struct{}
}

type execRelayProcess struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	exited chan struct{}
}

func (p *execRelayProcess) Start(binPath, configPath, logPath string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil && p.exited != nil {
		select {
		case <-p.exited:
		default:
			_ = p.cmd.Process.Kill()
			<-p.exited
		}
	}
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("打开中转日志失败：%w", err)
	}
	cmd := exec.Command(binPath, "run", "-c", configPath)
	cmd.Stdout = logf
	cmd.Stderr = logf
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		return fmt.Errorf("启动 xray 失败：%w", err)
	}
	p.cmd = cmd
	p.exited = make(chan struct{})
	exited := p.exited
	go func() {
		_ = cmd.Wait()
		_ = logf.Close()
		close(exited)
	}()
	// record pid for stale-process cleanup after a manager restart
	pidPath := filepath.Join(filepath.Dir(configPath), "xray.pid")
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
	return nil
}

func (p *execRelayProcess) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.exited == nil {
		return nil
	}
	select {
	case <-p.exited:
	default:
		_ = p.cmd.Process.Kill()
		select {
		case <-p.exited:
		case <-time.After(3 * time.Second):
		}
	}
	p.cmd = nil
	return nil
}

func (p *execRelayProcess) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.exited == nil {
		return false
	}
	select {
	case <-p.exited:
		return false
	default:
		return true
	}
}

func (p *execRelayProcess) Exited() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exited
}

// ---- relay engine ----

type relayEngine struct {
	srv *Server

	mu             sync.Mutex
	proc           relayProcess
	statsQuery     func(apiPort int) (map[string][2]int64, error)
	binaryOverride *string // tests: force binary path ("" = missing)
	configDir      string  // tests: override relay dir
	debounce       time.Duration

	timer       *time.Timer
	pendingCfg  []byte
	pendingFP   string
	lastFP      string
	wantRunning bool
	failures    int
	lastError   string
	gen         int
	startedOnce bool
}

func newRelayEngine(srv *Server) *relayEngine {
	e := &relayEngine{
		srv:      srv,
		proc:     &execRelayProcess{},
		debounce: 3 * time.Second,
	}
	e.statsQuery = func(apiPort int) (map[string][2]int64, error) {
		bin := e.binary()
		if bin == "" {
			return nil, fmt.Errorf("未找到 xray")
		}
		return queryXrayStatsCLI(bin, apiPort)
	}
	return e
}

func (srv *Server) relayEng() *relayEngine {
	srv.relayInitMu.Lock()
	defer srv.relayInitMu.Unlock()
	if srv.relay == nil {
		srv.relay = newRelayEngine(srv)
	}
	return srv.relay
}

func (e *relayEngine) binary() string {
	if e.binaryOverride != nil {
		return *e.binaryOverride
	}
	return detectXrayBinary(e.srv.relaySettings().XrayPath)
}

func (e *relayEngine) relayDir() string {
	if e.configDir != "" {
		return e.configDir
	}
	return filepath.Join(filepath.Dir(e.srv.cfg.DBPath), "relay")
}

func (e *relayEngine) configPath() string { return filepath.Join(e.relayDir(), "config.json") }
func (e *relayEngine) logPath() string    { return filepath.Join(e.relayDir(), "xray.log") }
func (e *relayEngine) pidPath() string    { return filepath.Join(e.relayDir(), "xray.pid") }

// available reports whether relay output may be emitted, with a user-facing
// reason when not.
func (e *relayEngine) available() (bool, string) {
	if e.binary() == "" {
		return false, "中转引擎不可用：未找到 xray"
	}
	if e.srv.relaySettings().Host == "" {
		return false, "中转引擎不可用：未配置中转域名（请设置公开访问地址或 relay_host）"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failures >= 3 {
		return false, "中转引擎不可用：xray 多次启动失败（" + e.lastError + "）"
	}
	return true, ""
}

func (e *relayEngine) running() bool { return e.proc != nil && e.proc.Running() }

// start cleans up a stale xray from a previous manager run, then reconciles.
func (e *relayEngine) start() {
	e.mu.Lock()
	e.cleanupStaleLocked()
	e.mu.Unlock()
	e.reconcile()
}

func (e *relayEngine) cleanupStaleLocked() {
	if e.startedOnce {
		return
	}
	e.startedOnce = true
	data, err := os.ReadFile(e.pidPath())
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 || pid == os.Getpid() {
		return
	}
	proc, err := os.FindProcess(pid)
	if err != nil || proc.Signal(syscall.Signal(0)) != nil {
		return // not alive
	}
	// a relay xray from a previous manager run is still alive: flush its
	// counters into the DB, then stop it so we can start a fresh one.
	if raw, err := e.statsQuery(e.srv.relaySettings().APIPort); err == nil {
		e.applyStatsLocked(raw)
	}
	_ = proc.Kill()
	log.Printf("中转：已清理上次运行遗留的 xray 进程（pid %d）", pid)
}

// subActive reports whether a subscription may use relay nodes right now:
// enabled, unexpired, and under its traffic limit.
func (e *relayEngine) subActive(sub *Subscription) bool {
	if !sub.Enabled || subExpired(sub, nowUnix()) {
		return false
	}
	return !e.srv.subOverLimitSub(sub)
}

// ensureClientForSpec returns (creating if needed) the relay client for one
// upstream spec of a subscription, and schedules a reconcile.
func (e *relayEngine) ensureClientForSpec(sub *Subscription, node *Node, spec *NodeSpec) (*RelayClient, error) {
	key := specKeyOf(spec)
	specJSON, _ := json.Marshal(spec)
	row, err := e.srv.store.GetRelayClient(sub.ID, node.ID, key)
	if err != nil {
		return nil, err
	}
	if row == nil {
		row = &RelayClient{
			SubID: sub.ID, NodeID: node.ID, SpecKey: key,
			UUID: uuid.NewString(), Email: relayClientEmail(sub, node.ID, key),
			Enabled: e.subActive(sub), SpecJSON: string(specJSON),
		}
		if err := e.srv.store.SaveRelayClient(row); err != nil {
			return nil, err
		}
		go e.reconcile()
		return row, nil
	}
	if row.SpecJSON != string(specJSON) {
		row.SpecJSON = string(specJSON)
		_ = e.srv.store.SaveRelayClient(row)
		go e.reconcile()
	}
	return row, nil
}

type desiredRelay struct {
	sub  *Subscription
	node *Node
	spec *NodeSpec
}

// reconcile syncs relay_clients rows with the desired state and applies the
// xray configuration when it changed.
func (e *relayEngine) reconcile() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reconcileLocked()
}

func (e *relayEngine) reconcileLocked() {
	if !e.startedOnce {
		e.cleanupStaleLocked()
	}
	srv := e.srv
	subs, err := srv.store.ListSubs()
	if err != nil {
		log.Printf("中转对账：读取订阅失败：%v", err)
		return
	}
	desired := map[string]*desiredRelay{}
	specsByKey := map[string]*NodeSpec{}
	subByID := map[int64]*Subscription{}
	for _, sub := range subs {
		subByID[sub.ID] = sub
		nodes, err := srv.store.NodesForSubscription(sub)
		if err != nil {
			continue
		}
		for _, node := range nodes {
			if node.Kind == "panel" || !node.RelayEnabled {
				continue
			}
			for _, us := range srv.nodeUpstreamSpecs(node) {
				key := specKeyOf(us.spec)
				dk := fmt.Sprintf("%d|%d|%s", sub.ID, node.ID, key)
				desired[dk] = &desiredRelay{sub: sub, node: node, spec: us.spec}
				specsByKey[key] = us.spec
			}
		}
	}

	existing, err := srv.store.AllRelayClients()
	if err != nil {
		log.Printf("中转对账：读取中转客户端失败：%v", err)
		return
	}
	existMap := map[string]*RelayClient{}
	for _, r := range existing {
		existMap[fmt.Sprintf("%d|%d|%s", r.SubID, r.NodeID, r.SpecKey)] = r
	}
	nodeCache := map[int64]*Node{}
	getNode := func(id int64) *Node {
		if n, ok := nodeCache[id]; ok {
			return n
		}
		n, _ := srv.store.GetNode(id)
		nodeCache[id] = n
		return n
	}

	for dk, d := range desired {
		active := e.subActive(d.sub)
		specJSON, _ := json.Marshal(d.spec)
		row := existMap[dk]
		if row == nil {
			row = &RelayClient{
				SubID: d.sub.ID, NodeID: d.node.ID, SpecKey: specKeyOf(d.spec),
				UUID: uuid.NewString(), Email: relayClientEmail(d.sub, d.node.ID, specKeyOf(d.spec)),
				Enabled: active, SpecJSON: string(specJSON),
			}
			if err := srv.store.SaveRelayClient(row); err != nil {
				log.Printf("中转对账：创建客户端失败：%v", err)
				continue
			}
			existMap[dk] = row
			continue
		}
		changed := false
		if row.Enabled != active {
			row.Enabled = active
			changed = true
		}
		if row.SpecJSON != string(specJSON) {
			row.SpecJSON = string(specJSON)
			changed = true
		}
		if changed {
			_ = srv.store.SaveRelayClient(row)
		}
	}
	for dk, row := range existMap {
		if _, ok := desired[dk]; ok {
			continue
		}
		node := getNode(row.NodeID)
		_, subOK := subByID[row.SubID]
		if !subOK || node == nil || !node.RelayEnabled || node.Kind == "panel" {
			_ = srv.store.DeleteRelayClient(row.ID)
			delete(existMap, dk)
			continue
		}
		// spec vanished or sub deselected the node: keep the row (traffic
		// history) but take it out of the running config.
		if row.Enabled {
			row.Enabled = false
			_ = srv.store.SaveRelayClient(row)
		}
	}

	enabledRows := []*RelayClient{}
	for _, row := range existMap {
		if row.Enabled {
			enabledRows = append(enabledRows, row)
		}
	}
	// specs for enabled rows: prefer fresh enumeration, fall back to stored JSON
	specs := map[string]*NodeSpec{}
	for _, row := range enabledRows {
		if s, ok := specsByKey[row.SpecKey]; ok {
			specs[row.SpecKey] = s
			continue
		}
		var s NodeSpec
		if err := json.Unmarshal([]byte(row.SpecJSON), &s); err == nil {
			specs[row.SpecKey] = &s
		}
	}

	st := srv.relaySettings()
	cfg, err := buildRelayConfig(st, enabledRows, specs)
	if err != nil {
		log.Printf("中转对账：生成配置失败：%v", err)
		return
	}
	sum := sha256.Sum256(cfg)
	fp := hex.EncodeToString(sum[:])
	e.wantRunning = e.binary() != "" && len(enabledRows) > 0
	if fp != e.lastFP || (e.wantRunning && !e.running()) || (!e.wantRunning && e.running()) {
		e.scheduleApplyLocked(cfg, fp)
	}
}

func (e *relayEngine) scheduleApplyLocked(cfg []byte, fp string) {
	e.pendingCfg = cfg
	e.pendingFP = fp
	if e.debounce <= 0 {
		e.applyLocked()
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.timer = time.AfterFunc(e.debounce, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.applyLocked()
	})
}

// applyLocked flushes stats, writes the config and (re)starts xray.
func (e *relayEngine) applyLocked() {
	if e.pendingCfg == nil {
		return
	}
	if !e.wantRunning {
		if e.running() {
			e.flushStatsLocked()
			_ = e.proc.Stop()
		}
		e.lastFP = e.pendingFP
		e.pendingCfg = nil
		return
	}
	e.flushStatsLocked()
	if err := os.MkdirAll(e.relayDir(), 0755); err != nil {
		e.failures++
		e.lastError = err.Error()
		log.Printf("中转：创建配置目录失败：%v", err)
		return
	}
	if err := os.WriteFile(e.configPath(), e.pendingCfg, 0644); err != nil {
		e.failures++
		e.lastError = err.Error()
		log.Printf("中转：写入配置失败：%v", err)
		return
	}
	_ = e.proc.Stop()
	if err := e.proc.Start(e.binary(), e.configPath(), e.logPath()); err != nil {
		e.failures++
		e.lastError = err.Error()
		log.Printf("中转：启动 xray 失败（第 %d 次）：%v", e.failures, err)
		return
	}
	e.failures = 0
	e.lastError = ""
	e.gen++
	e.lastFP = e.pendingFP
	e.pendingCfg = nil
	go e.watch(e.gen)
	log.Printf("中转：xray 已启动（配置 %s）", e.configPath())
}

func (e *relayEngine) watch(gen int) {
	exited := e.proc.Exited()
	if exited == nil {
		return
	}
	<-exited
	e.mu.Lock()
	if gen != e.gen || !e.wantRunning {
		e.mu.Unlock()
		return
	}
	e.failures++
	e.lastError = "xray 进程退出"
	failures := e.failures
	e.mu.Unlock()
	backoff := 5 * time.Second
	for i := 1; i < failures && backoff < 60*time.Second; i++ {
		backoff *= 2
	}
	log.Printf("中转：xray 进程退出（第 %d 次），%s 后重启", failures, backoff)
	time.Sleep(backoff)
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.gen || !e.wantRunning || e.running() {
		return
	}
	if err := e.proc.Start(e.binary(), e.configPath(), e.logPath()); err != nil {
		e.failures++
		e.lastError = err.Error()
		log.Printf("中转：重启 xray 失败：%v", err)
		return
	}
	e.failures = 0
	e.lastError = ""
	e.gen++
	go e.watch(e.gen)
}

// flushStatsLocked pulls current counters and accumulates deltas.
func (e *relayEngine) flushStatsLocked() {
	if !e.running() {
		return
	}
	raw, err := e.statsQuery(e.srv.relaySettings().APIPort)
	if err != nil {
		log.Printf("中转：拉取流量统计失败：%v", err)
		return
	}
	e.applyStatsLocked(raw)
}

func statDelta(raw, last int64) int64 {
	if raw >= last {
		return raw - last
	}
	return raw // counter reset (xray restarted)
}

func (e *relayEngine) applyStatsLocked(raw map[string][2]int64) {
	rows, err := e.srv.store.AllRelayClients()
	if err != nil {
		return
	}
	affected := map[int64]bool{}
	for _, row := range rows {
		r, ok := raw[row.Email]
		if !ok {
			continue
		}
		du := statDelta(r[0], row.LastRawUp)
		dd := statDelta(r[1], row.LastRawDown)
		if du == 0 && dd == 0 && r[0] == row.LastRawUp && r[1] == row.LastRawDown {
			continue
		}
		row.Up += du
		row.Down += dd
		row.LastRawUp = r[0]
		row.LastRawDown = r[1]
		if err := e.srv.store.SaveRelayClient(row); err == nil {
			affected[row.SubID] = true
		}
	}
	for subID := range affected {
		e.srv.recomputeSubTraffic(subID)
	}
}

// tick runs the periodic relay maintenance: stats poll, over-limit sweep,
// then reconcile (expiry/disable changes take effect within one tick).
func (e *relayEngine) tick() {
	e.mu.Lock()
	e.flushStatsLocked()
	e.mu.Unlock()
	e.srv.sweepOverLimit()
	e.reconcile()
}

// resetRelayTraffic zeroes relay counters for a subscription, rebasing the
// raw-counter baselines so only post-reset traffic counts.
func (e *relayEngine) resetRelayTraffic(sub *Subscription) {
	rows, err := e.srv.store.ListRelayClientsBySub(sub.ID)
	if err != nil || len(rows) == 0 {
		return
	}
	var raw map[string][2]int64
	if e.running() {
		raw, _ = e.statsQuery(e.srv.relaySettings().APIPort)
	}
	for _, row := range rows {
		row.Up = 0
		row.Down = 0
		if r, ok := raw[row.Email]; ok {
			row.LastRawUp = r[0]
			row.LastRawDown = r[1]
		} else {
			row.LastRawUp = 0
			row.LastRawDown = 0
		}
		_ = e.srv.store.SaveRelayClient(row)
	}
}

// status returns the settings-page relay status block.
func (e *relayEngine) status() map[string]any {
	st := e.srv.relaySettings()
	avail, availErr := e.available()
	enabled := 0
	if rows, err := e.srv.store.AllRelayClients(); err == nil {
		for _, r := range rows {
			if r.Enabled {
				enabled++
			}
		}
	}
	e.mu.Lock()
	lastErr := e.lastError
	e.mu.Unlock()
	errText := availErr
	if errText == "" {
		errText = lastErr
	}
	return map[string]any{
		"available":    avail,
		"running":      e.running(),
		"binaryPath":   e.binary(),
		"port":         st.Port,
		"apiPort":      st.APIPort,
		"host":         st.Host,
		"path":         st.Path,
		"clientCount":  enabled,
		"lastError":    errText,
		"nginxSnippet": nginxRelaySnippet(st),
	}
}

func nginxRelaySnippet(st relaySettings) string {
	return fmt.Sprintf(`location %s {
    proxy_pass http://127.0.0.1:%d;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 86400s;
}`, st.Path, st.Port)
}
