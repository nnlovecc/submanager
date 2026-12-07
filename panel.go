package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---- 3x-ui API types ----

type XUIClient struct {
	ID         string `json:"id"`
	Flow       string `json:"flow"`
	Security   string `json:"security,omitempty"`
	Email      string `json:"email"`
	LimitIP    int    `json:"limitIp"`
	TotalGB    int64  `json:"totalGB"`    // bytes, despite the name
	ExpiryTime int64  `json:"expiryTime"` // ms epoch; 0 = never; negative = delayed start
	Enable     bool   `json:"enable"`
	TgID       int64  `json:"tgId"`
	SubID      string `json:"subId"`
	Comment    string `json:"comment"`
	Reset      int    `json:"reset"`
}

type XUIClientTraffic struct {
	ID         int64  `json:"id"`
	InboundID  int64  `json:"inboundId"`
	Enable     bool   `json:"enable"`
	Email      string `json:"email"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	ExpiryTime int64  `json:"expiryTime"`
	Total      int64  `json:"total"`
	Reset      int    `json:"reset"`
	LastOnline int64  `json:"lastOnline"`
}

// flexString accepts both a JSON string and a raw JSON value (object/array),
// normalizing to the JSON text. 3x-ui v3.11 returns inbound settings,
// streamSettings and sniffing as objects, older versions as strings.
type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*f = ""
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	*f = flexString(data)
	return nil
}

func (f flexString) String() string { return string(f) }

type XUIInbound struct {
	ID             int64               `json:"id"`
	Up             int64               `json:"up"`
	Down           int64               `json:"down"`
	Total          int64               `json:"total"`
	Remark         string              `json:"remark"`
	Enable         bool                `json:"enable"`
	ExpiryTime     int64               `json:"expiryTime"`
	Listen         string              `json:"listen"`
	Port           int                 `json:"port"`
	Protocol       string              `json:"protocol"`
	Settings       flexString          `json:"settings"`
	StreamSettings flexString          `json:"streamSettings"`
	Tag            string              `json:"tag"`
	Sniffing       flexString          `json:"sniffing"`
	NodeID         int64               `json:"nodeId"` // >0: inbound runs on a remote node (3x-ui v3.11 multi-node)
	ClientStats    []*XUIClientTraffic `json:"clientStats"`
}

// XUINode is one entry of GET /panel/api/nodes/list (3x-ui v3.11).
type XUINode struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Enable  bool   `json:"enable"`
	Status  string `json:"status"`
}

func (in *XUIInbound) Clients() ([]*XUIClient, error) {
	var st struct {
		Clients []*XUIClient `json:"clients"`
	}
	if in.Settings == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(in.Settings), &st); err != nil {
		return nil, fmt.Errorf("解析入站 settings 失败：%w", err)
	}
	return st.Clients, nil
}

func (in *XUIInbound) FindClient(email, uuid string) *XUIClient {
	clients, err := in.Clients()
	if err != nil {
		return nil
	}
	for _, c := range clients {
		if c.Email == email || (uuid != "" && c.ID == uuid) {
			return c
		}
	}
	return nil
}

type StreamSettings struct {
	Network         string           `json:"network"`
	Security        string           `json:"security"`
	ExternalProxy   []ExternalProxy  `json:"externalProxy"`
	TCPSettings     *TCPSettings     `json:"tcpSettings"`
	WSSettings      *WSSettings      `json:"wsSettings"`
	GRPCSettings    *GRPCSettings    `json:"grpcSettings"`
	TLSSettings     *TLSSettings     `json:"tlsSettings"`
	RealitySettings *RealitySettings `json:"realitySettings"`
}

type ExternalProxy struct {
	ForceTLS string `json:"forceTls"`
	Dest     string `json:"dest"`
	Port     int    `json:"port"`
	Remark   string `json:"remark"`
}

type TCPSettings struct {
	AcceptProxyProtocol bool `json:"acceptProxyProtocol"`
	Header              struct {
		Type     string          `json:"type"`
		Request  json.RawMessage `json:"request"`
		Response json.RawMessage `json:"response"`
	} `json:"header"`
}

type WSSettings struct {
	AcceptProxyProtocol bool              `json:"acceptProxyProtocol"`
	Path                string            `json:"path"`
	Host                string            `json:"host"`
	Headers             map[string]string `json:"headers"`
	HeartbeatPeriod     int               `json:"heartbeatPeriod"`
}

type GRPCSettings struct {
	ServiceName string `json:"serviceName"`
	MultiMode   bool   `json:"multiMode"`
	Authority   string `json:"authority"`
}

type TLSSettings struct {
	ServerName       string   `json:"serverName"`
	ALPN             []string `json:"alpn"`
	Fingerprint      string   `json:"fingerprint"`
	RejectUnknownSNI bool     `json:"rejectUnknownSni"`
}

type RealitySettings struct {
	Show        bool     `json:"show"`
	Xver        int      `json:"xver"`
	Dest        string   `json:"dest"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	ShortIDs    []string `json:"shortIds"`
	Settings    struct {
		PublicKey   string `json:"publicKey"`
		Fingerprint string `json:"fingerprint"`
		ServerName  string `json:"serverName"`
		SpiderX     string `json:"spiderX"`
	} `json:"settings"`
}

func (in *XUIInbound) ParseStreamSettings() (*StreamSettings, error) {
	ss := &StreamSettings{}
	if in.StreamSettings == "" {
		return ss, nil
	}
	if err := json.Unmarshal([]byte(in.StreamSettings), ss); err != nil {
		return nil, fmt.Errorf("解析 streamSettings 失败：%w", err)
	}
	return ss, nil
}

// ---- panel API interface (mockable for tests) ----

type PanelAPI interface {
	ListInbounds() ([]*XUIInbound, error)
	GetInbound(id int64) (*XUIInbound, error)
	ListNodes() ([]*XUINode, error)
	AddClient(inboundID int64, client *XUIClient) error
	UpdateClient(inboundID int64, client *XUIClient) error
	DelClient(inboundID int64, email, uuid string) error
	GetClientTraffics(email string) (*XUIClientTraffic, error)
	ResetClientTraffic(inboundID int64, email string) error
}

// ---- HTTP implementation ----

type xuiResponse struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

type httpPanelClient struct {
	base     string // no trailing slash
	authMode string
	token    string
	username string
	password string

	mu       sync.Mutex
	http     *http.Client
	loggedIn bool
	csrf     string
	newAPI   *bool

	nodesCache   []*XUINode
	nodesCacheAt time.Time
}

var csrfMetaRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

// fetchCSRF loads the panel index page and extracts the CSRF token
// (3x-ui v3 requires it on login and session-authenticated POSTs).
func (c *httpPanelClient) fetchCSRF() {
	req, err := http.NewRequest(http.MethodGet, c.base+"/", nil)
	if err != nil {
		return
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if m := csrfMetaRe.FindSubmatch(data); m != nil {
		c.csrf = string(m[1])
	}
}

func newHTTPPanelClient(p *Panel, token, password string) *httpPanelClient {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: p.Insecure}, //nolint:gosec // operator-controlled panels, often self-signed
	}
	return &httpPanelClient{
		base:     strings.TrimRight(strings.TrimSpace(p.BaseURL), "/"),
		authMode: p.AuthMode,
		token:    token,
		username: p.Username,
		password: password,
		http: &http.Client{
			Timeout:   20 * time.Second,
			Jar:       jar,
			Transport: tr,
		},
	}
}

func (c *httpPanelClient) login() error {
	c.fetchCSRF()
	body, _ := json.Marshal(map[string]string{"username": c.username, "password": c.password})
	req, err := http.NewRequest(http.MethodPost, c.base+"/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("登录面板失败：%w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var r xuiResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("登录面板响应异常（HTTP %d）", resp.StatusCode)
	}
	if !r.Success {
		msg := r.Msg
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("登录面板失败：%s", msg)
	}
	c.loggedIn = true
	return nil
}

// do performs an API request, handling auth. Retries once after re-login on 401/403 (cookie mode).
func (c *httpPanelClient) do(method, path string, payload any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.doLocked(method, path, payload, out, true)
}

func (c *httpPanelClient) doLocked(method, path string, payload any, out any, retry bool) error {
	if c.authMode == "password" && !c.loggedIn {
		if err := c.login(); err != nil {
			return err
		}
	}
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authMode == "token" && c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.authMode == "password" && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("请求面板失败：%w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && retry {
		if c.authMode == "password" {
			c.loggedIn = false
			if err := c.login(); err != nil {
				return err
			}
			return c.doLocked(method, path, payload, out, false)
		}
		return fmt.Errorf("面板拒绝访问（HTTP %d），请检查 API 令牌", resp.StatusCode)
	}
	var r xuiResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("面板响应异常（HTTP %d）", resp.StatusCode)
	}
	if !r.Success {
		msg := r.Msg
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("面板返回错误：%s", msg)
	}
	if out != nil && len(r.Obj) > 0 && string(r.Obj) != "null" {
		if err := json.Unmarshal(r.Obj, out); err != nil {
			return fmt.Errorf("解析面板响应失败：%w", err)
		}
	}
	return nil
}

func (c *httpPanelClient) ListInbounds() ([]*XUIInbound, error) {
	var list []*XUIInbound
	if err := c.do(http.MethodGet, "/panel/api/inbounds/list", nil, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (c *httpPanelClient) GetInbound(id int64) (*XUIInbound, error) {
	var in XUIInbound
	if err := c.do(http.MethodGet, fmt.Sprintf("/panel/api/inbounds/get/%d", id), nil, &in); err != nil {
		return nil, err
	}
	return &in, nil
}

func clientSettingsPayload(inboundID int64, client *XUIClient) map[string]any {
	settings, _ := json.Marshal(map[string]any{"clients": []*XUIClient{client}})
	return map[string]any{"id": inboundID, "settings": string(settings)}
}

func (c *httpPanelClient) ListNodes() ([]*XUINode, error) {
	c.mu.Lock()
	if c.nodesCache != nil && time.Since(c.nodesCacheAt) < 60*time.Second {
		nodes := c.nodesCache
		c.mu.Unlock()
		return nodes, nil
	}
	c.mu.Unlock()
	var list []*XUINode
	if err := c.do(http.MethodGet, "/panel/api/nodes/list", nil, &list); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.nodesCache = list
	c.nodesCacheAt = time.Now()
	c.mu.Unlock()
	return list, nil
}

func (c *httpPanelClient) AddClient(inboundID int64, client *XUIClient) error {
	if c.useNewAPI() {
		payload := map[string]any{"client": client, "inboundIds": []int64{inboundID}}
		return c.do(http.MethodPost, "/panel/api/clients/add", payload, nil)
	}
	return c.do(http.MethodPost, "/panel/api/inbounds/addClient", clientSettingsPayload(inboundID, client), nil)
}

// flatClientRecord is the 3x-ui v3.11 clients/update payload shape.
type flatClientRecord struct {
	Email      string  `json:"email"`
	UUID       string  `json:"uuid"`
	Flow       string  `json:"flow"`
	Security   string  `json:"security"`
	LimitIP    int     `json:"limitIp"`
	TotalGB    int64   `json:"totalGB"`
	ExpiryTime int64   `json:"expiryTime"`
	Enable     bool    `json:"enable"`
	TgID       int64   `json:"tgId"`
	SubID      string  `json:"subId"`
	Comment    string  `json:"comment"`
	Reset      int     `json:"reset"`
	InboundIDs []int64 `json:"inboundIds"`
}

func (c *httpPanelClient) UpdateClient(inboundID int64, client *XUIClient) error {
	if c.useNewAPI() {
		sec := client.Security
		if sec == "" {
			sec = "auto"
		}
		rec := flatClientRecord{
			Email: client.Email, UUID: client.ID, Flow: client.Flow, Security: sec,
			LimitIP: client.LimitIP, TotalGB: client.TotalGB, ExpiryTime: client.ExpiryTime,
			Enable: client.Enable, TgID: client.TgID, SubID: client.SubID,
			Comment: client.Comment, Reset: client.Reset, InboundIDs: []int64{inboundID},
		}
		return c.do(http.MethodPost, "/panel/api/clients/update/"+url.PathEscape(client.Email), rec, nil)
	}
	path := "/panel/api/inbounds/updateClient/" + url.PathEscape(client.ID)
	return c.do(http.MethodPost, path, clientSettingsPayload(inboundID, client), nil)
}

func (c *httpPanelClient) DelClient(inboundID int64, email, uuid string) error {
	if c.useNewAPI() {
		return c.do(http.MethodPost, "/panel/api/clients/del/"+url.PathEscape(email), nil, nil)
	}
	path := fmt.Sprintf("/panel/api/inbounds/%d/delClient/%s", inboundID, url.PathEscape(uuid))
	return c.do(http.MethodPost, path, nil, nil)
}

// xuiClientRecord is one entry of GET /panel/api/clients/list (v3.11).
type xuiClientRecord struct {
	Email      string            `json:"email"`
	UUID       string            `json:"uuid"`
	Enable     bool              `json:"enable"`
	ExpiryTime int64             `json:"expiryTime"`
	TotalGB    int64             `json:"totalGB"`
	InboundIDs []int64           `json:"inboundIds"`
	Traffic    *XUIClientTraffic `json:"traffic"`
}

func (c *httpPanelClient) GetClientTraffics(email string) (*XUIClientTraffic, error) {
	if c.useNewAPI() {
		var list []*xuiClientRecord
		if err := c.do(http.MethodGet, "/panel/api/clients/list", nil, &list); err != nil {
			return nil, err
		}
		for _, r := range list {
			if r.Email == email && r.Traffic != nil {
				return r.Traffic, nil
			}
		}
		return nil, fmt.Errorf("面板上未找到客户端 %s", email)
	}
	var t XUIClientTraffic
	if err := c.do(http.MethodGet, "/panel/api/inbounds/getClientTraffics/"+url.PathEscape(email), nil, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (c *httpPanelClient) ResetClientTraffic(inboundID int64, email string) error {
	if c.useNewAPI() {
		return c.do(http.MethodPost, "/panel/api/clients/resetTraffic/"+url.PathEscape(email), nil, nil)
	}
	path := fmt.Sprintf("/panel/api/inbounds/%d/resetClientTraffic/%s", inboundID, url.PathEscape(email))
	return c.do(http.MethodPost, path, nil, nil)
}

// useNewAPI reports whether the panel exposes the v3.11 clients API
// (/panel/api/clients/*), probing once and caching the result.
func (c *httpPanelClient) useNewAPI() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.newAPI != nil {
		return *c.newAPI
	}
	ok := false
	if c.authMode == "password" && !c.loggedIn {
		if err := c.login(); err != nil {
			return false
		}
	}
	req, err := http.NewRequest(http.MethodGet, c.base+"/panel/api/clients/list", nil)
	if err == nil {
		if c.authMode == "token" && c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		if c.authMode == "password" && c.csrf != "" {
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
		if resp, err := c.http.Do(req); err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			var r xuiResponse
			if resp.StatusCode == http.StatusOK && json.Unmarshal(data, &r) == nil && r.Success {
				ok = true
			}
		}
	}
	c.newAPI = &ok
	return ok
}

// ---- panel pool: caches clients, rebuilt when panel row changes ----

type panelPool struct {
	store *Store
	mu    sync.Mutex
	cache map[int64]*httpPanelClient
	stamp map[int64]int64
}

func newPanelPool(store *Store) *panelPool {
	return &panelPool{store: store, cache: map[int64]*httpPanelClient{}, stamp: map[int64]int64{}}
}

func (pp *panelPool) client(panelID int64) (PanelAPI, *Panel, error) {
	p, err := pp.store.GetPanel(panelID)
	if err != nil {
		return nil, nil, err
	}
	if p == nil {
		return nil, nil, fmt.Errorf("面板不存在")
	}
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if c, ok := pp.cache[panelID]; ok && pp.stamp[panelID] == p.UpdatedAt {
		return c, p, nil
	}
	token, err := decryptBlob(p.TokenEnc)
	if err != nil {
		return nil, nil, fmt.Errorf("解密面板令牌失败：%w", err)
	}
	password, err := decryptBlob(p.PasswordEnc)
	if err != nil {
		return nil, nil, fmt.Errorf("解密面板密码失败：%w", err)
	}
	c := newHTTPPanelClient(p, token, password)
	pp.cache[panelID] = c
	pp.stamp[panelID] = p.UpdatedAt
	return c, p, nil
}

func (pp *panelPool) invalidate(panelID int64) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	delete(pp.cache, panelID)
	delete(pp.stamp, panelID)
}
