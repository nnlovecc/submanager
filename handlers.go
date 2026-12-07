package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

// ---- auth handlers ----

func (srv *Server) adminConfigured() bool {
	_, ok, err := srv.store.GetKV("admin_pw_hash")
	return err == nil && ok
}

func (srv *Server) handleState(w http.ResponseWriter, r *http.Request) {
	title, _, _ := srv.store.GetKV("site_title")
	if title == "" {
		title = "订阅管理器"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"setup":      !srv.adminConfigured(),
		"authed":     srv.sessionAuthed(r),
		"siteTitle":  title,
		"serverTime": nowUnix(),
	})
}

func (srv *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if srv.adminConfigured() {
		writeErr(w, http.StatusConflict, "管理员密码已设置")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "密码至少 8 位")
		return
	}
	salt, hash, err := hashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "设置失败")
		return
	}
	if err := srv.store.SetKV("admin_pw_salt", salt); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	if err := srv.store.SetKV("admin_pw_hash", hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	srv.startSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) startSession(w http.ResponseWriter, r *http.Request) {
	token := randomToken()
	_ = srv.store.CreateSession(tokenHash(token), 30*24*time.Hour)
	srv.setSessionCookie(w, r, token)
}

func (srv *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if srv.limiter.locked(ip) {
		writeErr(w, http.StatusTooManyRequests, "登录尝试过多，请稍后再试")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	salt, _, _ := srv.store.GetKV("admin_pw_salt")
	hash, _, _ := srv.store.GetKV("admin_pw_hash")
	if hash == "" || !checkPassword(req.Password, salt, hash) {
		srv.limiter.fail(ip)
		writeErr(w, http.StatusUnauthorized, "密码错误")
		return
	}
	srv.limiter.succeed(ip)
	srv.startSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = srv.store.DeleteSession(tokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.NewPassword) < 8 {
		writeErr(w, http.StatusBadRequest, "新密码至少 8 位")
		return
	}
	salt, _, _ := srv.store.GetKV("admin_pw_salt")
	hash, _, _ := srv.store.GetKV("admin_pw_hash")
	if !checkPassword(req.OldPassword, salt, hash) {
		writeErr(w, http.StatusUnauthorized, "原密码错误")
		return
	}
	ns, nh, err := hashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "修改失败")
		return
	}
	_ = srv.store.SetKV("admin_pw_salt", ns)
	_ = srv.store.SetKV("admin_pw_hash", nh)
	_ = srv.store.DeleteAllSessions()
	srv.startSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- panels ----

type panelRequest struct {
	Name     string `json:"name"`
	BaseURL  string `json:"baseUrl"`
	AuthMode string `json:"authMode"`
	Token    string `json:"token"`
	Username string `json:"username"`
	Password string `json:"password"`
	Insecure bool   `json:"insecure"`
}

func (srv *Server) handleListPanels(w http.ResponseWriter, r *http.Request) {
	panels, err := srv.store.ListPanels()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if panels == nil {
		panels = []*Panel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "panels": panels})
}

func (srv *Server) handleSavePanel(w http.ResponseWriter, r *http.Request) {
	var req panelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	req.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if req.Name == "" || req.BaseURL == "" {
		writeErr(w, http.StatusBadRequest, "名称和面板地址不能为空")
		return
	}
	if req.AuthMode != "token" && req.AuthMode != "password" {
		req.AuthMode = "token"
	}
	id := pathID(r)
	p := &Panel{ID: id}
	if id > 0 {
		existing, err := srv.store.GetPanel(id)
		if err != nil || existing == nil {
			writeErr(w, http.StatusNotFound, "面板不存在")
			return
		}
		p = existing
	}
	p.Name = req.Name
	p.BaseURL = req.BaseURL
	p.AuthMode = req.AuthMode
	p.Username = req.Username
	p.Insecure = req.Insecure
	if req.Token != "" {
		enc, err := encryptBlob(req.Token)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "加密失败")
			return
		}
		p.TokenEnc = enc
	}
	if req.Password != "" {
		enc, err := encryptBlob(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "加密失败")
			return
		}
		p.PasswordEnc = enc
	}
	if p.AuthMode == "token" && p.TokenEnc == "" {
		writeErr(w, http.StatusBadRequest, "令牌模式需要填写 API 令牌")
		return
	}
	if p.AuthMode == "password" && (p.Username == "" || p.PasswordEnc == "") {
		writeErr(w, http.StatusBadRequest, "账号模式需要填写用户名和密码")
		return
	}
	if err := srv.store.SavePanel(p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	srv.panels.invalidate(p.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "panel": p})
}

func (srv *Server) handleDeletePanel(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	n, err := srv.store.CountNodesByPanel(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n > 0 {
		writeErr(w, http.StatusConflict, fmt.Sprintf("该面板下还有 %d 个节点，请先删除节点", n))
		return
	}
	if err := srv.store.DeletePanel(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	srv.panels.invalidate(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleTestPanel(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	api, _, err := srv.panelAPI(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	inbounds, err := api.ListInbounds()
	if err != nil {
		srv.store.SetPanelStatus(id, false, err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	srv.store.SetPanelStatus(id, true, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "inboundCount": len(inbounds)})
}

type inboundSummary struct {
	ID          int64  `json:"id"`
	Remark      string `json:"remark"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Enable      bool   `json:"enable"`
	Network     string `json:"network"`
	Security    string `json:"security"`
	ClientCount int    `json:"clientCount"`
}

func (srv *Server) handlePanelInbounds(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	api, _, err := srv.panelAPI(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	inbounds, err := api.ListInbounds()
	if err != nil {
		srv.store.SetPanelStatus(id, false, err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	srv.store.SetPanelStatus(id, true, "")
	out := []inboundSummary{}
	for _, in := range inbounds {
		ss, _ := in.ParseStreamSettings()
		clients, _ := in.Clients()
		out = append(out, inboundSummary{
			ID: in.ID, Remark: in.Remark, Protocol: in.Protocol, Port: in.Port,
			Enable: in.Enable, Network: ss.Network, Security: ss.Security,
			ClientCount: len(clients),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "inbounds": out})
}

// ---- groups ----

func (srv *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := srv.store.ListGroups()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if groups == nil {
		groups = []*Group{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "groups": groups})
}

func (srv *Server) handleSaveGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "分组名不能为空")
		return
	}
	g := &Group{ID: pathID(r), Name: strings.TrimSpace(req.Name)}
	if err := srv.store.SaveGroup(g); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "group": g})
}

func (srv *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteGroup(pathID(r)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- nodes ----

type nodeRequest struct {
	Kind         string  `json:"kind"`
	Name         string  `json:"name"`
	Enabled      bool    `json:"enabled"`
	PanelID      int64   `json:"panelId"`
	InboundID    int64   `json:"inboundId"`
	HostOverride string  `json:"hostOverride"`
	NameTemplate string  `json:"nameTemplate"`
	StaticLink   string  `json:"staticLink"`
	RemoteURL    string  `json:"remoteUrl"` // remote nodes; empty on edit = keep existing
	RelayEnabled bool    `json:"relayEnabled"`
	GroupIDs     []int64 `json:"groupIds"`
}

// decorateNodes fills transient relay status fields on nodes for the API.
func (srv *Server) decorateNodes(nodes []*Node) {
	counts, _ := srv.store.CountEnabledRelayClientsByNode()
	avail, reason := srv.relayEng().available()
	for _, n := range nodes {
		n.RelayClients = counts[n.ID]
		if n.RelayEnabled && !avail {
			n.RelayError = reason
		}
	}
}

func (srv *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := srv.store.ListNodes()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if nodes == nil {
		nodes = []*Node{}
	}
	srv.decorateNodes(nodes)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": nodes})
}

func (srv *Server) handleSaveNode(w http.ResponseWriter, r *http.Request) {
	var req nodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "节点名不能为空")
		return
	}
	id := pathID(r)
	n := &Node{ID: id}
	if id > 0 {
		existing, err := srv.store.GetNode(id)
		if err != nil || existing == nil {
			writeErr(w, http.StatusNotFound, "节点不存在")
			return
		}
		n = existing
	}
	n.Kind = req.Kind
	n.Name = strings.TrimSpace(req.Name)
	n.Enabled = req.Enabled
	n.PanelID = req.PanelID
	n.InboundID = req.InboundID
	n.HostOverride = strings.TrimSpace(req.HostOverride)
	n.NameTemplate = req.NameTemplate
	n.RelayEnabled = req.RelayEnabled && req.Kind != "panel"
	n.GroupIDs = req.GroupIDs
	remoteURLChanged := false
	switch req.Kind {
	case "static":
		links := splitVLESSLinks(req.StaticLink)
		if len(links) == 0 {
			writeErr(w, http.StatusBadRequest, "未找到有效的 vless 链接")
			return
		}
		for _, l := range links {
			if _, err := ParseVLESSLink(l); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		n.StaticLink = strings.TrimSpace(req.StaticLink)
	case "panel":
		if req.PanelID <= 0 || req.InboundID <= 0 {
			writeErr(w, http.StatusBadRequest, "面板节点需要选择面板和入站")
			return
		}
		// refresh snapshot immediately (best-effort)
		if api, _, err := srv.panelAPI(req.PanelID); err == nil {
			if inbound, err := api.GetInbound(req.InboundID); err == nil {
				if inbound.Protocol != "vless" {
					writeErr(w, http.StatusBadRequest, "该入站协议不是 vless")
					return
				}
				data, _ := json.Marshal(inbound)
				n.InboundSnapshot = string(data)
				srv.store.SetPanelStatus(req.PanelID, true, "")
			}
		}
	case "remote":
		rawURL := strings.TrimSpace(req.RemoteURL)
		if rawURL != "" {
			if err := validateRemoteURL(rawURL); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			enc, err := encryptBlob(rawURL)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "加密失败")
				return
			}
			n.RemoteURLEnc = enc
			remoteURLChanged = true
		}
		if n.RemoteURLEnc == "" {
			writeErr(w, http.StatusBadRequest, "远程订阅需要填写机场订阅链接")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "节点类型无效")
		return
	}
	if err := srv.store.SaveNode(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n.Kind == "remote" && remoteURLChanged {
		// fetch immediately so the node is usable right away
		go srv.refreshRemoteNodeByID(n.ID)
	} else {
		// pre-resolve geo attribution for the node's host(s)
		go srv.warmNodeGeo(n)
	}
	// re-sync subscriptions that include this node (best-effort, async)
	go srv.resyncSubsForNode(n.ID)
	go srv.relayEng().reconcile()
	fresh, _ := srv.store.GetNode(n.ID)
	if fresh == nil {
		fresh = n
	}
	srv.decorateNodes([]*Node{fresh})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": fresh})
}

func (srv *Server) resyncSubsForNode(nodeID int64) {
	subs, err := srv.store.ListSubs()
	if err != nil {
		return
	}
	for _, sub := range subs {
		nodes, err := srv.store.NodesForSubscription(sub)
		if err != nil {
			continue
		}
		for _, n := range nodes {
			if n.ID == nodeID {
				srv.ensureSubClients(sub)
				break
			}
		}
	}
}

func (srv *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	// remove panel clients bound to this node first
	bindings, err := srv.store.AllSubClients()
	if err == nil {
		for _, b := range bindings {
			if b.NodeID != id {
				continue
			}
			if api, _, err := srv.panelAPI(b.PanelID); err == nil {
				_ = api.DelClient(b.InboundID, b.Email, b.UUID)
			}
		}
	}
	_ = srv.store.DeleteSubClientsByNode(id)
	if err := srv.store.DeleteNode(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleParseNodeLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Link string `json:"link"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	spec, err := ParseVLESSLink(req.Link)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "spec": spec})
}

func (srv *Server) handleRefreshNode(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	node, err := srv.store.GetNode(id)
	if err != nil || node == nil {
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	if node.Kind == "remote" {
		if err := srv.refreshRemoteNode(node); err != nil {
			fresh, _ := srv.store.GetNode(id)
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "node": fresh})
			return
		}
		fresh, _ := srv.store.GetNode(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": fresh})
		return
	}
	if node.Kind != "panel" {
		writeErr(w, http.StatusBadRequest, "仅面板/远程订阅节点可刷新")
		return
	}
	api, _, err := srv.panelAPI(node.PanelID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	inbound, err := api.GetInbound(node.InboundID)
	if err != nil {
		srv.store.SetPanelStatus(node.PanelID, false, err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	srv.store.SetPanelStatus(node.PanelID, true, "")
	srv.saveSnapshot(node, inbound)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- subscriptions ----

type subRequest struct {
	Name           string  `json:"name"`
	ExpiryAt       int64   `json:"expiryAt"`
	TrafficLimitGB float64 `json:"trafficLimitGB"`
	IPLimit        int     `json:"ipLimit"`
	Enabled        bool    `json:"enabled"`
	Remark         string  `json:"remark"`
	NameTemplate   string  `json:"nameTemplate"`
	NodeIDs        []int64 `json:"nodeIds"`
	GroupIDs       []int64 `json:"groupIds"`
}

func (srv *Server) subView(sub *Subscription, r *http.Request) map[string]any {
	base := srv.publicBase(r)
	hasPanel := false
	hasRelay := false
	remoteInfos := []map[string]any{}
	expandedCount := 0
	if nodes, err := srv.store.NodesForSubscription(sub); err == nil {
		for _, n := range nodes {
			if n.RelayEnabled && n.Kind != "panel" {
				hasRelay = true
			}
			switch n.Kind {
			case "panel":
				hasPanel = true
				expandedCount++
			case "remote":
				expandedCount += n.RemoteNodeCount
				if n.RemoteInfo != nil {
					remoteInfos = append(remoteInfos, map[string]any{
						"name": n.Name, "used": n.RemoteInfo.Upload + n.RemoteInfo.Download,
						"total": n.RemoteInfo.Total, "expire": n.RemoteInfo.Expire,
					})
				}
			default:
				if n.Kind == "static" {
					expandedCount += len(splitVLESSLinks(n.StaticLink))
				} else {
					expandedCount++
				}
			}
		}
	}
	return map[string]any{
		"id": sub.ID, "code": sub.Code, "name": sub.Name, "token": sub.Token,
		"expiryAt": sub.ExpiryAt, "trafficLimitBytes": sub.TrafficLimitBytes,
		"ipLimit": sub.IPLimit, "enabled": sub.Enabled, "state": sub.State,
		"remark": sub.Remark, "nameTemplate": sub.NameTemplate,
		"trafficUp": sub.TrafficUp, "trafficDown": sub.TrafficDown,
		"hasPanelNodes": hasPanel, "hasRelayNodes": hasRelay, "remoteInfos": remoteInfos,
		"lastFetchAt": sub.LastFetchAt, "nodeIds": sub.NodeIDs, "groupIds": sub.GroupIDs,
		"nodeCount": expandedCount, "createdAt": sub.CreatedAt, "updatedAt": sub.UpdatedAt,
		"subUrl": base + "/sub/" + sub.Token,
	}
}

func (srv *Server) publicBase(r *http.Request) string {
	if v, ok, _ := srv.store.GetKV("public_base_url"); ok && strings.TrimSpace(v) != "" {
		return strings.TrimRight(strings.TrimSpace(v), "/")
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (srv *Server) handleListSubs(w http.ResponseWriter, r *http.Request) {
	subs, err := srv.store.ListSubs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []map[string]any{}
	for _, sub := range subs {
		out = append(out, srv.subView(sub, r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subs": out})
}

func (srv *Server) handleSaveSub(w http.ResponseWriter, r *http.Request) {
	var req subRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "订阅名不能为空")
		return
	}
	id := pathID(r)
	sub := &Subscription{ID: id}
	if id > 0 {
		existing, err := srv.store.GetSub(id)
		if err != nil || existing == nil {
			writeErr(w, http.StatusNotFound, "订阅不存在")
			return
		}
		sub = existing
	} else {
		sub.Code = randomCode(8)
		sub.Token = randomToken()
	}
	sub.Name = strings.TrimSpace(req.Name)
	sub.ExpiryAt = req.ExpiryAt
	sub.TrafficLimitBytes = int64(req.TrafficLimitGB * 1024 * 1024 * 1024)
	if req.TrafficLimitGB <= 0 {
		sub.TrafficLimitBytes = 0
	}
	sub.IPLimit = req.IPLimit
	sub.Enabled = req.Enabled
	sub.Remark = req.Remark
	sub.NameTemplate = strings.TrimSpace(req.NameTemplate)
	sub.NodeIDs = req.NodeIDs
	sub.GroupIDs = req.GroupIDs
	// derive state
	if !sub.Enabled {
		sub.State = "disabled"
	} else if subExpired(sub, nowUnix()) {
		sub.State = "expired"
	} else {
		sub.State = "active"
	}
	if err := srv.store.SaveSub(sub); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go srv.ensureSubClients(sub)
	go srv.relayEng().reconcile()
	fresh, _ := srv.store.GetSub(sub.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": srv.subView(fresh, r)})
}

func (srv *Server) handleDeleteSub(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	srv.deleteSubClients(sub)
	if err := srv.store.DeleteSub(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleRenewSub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Days int `json:"days"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Days <= 0 {
		writeErr(w, http.StatusBadRequest, "续期天数无效")
		return
	}
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	now := nowUnix()
	base := sub.ExpiryAt
	if base < now {
		base = now
	}
	sub.ExpiryAt = base + int64(req.Days)*86400
	sub.Enabled = true
	sub.State = "active"
	if err := srv.store.UpdateSubExpiry(id, sub.ExpiryAt); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = srv.store.UpdateSubState(id, "active", true)
	go srv.ensureSubClients(sub)
	go srv.relayEng().reconcile()
	fresh, _ := srv.store.GetSub(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": srv.subView(fresh, r)})
}

func (srv *Server) handleDisableSub(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	sub.Enabled = false
	sub.State = "disabled"
	_ = srv.store.UpdateSubState(id, "disabled", false)
	go srv.setSubClientsEnabled(sub, false)
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleEnableSub(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	sub.Enabled = true
	if subExpired(sub, nowUnix()) {
		sub.State = "expired"
	} else {
		sub.State = "active"
	}
	_ = srv.store.UpdateSubState(id, sub.State, true)
	go srv.ensureSubClients(sub)
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleResetSubToken(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	sub.Token = randomToken()
	if err := srv.store.UpdateSubToken(id, sub.Token); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": srv.subView(sub, r)})
}

func (srv *Server) handleResetSubTraffic(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	srv.resetSubTraffic(sub)
	go srv.ensureSubClients(sub)
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleSyncSub(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	srv.ensureSubClients(sub)
	srv.syncTraffic()
	srv.relayEng().tick()
	fresh, _ := srv.store.GetSub(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": srv.subView(fresh, r)})
}

func (srv *Server) handleSubQR(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	png, err := qrcode.Encode(srv.publicBase(r)+"/sub/"+sub.Token, qrcode.Medium, 320)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成二维码失败")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (srv *Server) handleSubPreview(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	sub, err := srv.store.GetSub(id)
	if err != nil || sub == nil {
		writeErr(w, http.StatusNotFound, "订阅不存在")
		return
	}
	specs, links, err := srv.buildSubSpecs(sub)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	clash := RenderClash(specs)
	singbox, _ := RenderSingBox(specs)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "links": links, "clash": clash, "singbox": singbox,
		"base64": RenderBase64(links),
	})
}

// ---- dashboard / logs / settings ----

func (srv *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	stats, err := srv.store.Dashboard(nowUnix())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	subs, err := srv.store.ListSubs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	subViews := []map[string]any{}
	for _, sub := range subs {
		subViews = append(subViews, srv.subView(sub, r))
	}
	logs, _ := srv.store.ListFetchLogs(0, 20)
	if logs == nil {
		logs = []*FetchLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "stats": stats, "subs": subViews, "recentLogs": logs,
	})
}

func (srv *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	subID, _ := strconv.ParseInt(r.URL.Query().Get("subId"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := srv.store.ListFetchLogs(subID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []*FetchLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": logs})
}

func (srv *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	title, _, _ := srv.store.GetKV("site_title")
	base, _, _ := srv.store.GetKV("public_base_url")
	globalTpl, _, _ := srv.store.GetKV("global_name_template")
	infoKeywords, _, _ := srv.store.GetKV("remote_info_keywords")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "siteTitle": title, "publicBaseUrl": base,
		"effectiveBaseUrl":    srv.publicBase(r),
		"globalNameTemplate":  globalTpl,
		"defaultNameTemplate": defaultNameTemplate,
		"infoFilterEnabled":   srv.infoFilterEnabled(),
		"infoKeywords":        infoKeywords,
		"defaultInfoKeywords": strings.Join(defaultInfoKeywords, "，"),
		"relay":               srv.relayEng().status(),
	})
}

func (srv *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SiteTitle          string  `json:"siteTitle"`
		PublicBaseURL      string  `json:"publicBaseUrl"`
		GlobalNameTemplate string  `json:"globalNameTemplate"`
		InfoFilterEnabled  *bool   `json:"infoFilterEnabled"`
		InfoKeywords       string  `json:"infoKeywords"`
		RelayHost          *string `json:"relayHost"`
		RelayPath          *string `json:"relayPath"`
		RelayPort          *int    `json:"relayPort"`
		RelayAPIPort       *int    `json:"relayApiPort"`
		RelayXrayPath      *string `json:"relayXrayPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	_ = srv.store.SetKV("site_title", strings.TrimSpace(req.SiteTitle))
	_ = srv.store.SetKV("public_base_url", strings.TrimRight(strings.TrimSpace(req.PublicBaseURL), "/"))
	_ = srv.store.SetKV("global_name_template", strings.TrimSpace(req.GlobalNameTemplate))
	if req.InfoFilterEnabled != nil {
		if *req.InfoFilterEnabled {
			_ = srv.store.SetKV("remote_info_filter_enabled", "1")
		} else {
			_ = srv.store.SetKV("remote_info_filter_enabled", "0")
		}
	}
	_ = srv.store.SetKV("remote_info_keywords", strings.TrimSpace(req.InfoKeywords))
	if req.RelayHost != nil {
		_ = srv.store.SetKV("relay_host", strings.TrimSpace(*req.RelayHost))
	}
	if req.RelayPath != nil {
		p := strings.TrimSpace(*req.RelayPath)
		if p != "" && !strings.HasPrefix(p, "/") {
			writeErr(w, http.StatusBadRequest, "中转路径必须以 / 开头")
			return
		}
		_ = srv.store.SetKV("relay_path", p)
	}
	if req.RelayPort != nil || req.RelayAPIPort != nil {
		cur := srv.relaySettings()
		port, apiPort := cur.Port, cur.APIPort
		if req.RelayPort != nil {
			port = *req.RelayPort
		}
		if req.RelayAPIPort != nil {
			apiPort = *req.RelayAPIPort
		}
		if port <= 0 || port > 65535 || apiPort <= 0 || apiPort > 65535 || port == apiPort {
			writeErr(w, http.StatusBadRequest, "中转端口无效（需 1-65535 且两个端口不同）")
			return
		}
		_ = srv.store.SetKV("relay_port", strconv.Itoa(port))
		_ = srv.store.SetKV("relay_api_port", strconv.Itoa(apiPort))
	}
	if req.RelayXrayPath != nil {
		_ = srv.store.SetKV("relay_xray_path", strings.TrimSpace(*req.RelayXrayPath))
	}
	go srv.relayEng().reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- public subscription endpoint ----

func detectFormat(r *http.Request) string {
	if f := strings.ToLower(r.URL.Query().Get("format")); f != "" {
		switch f {
		case "base64", "clash", "singbox", "raw":
			return f
		}
	}
	ua := strings.ToLower(r.UserAgent())
	switch {
	case strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo"):
		return "clash"
	case strings.Contains(ua, "sing-box") || strings.Contains(ua, "singbox"):
		return "singbox"
	default:
		return "base64"
	}
}

func (srv *Server) handleSubEndpoint(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	format := detectFormat(r)
	ip := clientIP(r)
	ua := r.UserAgent()
	sub, err := srv.store.GetSubByToken(token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if sub == nil {
		srv.store.AddFetchLog(0, ip, ua, format, "not_found")
		http.Error(w, "subscription not found", http.StatusNotFound)
		return
	}
	now := nowUnix()
	if !sub.Enabled || sub.State == "disabled" {
		srv.store.AddFetchLog(sub.ID, ip, ua, format, "disabled")
		http.Error(w, "subscription disabled", http.StatusForbidden)
		return
	}
	if subExpired(sub, now) {
		srv.store.AddFetchLog(sub.ID, ip, ua, format, "expired")
		http.Error(w, "subscription expired", http.StatusForbidden)
		return
	}
	if sub.IPLimit > 0 {
		ips, err := srv.store.DistinctFetchIPs(sub.ID, now-86400)
		if err == nil {
			if !ips[ip] && len(ips) >= sub.IPLimit {
				srv.store.AddFetchLog(sub.ID, ip, ua, format, "ip_limit")
				http.Error(w, "too many devices", http.StatusForbidden)
				return
			}
		}
	}
	specs, links, err := srv.buildSubSpecs(sub)
	if err != nil {
		srv.store.AddFetchLog(sub.ID, ip, ua, format, "error")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	srv.store.AddFetchLog(sub.ID, ip, ua, format, "ok")
	srv.store.TouchSubFetch(sub.ID)

	expire := sub.ExpiryAt
	total := sub.TrafficLimitBytes
	w.Header().Set("Subscription-Userinfo",
		fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", sub.TrafficUp, sub.TrafficDown, total, expire))
	w.Header().Set("profile-update-interval", "24")
	w.Header().Set("Cache-Control", "no-store")

	switch format {
	case "clash":
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.yaml\"", sanitizeFilename(sub.Name)))
		_, _ = w.Write([]byte(RenderClash(specs)))
	case "singbox":
		body, err := RenderSingBox(specs)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.json\"", sanitizeFilename(sub.Name)))
		_, _ = w.Write([]byte(body))
	case "raw":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(RenderRaw(links)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(RenderBase64(links)))
	}
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteRune(c)
		} else if c > 127 {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	s := b.String()
	if s == "" {
		return "subscription"
	}
	return s
}
