package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
)

func subExpired(sub *Subscription, now int64) bool {
	return sub.ExpiryAt > 0 && sub.ExpiryAt <= now
}

func subClientEmail(sub *Subscription, nodeID int64) string {
	return fmt.Sprintf("sub-%s-%d", sub.Code, nodeID)
}

// desiredClient builds the panel client object for a subscription binding.
func desiredClient(sub *Subscription, binding *SubClient, inbound *XUIInbound, enable bool) *XUIClient {
	expiryMs := int64(0)
	if sub.ExpiryAt > 0 {
		expiryMs = sub.ExpiryAt * 1000
	}
	return &XUIClient{
		ID:         binding.UUID,
		Flow:       DesiredFlow(inbound),
		Email:      binding.Email,
		LimitIP:    0,
		TotalGB:    sub.TrafficLimitBytes,
		ExpiryTime: expiryMs,
		Enable:     enable,
		SubID:      sub.Code,
		Comment:    "submanager:" + sub.Code,
	}
}

// ensureSubClients makes panel clients match the subscription's desired state.
// Best-effort per node; errors are recorded on bindings/panels, never fatal.
func (srv *Server) ensureSubClients(sub *Subscription) {
	nodes, err := srv.store.NodesForSubscription(sub)
	if err != nil {
		log.Printf("订阅 %d 读取节点失败：%v", sub.ID, err)
		return
	}
	enable := sub.Enabled && !subExpired(sub, nowUnix()) && !srv.subOverLimitSub(sub)
	wanted := map[int64]bool{}
	for _, node := range nodes {
		if node.Kind != "panel" {
			continue
		}
		wanted[node.ID] = true
		if err := srv.ensureOneClient(sub, node, enable); err != nil {
			log.Printf("订阅 %d 节点 %d 同步失败：%v", sub.ID, node.ID, err)
		}
	}
	// clean up bindings for nodes no longer selected
	bindings, err := srv.store.ListSubClients(sub.ID)
	if err != nil {
		return
	}
	for _, b := range bindings {
		if wanted[b.NodeID] {
			continue
		}
		if api, _, err := srv.panelAPI(b.PanelID); err == nil {
			if err := api.DelClient(b.InboundID, b.Email, b.UUID); err != nil {
				log.Printf("订阅 %d 删除多余面板客户端 %s 失败：%v", sub.ID, b.Email, err)
			}
		}
		_ = srv.store.DeleteSubClient(b.ID)
	}
}

func (srv *Server) ensureOneClient(sub *Subscription, node *Node, enable bool) error {
	binding, err := srv.store.GetSubClient(sub.ID, node.ID)
	if err != nil {
		return err
	}
	if binding == nil {
		binding = &SubClient{
			SubID:     sub.ID,
			NodeID:    node.ID,
			PanelID:   node.PanelID,
			InboundID: node.InboundID,
			Email:     subClientEmail(sub, node.ID),
			UUID:      uuid.NewString(),
			Enabled:   enable,
		}
		if err := srv.store.SaveSubClient(binding); err != nil {
			return err
		}
	} else if binding.PanelID != node.PanelID || binding.InboundID != node.InboundID {
		binding.PanelID = node.PanelID
		binding.InboundID = node.InboundID
		binding.Email = subClientEmail(sub, node.ID)
	}
	api, _, err := srv.panelAPI(node.PanelID)
	if err != nil {
		binding.LastError = err.Error()
		_ = srv.store.SaveSubClient(binding)
		return err
	}
	inbound, err := api.GetInbound(node.InboundID)
	if err != nil {
		srv.store.SetPanelStatus(node.PanelID, false, err.Error())
		binding.LastError = err.Error()
		_ = srv.store.SaveSubClient(binding)
		return err
	}
	srv.store.SetPanelStatus(node.PanelID, true, "")
	srv.saveSnapshot(node, inbound)

	existing := inbound.FindClient(binding.Email, binding.UUID)
	desired := desiredClient(sub, binding, inbound, enable)
	if existing != nil {
		// adopt panel-side uuid (never touch clients we did not create:
		// FindClient matches our stored email/uuid only)
		desired.ID = existing.ID
		desired.TgID = existing.TgID
		desired.Reset = existing.Reset
		binding.UUID = existing.ID
		if err := api.UpdateClient(node.InboundID, desired); err != nil {
			srv.store.SetPanelStatus(node.PanelID, false, err.Error())
			binding.LastError = err.Error()
			_ = srv.store.SaveSubClient(binding)
			return err
		}
	} else {
		if err := api.AddClient(node.InboundID, desired); err != nil {
			srv.store.SetPanelStatus(node.PanelID, false, err.Error())
			binding.LastError = err.Error()
			_ = srv.store.SaveSubClient(binding)
			return err
		}
	}
	binding.Enabled = enable
	binding.LastError = ""
	binding.LastSyncAt = nowUnix()
	return srv.store.SaveSubClient(binding)
}

func (srv *Server) saveSnapshot(node *Node, inbound *XUIInbound) {
	data, err := json.Marshal(inbound)
	if err != nil {
		return
	}
	node.InboundSnapshot = string(data)
	_ = srv.store.SetNodeSnapshot(node.ID, string(data))
}

// setSubClientsEnabled flips enable=false/true on all panel clients of a subscription.
func (srv *Server) setSubClientsEnabled(sub *Subscription, enable bool) {
	bindings, err := srv.store.ListSubClients(sub.ID)
	if err != nil {
		return
	}
	for _, b := range bindings {
		api, _, err := srv.panelAPI(b.PanelID)
		if err != nil {
			b.LastError = err.Error()
			_ = srv.store.SaveSubClient(b)
			continue
		}
		inbound, err := api.GetInbound(b.InboundID)
		if err != nil {
			srv.store.SetPanelStatus(b.PanelID, false, err.Error())
			b.LastError = err.Error()
			_ = srv.store.SaveSubClient(b)
			continue
		}
		existing := inbound.FindClient(b.Email, b.UUID)
		if existing == nil {
			continue // already gone on panel side
		}
		desired := desiredClient(sub, b, inbound, enable)
		desired.ID = existing.ID
		desired.TgID = existing.TgID
		desired.Reset = existing.Reset
		if err := api.UpdateClient(b.InboundID, desired); err != nil {
			srv.store.SetPanelStatus(b.PanelID, false, err.Error())
			b.LastError = err.Error()
			_ = srv.store.SaveSubClient(b)
			continue
		}
		b.Enabled = enable
		b.LastError = ""
		b.LastSyncAt = nowUnix()
		_ = srv.store.SaveSubClient(b)
	}
}

// deleteSubClients removes panel clients for a subscription (subscription deletion).
func (srv *Server) deleteSubClients(sub *Subscription) {
	bindings, err := srv.store.ListSubClients(sub.ID)
	if err != nil {
		return
	}
	for _, b := range bindings {
		api, _, err := srv.panelAPI(b.PanelID)
		if err != nil {
			log.Printf("删除订阅 %d 客户端 %s：面板不可用：%v", sub.ID, b.Email, err)
			continue
		}
		if err := api.DelClient(b.InboundID, b.Email, b.UUID); err != nil {
			log.Printf("删除订阅 %d 客户端 %s 失败：%v", sub.ID, b.Email, err)
		}
	}
}

// resetSubTraffic resets panel-side counters and local totals.
func (srv *Server) resetSubTraffic(sub *Subscription) {
	bindings, err := srv.store.ListSubClients(sub.ID)
	if err != nil {
		return
	}
	for _, b := range bindings {
		api, _, err := srv.panelAPI(b.PanelID)
		if err != nil {
			continue
		}
		if err := api.ResetClientTraffic(b.InboundID, b.Email); err != nil {
			log.Printf("重置订阅 %d 客户端 %s 流量失败：%v", sub.ID, b.Email, err)
			continue
		}
		b.Up = 0
		b.Down = 0
		b.LastSyncAt = nowUnix()
		_ = srv.store.SaveSubClient(b)
	}
	srv.relayEng().resetRelayTraffic(sub)
	srv.recomputeSubTraffic(sub.ID)
}

// syncTraffic pulls per-client counters from panels into local stats.
func (srv *Server) syncTraffic() {
	bindings, err := srv.store.AllSubClients()
	if err != nil {
		log.Printf("同步流量：读取绑定失败：%v", err)
		return
	}
	for _, b := range bindings {
		api, _, err := srv.panelAPI(b.PanelID)
		if err != nil {
			continue
		}
		t, err := api.GetClientTraffics(b.Email)
		if err != nil {
			srv.store.SetPanelStatus(b.PanelID, false, err.Error())
			b.LastError = err.Error()
			_ = srv.store.SaveSubClient(b)
			continue
		}
		srv.store.SetPanelStatus(b.PanelID, true, "")
		b.Up = t.Up
		b.Down = t.Down
		b.LastSyncAt = nowUnix()
		b.LastError = ""
		_ = srv.store.SaveSubClient(b)
	}
	// recompute totals from panel bindings + relay clients
	subs, _ := srv.store.ListSubs()
	for _, sub := range subs {
		srv.recomputeSubTraffic(sub.ID)
	}
}

// subTrafficTotals returns the combined panel+relay up/down for a subscription.
func (srv *Server) subTrafficTotals(subID int64) (up, down int64) {
	pu, pd, _ := srv.store.PanelTrafficBySub(subID)
	ru, rd, _ := srv.store.RelayTrafficBySub(subID)
	return pu + ru, pd + rd
}

// recomputeSubTraffic writes panel+relay totals into the subscription row.
func (srv *Server) recomputeSubTraffic(subID int64) {
	up, down := srv.subTrafficTotals(subID)
	_ = srv.store.UpdateSubTraffic(subID, up, down)
}

// subOverLimitSub reports whether a subscription has reached its traffic cap
// (panel + relay combined).
func (srv *Server) subOverLimitSub(sub *Subscription) bool {
	if sub.TrafficLimitBytes <= 0 {
		return false
	}
	up, down := srv.subTrafficTotals(sub.ID)
	return up+down >= sub.TrafficLimitBytes
}

// sweepOverLimit disables panel clients for subscriptions that hit their
// traffic cap; relay clients are disabled by the relay reconcile.
func (srv *Server) sweepOverLimit() {
	subs, err := srv.store.ListSubs()
	if err != nil {
		return
	}
	for _, sub := range subs {
		if !sub.Enabled || sub.State != "active" || !srv.subOverLimitSub(sub) {
			continue
		}
		bindings, _ := srv.store.ListSubClients(sub.ID)
		anyEnabled := false
		for _, b := range bindings {
			if b.Enabled {
				anyEnabled = true
				break
			}
		}
		if anyEnabled {
			log.Printf("订阅 %d（%s）流量超限，禁用面板客户端", sub.ID, sub.Name)
			srv.setSubClientsEnabled(sub, false)
		}
	}
}

// refreshSnapshots updates inbound snapshots for all panel nodes.
func (srv *Server) refreshSnapshots() {
	nodes, err := srv.store.ListNodes()
	if err != nil {
		return
	}
	for _, node := range nodes {
		if node.Kind != "panel" {
			continue
		}
		api, _, err := srv.panelAPI(node.PanelID)
		if err != nil {
			continue
		}
		inbound, err := api.GetInbound(node.InboundID)
		if err != nil {
			srv.store.SetPanelStatus(node.PanelID, false, err.Error())
			continue
		}
		srv.store.SetPanelStatus(node.PanelID, true, "")
		srv.saveSnapshot(node, inbound)
	}
}

// expireSweep disables panel clients of subscriptions that just expired.
func (srv *Server) expireSweep() {
	subs, err := srv.store.ExpiredEnabledSubs(nowUnix())
	if err != nil {
		log.Printf("到期检查失败：%v", err)
		return
	}
	for _, sub := range subs {
		log.Printf("订阅 %d（%s）已到期，禁用面板客户端", sub.ID, sub.Name)
		srv.setSubClientsEnabled(sub, false)
		_ = srv.store.UpdateSubState(sub.ID, "expired", sub.Enabled)
	}
	srv.relayEng().reconcile()
}

func (srv *Server) runEngine() {
	go srv.warmAllGeo()
	time.Sleep(3 * time.Second)
	srv.expireSweep()
	srv.refreshSnapshots()
	srv.syncTraffic()
	srv.refreshDueRemoteNodes()
	go srv.relayEng().start()
	expiry := time.NewTicker(60 * time.Second)
	traffic := time.NewTicker(10 * time.Minute)
	defer expiry.Stop()
	defer traffic.Stop()
	for {
		select {
		case <-expiry.C:
			srv.expireSweep()
			srv.relayEng().tick()
			srv.refreshDueRemoteNodes()
		case <-traffic.C:
			srv.refreshSnapshots()
			srv.syncTraffic()
		}
	}
}

// ---- subscription content building ----

// uniqueSpecName returns name, or name-2/name-3... when already taken in this subscription.
func uniqueSpecName(seen map[string]int, name string) string {
	if _, ok := seen[name]; !ok {
		seen[name] = 1
		return name
	}
	for i := seen[name] + 1; ; i++ {
		candidate := fmt.Sprintf("%s-%d", name, i)
		if _, taken := seen[candidate]; !taken {
			seen[name] = i
			seen[candidate] = 1
			return candidate
		}
	}
}

// buildSubSpecs returns specs and share links for a subscription's current nodes.
// Display names are rendered from the effective name template (subscription >
// node > global > built-in default) with geo attribution, then deduplicated.
func (srv *Server) buildSubSpecs(sub *Subscription) ([]*NodeSpec, []string, error) {
	nodes, err := srv.store.NodesForSubscription(sub)
	if err != nil {
		return nil, nil, err
	}
	global := srv.globalNameTemplate()
	specs := []*NodeSpec{}
	links := []string{}
	seenNames := map[string]int{}
	for _, node := range nodes {
		switch node.Kind {
		case "static", "remote":
			ups := srv.nodeUpstreamSpecs(node)
			if len(ups) == 0 {
				log.Printf("节点 %d（%s）无可用上游节点，跳过", node.ID, node.Name)
				continue
			}
			relayOn := false
			var relaySt relaySettings
			if node.RelayEnabled {
				if ok, reason := srv.relayEng().available(); ok {
					relayOn = true
					relaySt = srv.relaySettings()
				} else {
					log.Printf("节点 %d（%s）中转不可用，回退直连输出：%s", node.ID, node.Name, reason)
				}
			}
			for _, us := range ups {
				// the display name is rendered from the upstream spec (geo of
				// the real upstream), even when the emitted spec is the relay one
				name := uniqueSpecName(seenNames, srv.renderSpecName(sub, node, global, us.spec, us.origName, us.index))
				if relayOn {
					rc, err := srv.relayEng().ensureClientForSpec(sub, node, us.spec)
					if err == nil && rc != nil {
						rs := relaySpecFor(us.spec, rc, relaySt)
						rs.Name = name
						specs = append(specs, rs)
						links = append(links, rs.BuildLink())
						continue
					}
					log.Printf("节点 %d 中转客户端准备失败，回退直连：%v", node.ID, err)
				}
				spec := us.spec
				spec.Name = name
				specs = append(specs, spec)
				if node.Kind == "static" && name == us.origName {
					links = append(links, us.link)
				} else {
					links = append(links, spec.BuildLink())
				}
			}
		case "panel":
			spec, err := srv.panelNodeSpec(sub, node, node.Name)
			if err != nil {
				log.Printf("节点 %d 生成链接失败：%v", node.ID, err)
				continue
			}
			spec.Name = uniqueSpecName(seenNames, srv.renderSpecName(sub, node, global, spec, node.Name, 1))
			specs = append(specs, spec)
			links = append(links, spec.BuildLink())
		}
	}
	return specs, links, nil
}

func (srv *Server) panelNodeSpec(sub *Subscription, node *Node, name string) (*NodeSpec, error) {
	binding, err := srv.store.GetSubClient(sub.ID, node.ID)
	if err != nil {
		return nil, err
	}
	if binding == nil {
		// create binding + panel client lazily
		if err := srv.ensureOneClient(sub, node, sub.Enabled && !subExpired(sub, nowUnix())); err != nil {
			// panel may be down; still create a local binding so links can be
			// generated from the snapshot once available
			binding, _ = srv.store.GetSubClient(sub.ID, node.ID)
			if binding == nil {
				return nil, err
			}
		} else {
			binding, _ = srv.store.GetSubClient(sub.ID, node.ID)
		}
	}
	inbound, err := srv.inboundForNode(node)
	if err != nil {
		return nil, err
	}
	panel, err := srv.store.GetPanel(node.PanelID)
	if err != nil || panel == nil {
		return nil, fmt.Errorf("面板不存在")
	}
	client := &XUIClient{ID: binding.UUID, Email: binding.Email, Flow: DesiredFlow(inbound)}
	if existing := inbound.FindClient(binding.Email, binding.UUID); existing != nil {
		client = existing
	}
	nodeAddress := ""
	if inbound.NodeID > 0 {
		if api, _, err := srv.panelAPI(node.PanelID); err == nil {
			if nodes, err := api.ListNodes(); err == nil {
				for _, n := range nodes {
					if n.ID == inbound.NodeID && n.Address != "" {
						nodeAddress = n.Address
						break
					}
				}
			}
		}
	}
	return SpecFromInbound(inbound, client, PanelHost(panel.BaseURL), node.HostOverride, nodeAddress, name)
}

// inboundForNode prefers a live fetch, falling back to the stored snapshot.
func (srv *Server) inboundForNode(node *Node) (*XUIInbound, error) {
	if api, _, err := srv.panelAPI(node.PanelID); err == nil {
		if inbound, err := api.GetInbound(node.InboundID); err == nil {
			srv.store.SetPanelStatus(node.PanelID, true, "")
			srv.saveSnapshot(node, inbound)
			return inbound, nil
		} else {
			srv.store.SetPanelStatus(node.PanelID, false, err.Error())
		}
	}
	if node.InboundSnapshot != "" {
		var inbound XUIInbound
		if err := json.Unmarshal([]byte(node.InboundSnapshot), &inbound); err == nil {
			return &inbound, nil
		}
	}
	return nil, fmt.Errorf("面板不可达且无入站快照")
}
