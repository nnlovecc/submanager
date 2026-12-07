package main

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func OpenStore(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS kv (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS panels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			base_url TEXT NOT NULL,
			auth_mode TEXT NOT NULL DEFAULT 'token',
			token_enc TEXT NOT NULL DEFAULT '',
			username TEXT NOT NULL DEFAULT '',
			password_enc TEXT NOT NULL DEFAULT '',
			insecure INTEGER NOT NULL DEFAULT 0,
			last_ok_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS node_groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL,
			name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			panel_id INTEGER NOT NULL DEFAULT 0,
			inbound_id INTEGER NOT NULL DEFAULT 0,
			host_override TEXT NOT NULL DEFAULT '',
			name_template TEXT NOT NULL DEFAULT '',
			static_link TEXT NOT NULL DEFAULT '',
			inbound_snapshot TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS node_group_members (
			node_id INTEGER NOT NULL,
			group_id INTEGER NOT NULL,
			PRIMARY KEY (node_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			code TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			token TEXT NOT NULL UNIQUE,
			expiry_at INTEGER NOT NULL DEFAULT 0,
			traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			ip_limit INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			state TEXT NOT NULL DEFAULT 'active',
			remark TEXT NOT NULL DEFAULT '',
			traffic_up INTEGER NOT NULL DEFAULT 0,
			traffic_down INTEGER NOT NULL DEFAULT 0,
			last_fetch_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sub_nodes (
			sub_id INTEGER NOT NULL,
			node_id INTEGER NOT NULL,
			PRIMARY KEY (sub_id, node_id)
		)`,
		`CREATE TABLE IF NOT EXISTS sub_groups (
			sub_id INTEGER NOT NULL,
			group_id INTEGER NOT NULL,
			PRIMARY KEY (sub_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS sub_clients (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sub_id INTEGER NOT NULL,
			node_id INTEGER NOT NULL,
			panel_id INTEGER NOT NULL,
			inbound_id INTEGER NOT NULL,
			email TEXT NOT NULL,
			uuid TEXT NOT NULL,
			up INTEGER NOT NULL DEFAULT 0,
			down INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			last_sync_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			UNIQUE (sub_id, node_id)
		)`,
		`CREATE TABLE IF NOT EXISTS fetch_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sub_id INTEGER NOT NULL DEFAULT 0,
			ts INTEGER NOT NULL,
			ip TEXT NOT NULL DEFAULT '',
			ua TEXT NOT NULL DEFAULT '',
			format TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS geo_cache (
			host TEXT PRIMARY KEY,
			ip TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			code TEXT NOT NULL DEFAULT '',
			region TEXT NOT NULL DEFAULT '',
			city TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS relay_clients (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sub_id INTEGER NOT NULL,
			node_id INTEGER NOT NULL,
			spec_key TEXT NOT NULL,
			uuid TEXT NOT NULL,
			email TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			up INTEGER NOT NULL DEFAULT 0,
			down INTEGER NOT NULL DEFAULT 0,
			last_raw_up INTEGER NOT NULL DEFAULT 0,
			last_raw_down INTEGER NOT NULL DEFAULT 0,
			spec_json TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE (sub_id, node_id, spec_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_fetch_logs_sub_ts ON fetch_logs (sub_id, ts)`,
		`CREATE INDEX IF NOT EXISTS idx_sub_clients_sub ON sub_clients (sub_id)`,
		`CREATE INDEX IF NOT EXISTS idx_relay_clients_sub ON relay_clients (sub_id)`,
		`CREATE INDEX IF NOT EXISTS idx_relay_clients_node ON relay_clients (node_id)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("建表失败：%w", err)
		}
	}
	// incremental columns for existing databases
	for _, col := range []struct{ table, name, ddl string }{
		{"nodes", "remote_url_enc", `ALTER TABLE nodes ADD COLUMN remote_url_enc TEXT NOT NULL DEFAULT ''`},
		{"nodes", "remote_snapshot", `ALTER TABLE nodes ADD COLUMN remote_snapshot TEXT NOT NULL DEFAULT ''`},
		{"nodes", "remote_updated_at", `ALTER TABLE nodes ADD COLUMN remote_updated_at INTEGER NOT NULL DEFAULT 0`},
		{"nodes", "remote_error", `ALTER TABLE nodes ADD COLUMN remote_error TEXT NOT NULL DEFAULT ''`},
		{"nodes", "remote_userinfo", `ALTER TABLE nodes ADD COLUMN remote_userinfo TEXT NOT NULL DEFAULT ''`},
		{"nodes", "remote_node_count", `ALTER TABLE nodes ADD COLUMN remote_node_count INTEGER NOT NULL DEFAULT 0`},
		{"nodes", "remote_skipped", `ALTER TABLE nodes ADD COLUMN remote_skipped INTEGER NOT NULL DEFAULT 0`},
		{"subscriptions", "name_template", `ALTER TABLE subscriptions ADD COLUMN name_template TEXT NOT NULL DEFAULT ''`},
		{"nodes", "relay_enabled", `ALTER TABLE nodes ADD COLUMN relay_enabled INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := s.addColumnIfMissing(col.table, col.name, col.ddl); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) addColumnIfMissing(table, column, ddl string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(ddl)
	return err
}

func nowUnix() int64 { return time.Now().Unix() }

// ---- kv ----

func (s *Store) GetKV(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM kv WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (s *Store) SetKV(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ---- sessions ----

func (s *Store) CreateSession(tokenHash string, ttl time.Duration) error {
	_, err := s.db.Exec(`INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)`,
		tokenHash, time.Now().Add(ttl).Unix())
	return err
}

func (s *Store) SessionValid(tokenHash string) bool {
	var exp int64
	err := s.db.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash = ?`, tokenHash).Scan(&exp)
	if err != nil {
		return false
	}
	return time.Now().Unix() < exp
}

func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteAllSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions`)
	return err
}

// ---- models ----

type Panel struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	BaseURL     string `json:"baseUrl"`
	AuthMode    string `json:"authMode"` // token | password
	TokenEnc    string `json:"-"`
	Username    string `json:"username"`
	PasswordEnc string `json:"-"`
	HasToken    bool   `json:"hasToken"`
	HasPassword bool   `json:"hasPassword"`
	Insecure    bool   `json:"insecure"`
	LastOkAt    int64  `json:"lastOkAt"`
	LastError   string `json:"lastError"`
	CreatedAt   int64  `json:"createdAt"`
	UpdatedAt   int64  `json:"updatedAt"`
}

type Group struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	NodeCount int    `json:"nodeCount"`
	CreatedAt int64  `json:"createdAt"`
}

type Node struct {
	ID              int64   `json:"id"`
	Kind            string  `json:"kind"` // panel | static | remote
	Name            string  `json:"name"`
	Enabled         bool    `json:"enabled"`
	PanelID         int64   `json:"panelId"`
	InboundID       int64   `json:"inboundId"`
	HostOverride    string  `json:"hostOverride"`
	NameTemplate    string  `json:"nameTemplate"`
	StaticLink      string  `json:"staticLink,omitempty"`
	InboundSnapshot string  `json:"-"`
	GroupIDs        []int64 `json:"groupIds"`
	CreatedAt       int64   `json:"createdAt"`
	UpdatedAt       int64   `json:"updatedAt"`

	// remote subscription nodes (kind=remote)
	RemoteURLEnc    string          `json:"-"`
	RemoteSnapshot  string          `json:"-"`
	RemoteUserinfo  string          `json:"-"`
	RemoteURLMask   string          `json:"remoteUrlMask,omitempty"`
	RemoteUpdatedAt int64           `json:"remoteUpdatedAt"`
	RemoteError     string          `json:"remoteError"`
	RemoteNodeCount int             `json:"remoteNodeCount"`
	RemoteSkipped   int             `json:"remoteSkipped"`
	RemoteInfo      *RemoteUserinfo `json:"remoteUserinfo,omitempty"`

	// relay （中转托管）: static/remote nodes may route through the local xray
	RelayEnabled bool   `json:"relayEnabled"`
	RelayClients int    `json:"relayClients"`
	RelayError   string `json:"relayError,omitempty"`
}

type Subscription struct {
	ID                int64   `json:"id"`
	Code              string  `json:"code"`
	Name              string  `json:"name"`
	Token             string  `json:"token"`
	ExpiryAt          int64   `json:"expiryAt"` // unix seconds, 0 = never
	TrafficLimitBytes int64   `json:"trafficLimitBytes"`
	IPLimit           int     `json:"ipLimit"`
	Enabled           bool    `json:"enabled"`
	State             string  `json:"state"` // active | expired | disabled
	Remark            string  `json:"remark"`
	NameTemplate      string  `json:"nameTemplate"`
	TrafficUp         int64   `json:"trafficUp"`
	TrafficDown       int64   `json:"trafficDown"`
	LastFetchAt       int64   `json:"lastFetchAt"`
	NodeIDs           []int64 `json:"nodeIds"`
	GroupIDs          []int64 `json:"groupIds"`
	NodeCount         int     `json:"nodeCount"`
	CreatedAt         int64   `json:"createdAt"`
	UpdatedAt         int64   `json:"updatedAt"`
}

type SubClient struct {
	ID         int64  `json:"id"`
	SubID      int64  `json:"subId"`
	NodeID     int64  `json:"nodeId"`
	PanelID    int64  `json:"panelId"`
	InboundID  int64  `json:"inboundId"`
	Email      string `json:"email"`
	UUID       string `json:"uuid"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Enabled    bool   `json:"enabled"`
	LastSyncAt int64  `json:"lastSyncAt"`
	LastError  string `json:"lastError"`
	CreatedAt  int64  `json:"createdAt"`
}

// RelayClient is one per-(subscription,node,upstream-spec) account on the
// local relay xray inbound. Up/Down are accumulated totals; LastRawUp/Down
// are the last raw xray counters seen (for delta computation across restarts).
type RelayClient struct {
	ID          int64  `json:"id"`
	SubID       int64  `json:"subId"`
	NodeID      int64  `json:"nodeId"`
	SpecKey     string `json:"specKey"`
	UUID        string `json:"uuid"`
	Email       string `json:"email"`
	Enabled     bool   `json:"enabled"`
	Up          int64  `json:"up"`
	Down        int64  `json:"down"`
	LastRawUp   int64  `json:"-"`
	LastRawDown int64  `json:"-"`
	SpecJSON    string `json:"-"`
	LastError   string `json:"lastError"`
	CreatedAt   int64  `json:"createdAt"`
	UpdatedAt   int64  `json:"updatedAt"`
}

type FetchLog struct {
	ID     int64  `json:"id"`
	SubID  int64  `json:"subId"`
	TS     int64  `json:"ts"`
	IP     string `json:"ip"`
	UA     string `json:"ua"`
	Format string `json:"format"`
	Result string `json:"result"`
}

// ---- panels ----

func scanPanel(row interface{ Scan(...any) error }) (*Panel, error) {
	p := &Panel{}
	var insecure int
	err := row.Scan(&p.ID, &p.Name, &p.BaseURL, &p.AuthMode, &p.TokenEnc, &p.Username,
		&p.PasswordEnc, &insecure, &p.LastOkAt, &p.LastError, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	p.Insecure = insecure != 0
	p.HasToken = p.TokenEnc != ""
	p.HasPassword = p.PasswordEnc != ""
	return p, nil
}

const panelCols = `id, name, base_url, auth_mode, token_enc, username, password_enc, insecure, last_ok_at, last_error, created_at, updated_at`

func (s *Store) ListPanels() ([]*Panel, error) {
	rows, err := s.db.Query(`SELECT ` + panelCols + ` FROM panels ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Panel
	for rows.Next() {
		p, err := scanPanel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPanel(id int64) (*Panel, error) {
	p, err := scanPanel(s.db.QueryRow(`SELECT `+panelCols+` FROM panels WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

func (s *Store) SavePanel(p *Panel) error {
	now := nowUnix()
	insecure := 0
	if p.Insecure {
		insecure = 1
	}
	if p.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO panels (name, base_url, auth_mode, token_enc, username, password_enc, insecure, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Name, p.BaseURL, p.AuthMode, p.TokenEnc, p.Username, p.PasswordEnc, insecure, now, now)
		if err != nil {
			return err
		}
		p.ID, _ = res.LastInsertId()
		p.CreatedAt = now
	} else {
		_, err := s.db.Exec(`UPDATE panels SET name=?, base_url=?, auth_mode=?, token_enc=?, username=?, password_enc=?, insecure=?, updated_at=? WHERE id=?`,
			p.Name, p.BaseURL, p.AuthMode, p.TokenEnc, p.Username, p.PasswordEnc, insecure, now, p.ID)
		if err != nil {
			return err
		}
	}
	p.UpdatedAt = now
	p.HasToken = p.TokenEnc != ""
	p.HasPassword = p.PasswordEnc != ""
	return nil
}

func (s *Store) DeletePanel(id int64) error {
	_, err := s.db.Exec(`DELETE FROM panels WHERE id = ?`, id)
	return err
}

func (s *Store) SetPanelStatus(id int64, ok bool, errMsg string) {
	if ok {
		_, _ = s.db.Exec(`UPDATE panels SET last_ok_at=?, last_error='' WHERE id=?`, nowUnix(), id)
	} else {
		_, _ = s.db.Exec(`UPDATE panels SET last_error=? WHERE id=?`, errMsg, id)
	}
}

func (s *Store) CountNodesByPanel(panelID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE panel_id = ?`, panelID).Scan(&n)
	return n, err
}

// ---- groups ----

func (s *Store) ListGroups() ([]*Group, error) {
	rows, err := s.db.Query(`SELECT g.id, g.name, g.created_at, COUNT(m.node_id)
		FROM node_groups g LEFT JOIN node_group_members m ON m.group_id = g.id
		GROUP BY g.id ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g := &Group{}
		if err := rows.Scan(&g.ID, &g.Name, &g.CreatedAt, &g.NodeCount); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) SaveGroup(g *Group) error {
	if g.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO node_groups (name, created_at) VALUES (?, ?)`, g.Name, nowUnix())
		if err != nil {
			return err
		}
		g.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE node_groups SET name=? WHERE id=?`, g.Name, g.ID)
	return err
}

func (s *Store) DeleteGroup(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM node_group_members WHERE group_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM sub_groups WHERE group_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM node_groups WHERE id=?`, id)
	return err
}

// ---- nodes ----

const nodeCols = `id, kind, name, enabled, panel_id, inbound_id, host_override, name_template, static_link, inbound_snapshot, remote_url_enc, remote_snapshot, remote_updated_at, remote_error, remote_userinfo, remote_node_count, remote_skipped, relay_enabled, created_at, updated_at`

func scanNode(row interface{ Scan(...any) error }) (*Node, error) {
	n := &Node{}
	var enabled, relayEnabled int
	err := row.Scan(&n.ID, &n.Kind, &n.Name, &enabled, &n.PanelID, &n.InboundID,
		&n.HostOverride, &n.NameTemplate, &n.StaticLink, &n.InboundSnapshot,
		&n.RemoteURLEnc, &n.RemoteSnapshot, &n.RemoteUpdatedAt, &n.RemoteError,
		&n.RemoteUserinfo, &n.RemoteNodeCount, &n.RemoteSkipped, &relayEnabled, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	n.Enabled = enabled != 0
	n.RelayEnabled = relayEnabled != 0
	fillRemoteMeta(n)
	return n, nil
}

func (s *Store) nodeGroupIDs(nodeID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT group_id FROM node_group_members WHERE node_id=? ORDER BY group_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodes() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT ` + nodeCols + ` FROM nodes ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, n := range out {
		ids, err := s.nodeGroupIDs(n.ID)
		if err != nil {
			return nil, err
		}
		n.GroupIDs = ids
	}
	return out, nil
}

func (s *Store) GetNode(id int64) (*Node, error) {
	n, err := scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ids, err := s.nodeGroupIDs(id)
	if err != nil {
		return nil, err
	}
	n.GroupIDs = ids
	return n, nil
}

func (s *Store) SaveNode(n *Node) error {
	now := nowUnix()
	enabled := 0
	if n.Enabled {
		enabled = 1
	}
	relayEnabled := 0
	if n.RelayEnabled && n.Kind != "panel" {
		relayEnabled = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if n.ID == 0 {
		res, err := tx.Exec(`INSERT INTO nodes (kind, name, enabled, panel_id, inbound_id, host_override, name_template, static_link, inbound_snapshot, remote_url_enc, relay_enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			n.Kind, n.Name, enabled, n.PanelID, n.InboundID, n.HostOverride, n.NameTemplate, n.StaticLink, n.InboundSnapshot, n.RemoteURLEnc, relayEnabled, now, now)
		if err != nil {
			return err
		}
		n.ID, _ = res.LastInsertId()
		n.CreatedAt = now
	} else {
		// remote snapshot/state columns are owned by the refresh path (SetRemoteState),
		// so a plain node edit never clobbers a fresh snapshot.
		_, err := tx.Exec(`UPDATE nodes SET kind=?, name=?, enabled=?, panel_id=?, inbound_id=?, host_override=?, name_template=?, static_link=?, inbound_snapshot=?, remote_url_enc=?, relay_enabled=?, updated_at=? WHERE id=?`,
			n.Kind, n.Name, enabled, n.PanelID, n.InboundID, n.HostOverride, n.NameTemplate, n.StaticLink, n.InboundSnapshot, n.RemoteURLEnc, relayEnabled, now, n.ID)
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM node_group_members WHERE node_id=?`, n.ID); err != nil {
		return err
	}
	for _, gid := range n.GroupIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO node_group_members (node_id, group_id) VALUES (?, ?)`, n.ID, gid); err != nil {
			return err
		}
	}
	n.UpdatedAt = now
	return tx.Commit()
}

func (s *Store) SetNodeSnapshot(nodeID int64, snapshot string) error {
	_, err := s.db.Exec(`UPDATE nodes SET inbound_snapshot=?, updated_at=? WHERE id=?`, snapshot, nowUnix(), nodeID)
	return err
}

// SetRemoteState stores a successful remote fetch: link snapshot + upstream userinfo.
func (s *Store) SetRemoteState(nodeID int64, snapshotJSON, userinfoJSON string, nodeCount, skipped int) error {
	_, err := s.db.Exec(`UPDATE nodes SET remote_snapshot=?, remote_userinfo=?, remote_node_count=?, remote_skipped=?, remote_error='', remote_updated_at=? WHERE id=?`,
		snapshotJSON, userinfoJSON, nodeCount, skipped, nowUnix(), nodeID)
	return err
}

// SetRemoteError records a failed fetch attempt (snapshot is kept) and stamps the attempt time.
func (s *Store) SetRemoteError(nodeID int64, errMsg string) error {
	_, err := s.db.Exec(`UPDATE nodes SET remote_error=?, remote_updated_at=? WHERE id=?`, errMsg, nowUnix(), nodeID)
	return err
}

func (s *Store) DeleteNode(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM node_group_members WHERE node_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM sub_nodes WHERE node_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM relay_clients WHERE node_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM nodes WHERE id=?`, id)
	return err
}

// NodesForSubscription resolves the effective node set: explicit nodes + group members (enabled only).
func (s *Store) NodesForSubscription(sub *Subscription) ([]*Node, error) {
	rows, err := s.db.Query(`SELECT DISTINCT n.`+nodeColsJoined()+` FROM nodes n
		WHERE n.enabled = 1 AND (
			n.id IN (SELECT node_id FROM sub_nodes WHERE sub_id = ?)
			OR n.id IN (SELECT m.node_id FROM node_group_members m JOIN sub_groups sg ON sg.group_id = m.group_id WHERE sg.sub_id = ?)
		) ORDER BY n.id`, sub.ID, sub.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func nodeColsJoined() string {
	return `id, n.kind, n.name, n.enabled, n.panel_id, n.inbound_id, n.host_override, n.name_template, n.static_link, n.inbound_snapshot, n.remote_url_enc, n.remote_snapshot, n.remote_updated_at, n.remote_error, n.remote_userinfo, n.remote_node_count, n.remote_skipped, n.relay_enabled, n.created_at, n.updated_at`
}

// ---- subscriptions ----

const subCols = `id, code, name, token, expiry_at, traffic_limit_bytes, ip_limit, enabled, state, remark, name_template, traffic_up, traffic_down, last_fetch_at, created_at, updated_at`

func scanSub(row interface{ Scan(...any) error }) (*Subscription, error) {
	sub := &Subscription{}
	var enabled int
	err := row.Scan(&sub.ID, &sub.Code, &sub.Name, &sub.Token, &sub.ExpiryAt, &sub.TrafficLimitBytes,
		&sub.IPLimit, &enabled, &sub.State, &sub.Remark, &sub.NameTemplate, &sub.TrafficUp, &sub.TrafficDown,
		&sub.LastFetchAt, &sub.CreatedAt, &sub.UpdatedAt)
	if err != nil {
		return nil, err
	}
	sub.Enabled = enabled != 0
	return sub, nil
}

func (s *Store) subSelections(subID int64) (nodeIDs, groupIDs []int64, err error) {
	nodeIDs = []int64{}
	groupIDs = []int64{}
	rows, err := s.db.Query(`SELECT node_id FROM sub_nodes WHERE sub_id=? ORDER BY node_id`, subID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, nil, err
		}
		nodeIDs = append(nodeIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows, err = s.db.Query(`SELECT group_id FROM sub_groups WHERE sub_id=? ORDER BY group_id`, subID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		groupIDs = append(groupIDs, id)
	}
	return nodeIDs, groupIDs, rows.Err()
}

func (s *Store) fillSub(sub *Subscription) error {
	nodeIDs, groupIDs, err := s.subSelections(sub.ID)
	if err != nil {
		return err
	}
	sub.NodeIDs = nodeIDs
	sub.GroupIDs = groupIDs
	nodes, err := s.NodesForSubscription(sub)
	if err != nil {
		return err
	}
	sub.NodeCount = len(nodes)
	return nil
}

func (s *Store) ListSubs() ([]*Subscription, error) {
	rows, err := s.db.Query(`SELECT ` + subCols + ` FROM subscriptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Subscription
	for rows.Next() {
		sub, err := scanSub(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, sub := range out {
		if err := s.fillSub(sub); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) GetSub(id int64) (*Subscription, error) {
	sub, err := scanSub(s.db.QueryRow(`SELECT `+subCols+` FROM subscriptions WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.fillSub(sub); err != nil {
		return nil, err
	}
	return sub, nil
}

func (s *Store) GetSubByToken(token string) (*Subscription, error) {
	sub, err := scanSub(s.db.QueryRow(`SELECT `+subCols+` FROM subscriptions WHERE token = ?`, token))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.fillSub(sub); err != nil {
		return nil, err
	}
	return sub, nil
}

func (s *Store) SaveSub(sub *Subscription) error {
	now := nowUnix()
	enabled := 0
	if sub.Enabled {
		enabled = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if sub.ID == 0 {
		res, err := tx.Exec(`INSERT INTO subscriptions (code, name, token, expiry_at, traffic_limit_bytes, ip_limit, enabled, state, remark, name_template, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sub.Code, sub.Name, sub.Token, sub.ExpiryAt, sub.TrafficLimitBytes, sub.IPLimit, enabled, sub.State, sub.Remark, sub.NameTemplate, now, now)
		if err != nil {
			return err
		}
		sub.ID, _ = res.LastInsertId()
		sub.CreatedAt = now
	} else {
		_, err := tx.Exec(`UPDATE subscriptions SET name=?, token=?, expiry_at=?, traffic_limit_bytes=?, ip_limit=?, enabled=?, state=?, remark=?, name_template=?, updated_at=? WHERE id=?`,
			sub.Name, sub.Token, sub.ExpiryAt, sub.TrafficLimitBytes, sub.IPLimit, enabled, sub.State, sub.Remark, sub.NameTemplate, now, sub.ID)
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM sub_nodes WHERE sub_id=?`, sub.ID); err != nil {
		return err
	}
	for _, nid := range sub.NodeIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO sub_nodes (sub_id, node_id) VALUES (?, ?)`, sub.ID, nid); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM sub_groups WHERE sub_id=?`, sub.ID); err != nil {
		return err
	}
	for _, gid := range sub.GroupIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO sub_groups (sub_id, group_id) VALUES (?, ?)`, sub.ID, gid); err != nil {
			return err
		}
	}
	sub.UpdatedAt = now
	return tx.Commit()
}

func (s *Store) DeleteSub(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM sub_nodes WHERE sub_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM sub_groups WHERE sub_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM sub_clients WHERE sub_id=?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM relay_clients WHERE sub_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM subscriptions WHERE id=?`, id)
	return err
}

func (s *Store) UpdateSubState(id int64, state string, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE subscriptions SET state=?, enabled=?, updated_at=? WHERE id=?`, state, en, nowUnix(), id)
	return err
}

func (s *Store) UpdateSubExpiry(id int64, expiryAt int64) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET expiry_at=?, updated_at=? WHERE id=?`, expiryAt, nowUnix(), id)
	return err
}

func (s *Store) UpdateSubToken(id int64, token string) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET token=?, updated_at=? WHERE id=?`, token, nowUnix(), id)
	return err
}

func (s *Store) UpdateSubTraffic(id int64, up, down int64) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET traffic_up=?, traffic_down=? WHERE id=?`, up, down, id)
	return err
}

func (s *Store) TouchSubFetch(id int64) {
	_, _ = s.db.Exec(`UPDATE subscriptions SET last_fetch_at=? WHERE id=?`, nowUnix(), id)
}

func (s *Store) ExpiredEnabledSubs(now int64) ([]*Subscription, error) {
	rows, err := s.db.Query(`SELECT `+subCols+` FROM subscriptions
		WHERE enabled = 1 AND state = 'active' AND expiry_at > 0 AND expiry_at <= ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Subscription
	for rows.Next() {
		sub, err := scanSub(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// ---- sub clients (panel bindings) ----

const subClientCols = `id, sub_id, node_id, panel_id, inbound_id, email, uuid, up, down, enabled, last_sync_at, last_error, created_at`

func scanSubClient(row interface{ Scan(...any) error }) (*SubClient, error) {
	c := &SubClient{}
	var enabled int
	err := row.Scan(&c.ID, &c.SubID, &c.NodeID, &c.PanelID, &c.InboundID, &c.Email, &c.UUID,
		&c.Up, &c.Down, &enabled, &c.LastSyncAt, &c.LastError, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.Enabled = enabled != 0
	return c, nil
}

func (s *Store) GetSubClient(subID, nodeID int64) (*SubClient, error) {
	c, err := scanSubClient(s.db.QueryRow(`SELECT `+subClientCols+` FROM sub_clients WHERE sub_id=? AND node_id=?`, subID, nodeID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

func (s *Store) ListSubClients(subID int64) ([]*SubClient, error) {
	rows, err := s.db.Query(`SELECT `+subClientCols+` FROM sub_clients WHERE sub_id=? ORDER BY id`, subID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SubClient
	for rows.Next() {
		c, err := scanSubClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) AllSubClients() ([]*SubClient, error) {
	rows, err := s.db.Query(`SELECT ` + subClientCols + ` FROM sub_clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SubClient
	for rows.Next() {
		c, err := scanSubClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SaveSubClient(c *SubClient) error {
	enabled := 0
	if c.Enabled {
		enabled = 1
	}
	if c.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO sub_clients (sub_id, node_id, panel_id, inbound_id, email, uuid, up, down, enabled, last_sync_at, last_error, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.SubID, c.NodeID, c.PanelID, c.InboundID, c.Email, c.UUID, c.Up, c.Down, enabled, c.LastSyncAt, c.LastError, nowUnix())
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE sub_clients SET panel_id=?, inbound_id=?, email=?, uuid=?, up=?, down=?, enabled=?, last_sync_at=?, last_error=? WHERE id=?`,
		c.PanelID, c.InboundID, c.Email, c.UUID, c.Up, c.Down, enabled, c.LastSyncAt, c.LastError, c.ID)
	return err
}

func (s *Store) DeleteSubClient(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sub_clients WHERE id=?`, id)
	return err
}

func (s *Store) DeleteSubClientsByNode(nodeID int64) error {
	_, err := s.db.Exec(`DELETE FROM sub_clients WHERE node_id=?`, nodeID)
	return err
}

// ---- relay clients （中转托管） ----

const relayClientCols = `id, sub_id, node_id, spec_key, uuid, email, enabled, up, down, last_raw_up, last_raw_down, spec_json, last_error, created_at, updated_at`

func scanRelayClient(row interface{ Scan(...any) error }) (*RelayClient, error) {
	c := &RelayClient{}
	var enabled int
	err := row.Scan(&c.ID, &c.SubID, &c.NodeID, &c.SpecKey, &c.UUID, &c.Email, &enabled,
		&c.Up, &c.Down, &c.LastRawUp, &c.LastRawDown, &c.SpecJSON, &c.LastError, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	c.Enabled = enabled != 0
	return c, nil
}

func (s *Store) GetRelayClient(subID, nodeID int64, specKey string) (*RelayClient, error) {
	c, err := scanRelayClient(s.db.QueryRow(`SELECT `+relayClientCols+` FROM relay_clients WHERE sub_id=? AND node_id=? AND spec_key=?`, subID, nodeID, specKey))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

func (s *Store) queryRelayClients(q string, args ...any) ([]*RelayClient, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RelayClient
	for rows.Next() {
		c, err := scanRelayClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListRelayClientsBySub(subID int64) ([]*RelayClient, error) {
	return s.queryRelayClients(`SELECT `+relayClientCols+` FROM relay_clients WHERE sub_id=? ORDER BY id`, subID)
}

func (s *Store) ListRelayClientsByNode(nodeID int64) ([]*RelayClient, error) {
	return s.queryRelayClients(`SELECT `+relayClientCols+` FROM relay_clients WHERE node_id=? ORDER BY id`, nodeID)
}

func (s *Store) AllRelayClients() ([]*RelayClient, error) {
	return s.queryRelayClients(`SELECT ` + relayClientCols + ` FROM relay_clients ORDER BY id`)
}

func (s *Store) SaveRelayClient(c *RelayClient) error {
	now := nowUnix()
	enabled := 0
	if c.Enabled {
		enabled = 1
	}
	if c.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO relay_clients (sub_id, node_id, spec_key, uuid, email, enabled, up, down, last_raw_up, last_raw_down, spec_json, last_error, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.SubID, c.NodeID, c.SpecKey, c.UUID, c.Email, enabled, c.Up, c.Down, c.LastRawUp, c.LastRawDown, c.SpecJSON, c.LastError, now, now)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		c.CreatedAt = now
	} else {
		_, err := s.db.Exec(`UPDATE relay_clients SET uuid=?, email=?, enabled=?, up=?, down=?, last_raw_up=?, last_raw_down=?, spec_json=?, last_error=?, updated_at=? WHERE id=?`,
			c.UUID, c.Email, enabled, c.Up, c.Down, c.LastRawUp, c.LastRawDown, c.SpecJSON, c.LastError, now, c.ID)
		if err != nil {
			return err
		}
	}
	c.UpdatedAt = now
	return nil
}

func (s *Store) DeleteRelayClient(id int64) error {
	_, err := s.db.Exec(`DELETE FROM relay_clients WHERE id=?`, id)
	return err
}

func (s *Store) DeleteRelayClientsBySub(subID int64) error {
	_, err := s.db.Exec(`DELETE FROM relay_clients WHERE sub_id=?`, subID)
	return err
}

func (s *Store) DeleteRelayClientsByNode(nodeID int64) error {
	_, err := s.db.Exec(`DELETE FROM relay_clients WHERE node_id=?`, nodeID)
	return err
}

// RelayTrafficBySub returns accumulated relay up/down totals for a subscription.
func (s *Store) RelayTrafficBySub(subID int64) (up, down int64, err error) {
	err = s.db.QueryRow(`SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM relay_clients WHERE sub_id=?`, subID).Scan(&up, &down)
	return up, down, err
}

// PanelTrafficBySub returns accumulated panel up/down totals for a subscription.
func (s *Store) PanelTrafficBySub(subID int64) (up, down int64, err error) {
	err = s.db.QueryRow(`SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM sub_clients WHERE sub_id=?`, subID).Scan(&up, &down)
	return up, down, err
}

// CountEnabledRelayClientsByNode returns enabled relay client counts keyed by node ID.
func (s *Store) CountEnabledRelayClientsByNode() (map[int64]int, error) {
	rows, err := s.db.Query(`SELECT node_id, COUNT(*) FROM relay_clients WHERE enabled=1 GROUP BY node_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var nodeID int64
		var n int
		if err := rows.Scan(&nodeID, &n); err != nil {
			return nil, err
		}
		out[nodeID] = n
	}
	return out, rows.Err()
}

// ---- fetch logs ----

func (s *Store) AddFetchLog(subID int64, ip, ua, format, result string) {
	_, _ = s.db.Exec(`INSERT INTO fetch_logs (sub_id, ts, ip, ua, format, result) VALUES (?, ?, ?, ?, ?, ?)`,
		subID, nowUnix(), ip, ua, format, result)
}

func (s *Store) ListFetchLogs(subID int64, limit int) ([]*FetchLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, sub_id, ts, ip, ua, format, result FROM fetch_logs`
	args := []any{}
	if subID > 0 {
		q += ` WHERE sub_id = ?`
		args = append(args, subID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FetchLog
	for rows.Next() {
		l := &FetchLog{}
		if err := rows.Scan(&l.ID, &l.SubID, &l.TS, &l.IP, &l.UA, &l.Format, &l.Result); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// DistinctFetchIPs returns distinct IPs that fetched successfully (result ok) since the given time.
func (s *Store) DistinctFetchIPs(subID int64, since int64) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT DISTINCT ip FROM fetch_logs WHERE sub_id=? AND ts>=? AND result='ok'`, subID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out[ip] = true
	}
	return out, rows.Err()
}

// ---- geo cache ----

// GetGeo returns the cached geo row for host. found=false when no row exists.
// A row with an empty CountryCode is a negative (failed) lookup record.
func (s *Store) GetGeo(host string) (info *GeoInfo, updatedAt int64, found bool, err error) {
	info = &GeoInfo{}
	err = s.db.QueryRow(`SELECT ip, country, code, region, city, updated_at FROM geo_cache WHERE host = ?`, host).
		Scan(&info.IP, &info.Country, &info.CountryCode, &info.Region, &info.City, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	return info, updatedAt, true, nil
}

// PutGeo upserts a geo row (info may be a negative record with empty fields).
func (s *Store) PutGeo(host string, info *GeoInfo) error {
	if info == nil {
		info = &GeoInfo{}
	}
	_, err := s.db.Exec(`INSERT INTO geo_cache (host, ip, country, code, region, city, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET ip=excluded.ip, country=excluded.country, code=excluded.code,
			region=excluded.region, city=excluded.city, updated_at=excluded.updated_at`,
		host, info.IP, info.Country, info.CountryCode, info.Region, info.City, nowUnix())
	return err
}

// ---- dashboard counts ----

type DashboardStats struct {
	Panels         int   `json:"panels"`
	Nodes          int   `json:"nodes"`
	NodesEnabled   int   `json:"nodesEnabled"`
	SubsActive     int   `json:"subsActive"`
	SubsExpired    int   `json:"subsExpired"`
	SubsDisabled   int   `json:"subsDisabled"`
	SubsExpiring7d int   `json:"subsExpiring7d"`
	TrafficUp      int64 `json:"trafficUp"`
	TrafficDown    int64 `json:"trafficDown"`
	Fetches24h     int   `json:"fetches24h"`
}

func (s *Store) Dashboard(now int64) (*DashboardStats, error) {
	d := &DashboardStats{}
	queries := []struct {
		q   string
		dst *int
	}{
		{`SELECT COUNT(*) FROM panels`, &d.Panels},
		{`SELECT COUNT(*) FROM nodes`, &d.Nodes},
		{`SELECT COUNT(*) FROM nodes WHERE enabled=1`, &d.NodesEnabled},
		{`SELECT COUNT(*) FROM subscriptions WHERE state='active' AND enabled=1`, &d.SubsActive},
		{`SELECT COUNT(*) FROM subscriptions WHERE state='expired'`, &d.SubsExpired},
		{`SELECT COUNT(*) FROM subscriptions WHERE state='disabled'`, &d.SubsDisabled},
	}
	for _, it := range queries {
		if err := s.db.QueryRow(it.q).Scan(it.dst); err != nil {
			return nil, err
		}
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM subscriptions WHERE state='active' AND enabled=1 AND expiry_at>? AND expiry_at<=?`,
		now, now+7*86400).Scan(&d.SubsExpiring7d); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(traffic_up),0), COALESCE(SUM(traffic_down),0) FROM subscriptions`).Scan(&d.TrafficUp, &d.TrafficDown); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM fetch_logs WHERE ts>=?`, now-86400).Scan(&d.Fetches24h); err != nil {
		return nil, err
	}
	return d, nil
}
