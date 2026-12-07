package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	_ "time/tzdata"

	"submanager/frontend"
)

type Config struct {
	Listen       string `json:"listen"`
	DBPath       string `json:"db_path"`
	ServerSecret string `json:"server_secret"`
	Timezone     string `json:"timezone"`
	CookieSecure bool   `json:"cookie_secure"`
}

type Server struct {
	cfg     Config
	store   *Store
	loc     *time.Location
	limiter *loginLimiter
	panels  *panelPool

	// remoteMu serializes remote-subscription fetches (manual vs scheduled).
	remoteMu sync.Mutex

	// geoMu/geoInflight dedupe concurrent geo resolutions per host.
	geoMu       sync.Mutex
	geoInflight map[string]chan struct{}

	// panelOverride lets tests inject mock panels by panel ID.
	panelOverride map[int64]PanelAPI

	// relay is the local xray relay engine （中转托管）, lazily initialized.
	relayInitMu sync.Mutex
	relay       *relayEngine
}

func (srv *Server) panelAPI(panelID int64) (PanelAPI, *Panel, error) {
	if srv.panelOverride != nil {
		if api, ok := srv.panelOverride[panelID]; ok {
			p, err := srv.store.GetPanel(panelID)
			return api, p, err
		}
	}
	return srv.panels.client(panelID)
}

func loadConfig() (Config, string, error) {
	cfg := Config{Listen: "127.0.0.1:8788", DBPath: "submanager.db", Timezone: "Asia/Urumqi"}
	path := os.Getenv("SUBMGR_CONFIG")
	if path == "" {
		path = "config.json"
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, path, fmt.Errorf("config.json 解析失败：%w", err)
		}
	} else if !os.IsNotExist(err) {
		return cfg, path, err
	}
	if v := os.Getenv("SUBMGR_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("SUBMGR_DB"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("SUBMGR_SERVER_SECRET"); v != "" {
		cfg.ServerSecret = v
	}
	if v := os.Getenv("SUBMGR_TIMEZONE"); v != "" {
		cfg.Timezone = v
	}
	if cfg.ServerSecret == "" {
		cfg.ServerSecret = randomToken()
		out, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(path, out, 0600); err != nil {
			return cfg, path, fmt.Errorf("生成 server_secret 后写入 %s 失败：%w", path, err)
		}
		log.Printf("已自动生成 server_secret 并写入 %s（请勿修改，否则已加密保存的面板凭据将无法读取）", path)
	}
	return cfg, path, nil
}

func main() {
	log.SetFlags(log.LstdFlags)
	cfg, _, err := loadConfig()
	if err != nil {
		log.Fatalf("配置错误：%v", err)
	}
	initServerKey(cfg.ServerSecret)

	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		log.Fatalf("时区 %q 无效：%v", cfg.Timezone, err)
	}

	store, err := OpenStore(cfg.DBPath)
	if err != nil {
		log.Fatalf("打开数据库失败：%v", err)
	}
	log.Printf("数据库已打开：%s", cfg.DBPath)

	srv := &Server{
		cfg:     cfg,
		store:   store,
		loc:     loc,
		limiter: newLoginLimiter(),
		panels:  newPanelPool(store),
	}

	mux := http.NewServeMux()
	// auth
	mux.HandleFunc("GET /api/state", srv.handleState)
	mux.HandleFunc("POST /api/setup", srv.handleSetup)
	mux.HandleFunc("POST /api/login", srv.handleLogin)
	mux.HandleFunc("POST /api/logout", srv.handleLogout)
	mux.HandleFunc("POST /api/password", srv.requireAuth(srv.handleChangePassword))
	// panels
	mux.HandleFunc("GET /api/panels", srv.requireAuth(srv.handleListPanels))
	mux.HandleFunc("POST /api/panels", srv.requireAuth(srv.handleSavePanel))
	mux.HandleFunc("PUT /api/panels/{id}", srv.requireAuth(srv.handleSavePanel))
	mux.HandleFunc("DELETE /api/panels/{id}", srv.requireAuth(srv.handleDeletePanel))
	mux.HandleFunc("POST /api/panels/{id}/test", srv.requireAuth(srv.handleTestPanel))
	mux.HandleFunc("GET /api/panels/{id}/inbounds", srv.requireAuth(srv.handlePanelInbounds))
	// groups
	mux.HandleFunc("GET /api/groups", srv.requireAuth(srv.handleListGroups))
	mux.HandleFunc("POST /api/groups", srv.requireAuth(srv.handleSaveGroup))
	mux.HandleFunc("PUT /api/groups/{id}", srv.requireAuth(srv.handleSaveGroup))
	mux.HandleFunc("DELETE /api/groups/{id}", srv.requireAuth(srv.handleDeleteGroup))
	// nodes
	mux.HandleFunc("GET /api/nodes", srv.requireAuth(srv.handleListNodes))
	mux.HandleFunc("POST /api/nodes", srv.requireAuth(srv.handleSaveNode))
	mux.HandleFunc("PUT /api/nodes/{id}", srv.requireAuth(srv.handleSaveNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", srv.requireAuth(srv.handleDeleteNode))
	mux.HandleFunc("POST /api/nodes/parse", srv.requireAuth(srv.handleParseNodeLink))
	mux.HandleFunc("POST /api/nodes/{id}/refresh", srv.requireAuth(srv.handleRefreshNode))
	// subscriptions
	mux.HandleFunc("GET /api/subs", srv.requireAuth(srv.handleListSubs))
	mux.HandleFunc("POST /api/subs", srv.requireAuth(srv.handleSaveSub))
	mux.HandleFunc("PUT /api/subs/{id}", srv.requireAuth(srv.handleSaveSub))
	mux.HandleFunc("DELETE /api/subs/{id}", srv.requireAuth(srv.handleDeleteSub))
	mux.HandleFunc("POST /api/subs/{id}/renew", srv.requireAuth(srv.handleRenewSub))
	mux.HandleFunc("POST /api/subs/{id}/disable", srv.requireAuth(srv.handleDisableSub))
	mux.HandleFunc("POST /api/subs/{id}/enable", srv.requireAuth(srv.handleEnableSub))
	mux.HandleFunc("POST /api/subs/{id}/reset-token", srv.requireAuth(srv.handleResetSubToken))
	mux.HandleFunc("POST /api/subs/{id}/reset-traffic", srv.requireAuth(srv.handleResetSubTraffic))
	mux.HandleFunc("POST /api/subs/{id}/sync", srv.requireAuth(srv.handleSyncSub))
	mux.HandleFunc("GET /api/subs/{id}/qr.png", srv.requireAuth(srv.handleSubQR))
	mux.HandleFunc("GET /api/subs/{id}/preview", srv.requireAuth(srv.handleSubPreview))
	// dashboard / logs / settings
	mux.HandleFunc("GET /api/dashboard", srv.requireAuth(srv.handleDashboard))
	mux.HandleFunc("GET /api/logs", srv.requireAuth(srv.handleLogs))
	mux.HandleFunc("GET /api/settings", srv.requireAuth(srv.handleGetSettings))
	mux.HandleFunc("PUT /api/settings", srv.requireAuth(srv.handleSaveSettings))
	// public subscription endpoint
	mux.HandleFunc("GET /sub/{token}", srv.handleSubEndpoint)

	webFS, err := fs.Sub(frontend.FS, ".")
	if err != nil {
		log.Fatalf("前端资源错误：%v", err)
	}
	mux.Handle("/", http.FileServer(http.FS(webFS)))

	go srv.runEngine()

	log.Printf("订阅管理器已启动，监听 %s", cfg.Listen)
	s := &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(s.ListenAndServe())
}
