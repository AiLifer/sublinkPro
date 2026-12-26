package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"sublink/database"
	"sublink/middlewares"
	"sublink/models"
	socks5service "sublink/services/socks5"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

func setupGatewaySubscriptionTestRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	setupBackupAPITestDB(t)
	t.Setenv("SUBLINK_API_ENCRYPTION_KEY", "socks5-test-key-0123456789abcdef0123456789")
	if err := database.DB.AutoMigrate(&models.GatewaySubscription{}); err != nil {
		t.Fatalf("auto migrate GatewaySubscription: %v", err)
	}
	if err := models.InitGatewaySubscriptionCache(); err != nil {
		t.Fatalf("InitGatewaySubscriptionCache: %v", err)
	}

	r := gin.New()
	group := r.Group("/api/v1/proxy-gateway")
	group.Use(func(c *gin.Context) {
		c.Set("username", "admin")
		c.Next()
	})
	{
		group.GET("/protocols", ListGatewayProtocols)
		group.POST("/keygen", middlewares.DemoModeRestrict, GenerateGatewayKey)
		group.GET("/docker-ports", GetGatewayDockerPorts)
		group.POST("/quick-relay", middlewares.DemoModeRestrict, QuickCreateGatewayRelay)
		group.GET("/listeners/:id/links", middlewares.DemoModeRestrict, GetGatewayListenerLinks)
		group.GET("/subscriptions", ListGatewaySubscriptions)
		group.POST("/subscriptions", middlewares.DemoModeRestrict, CreateGatewaySubscription)
		group.POST("/subscriptions/preview", PreviewGatewaySubscription)
		group.PUT("/subscriptions/:id", middlewares.DemoModeRestrict, UpdateGatewaySubscription)
		group.DELETE("/subscriptions/:id", middlewares.DemoModeRestrict, DeleteGatewaySubscription)
		group.POST("/subscriptions/:id/reset-token", middlewares.DemoModeRestrict, ResetGatewaySubscriptionToken)
	}
	r.GET("/c/gateway", GetGatewaySubscriptionClient)
	r.HEAD("/c/gateway", GetGatewaySubscriptionClient)
	return r
}

func TestGatewaySubscriptionAPIAndClientFormats(t *testing.T) {
	r := setupGatewaySubscriptionTestRouter(t)

	// Configure gateway public host, 2 accounts, and 2 encrypted listeners.
	base, err := socks5service.SaveConfig(socks5service.Config{
		Enabled:       false,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		PublicHost:    "relay.example.com",
		RequireAuth:   false,
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if _, err := socks5service.CreateRoutingProfile(base, socks5service.RoutingProfile{
		ID: "jp", Name: "日本池", Enabled: true, Selection: "smart",
	}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	if _, err := socks5service.CreateAccount(base, socks5service.Account{
		ID: "jp_user", Username: "jp_user", DisplayName: "日本住宅", ProfileID: "jp", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := socks5service.CreateAccount(base, socks5service.Account{
		ID: "default_user", Username: "default_user", DisplayName: "默认出口", ProfileID: "default", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := socks5service.CreateListener(base, socks5service.ListenerSpec{
		ID: "vless_1", Protocol: socks5service.ProtocolVLESS, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 1443, PublicPort: 443,
	}); err != nil {
		t.Fatalf("CreateListener vless: %v", err)
	}
	if _, err := socks5service.CreateListener(base, socks5service.ListenerSpec{
		ID: "hy2_1", Protocol: socks5service.ProtocolHysteria2, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 8443,
	}); err != nil {
		t.Fatalf("CreateListener hy2: %v", err)
	}

	// 1. Protocols & Keygen & Docker ports
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy-gateway/protocols", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vless") || !strings.Contains(w.Body.String(), "hysteria2") {
		t.Fatalf("GET /protocols unexpected: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/keygen", bytes.NewBufferString(`{"type":"reality"}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "publicKey") {
		t.Fatalf("POST /keygen unexpected: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy-gateway/docker-ports", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "443:1443/tcp") || !strings.Contains(w.Body.String(), "8443:8443/udp") {
		t.Fatalf("GET /docker-ports unexpected: %d %s", w.Code, w.Body.String())
	}

	// 2. Create gateway subscription
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions", bytes.NewBufferString(`{
		"name": "VPS Relay Bundle",
		"enabled": true,
		"listenerIds": ["vless_1", "hy2_1"],
		"accountIds": ["jp_user", "default_user"],
		"nodeNameTemplate": "{{account}} · {{protocol}}"
	}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /subscriptions failed: %d %s", w.Code, w.Body.String())
	}
	var createResp struct {
		Code int                        `json:"code"`
		Data models.GatewaySubscription `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &createResp); err != nil || createResp.Data.Token == "" {
		t.Fatalf("unmarshal created gateway subscription: err=%v body=%s", err, w.Body.String())
	}
	token := createResp.Data.Token

	// 3. Fetch /c/gateway?token=... as URI (plain lines) and V2Ray (Base64) -> 4 expanded nodes (2 listeners × 2 accounts)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+token+"&client=uri", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /c/gateway?client=uri failed: %d", w.Code)
	}
	uriLines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(uriLines) != 4 {
		t.Fatalf("expected 4 expanded URI links, got %d:\n%s", len(uriLines), w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+token+"&client=v2ray", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /c/gateway?client=v2ray failed: %d", w.Code)
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(w.Body.String()))
	if err != nil {
		t.Fatalf("base64 decode v2ray subscription: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decodedBytes)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 expanded v2ray links, got %d:\n%s", len(lines), string(decodedBytes))
	}

	// 4. Fetch /c/gateway?token=... as Clash YAML
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+token+"&client=clash", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /c/gateway?client=clash failed: %d", w.Code)
	}
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(w.Body.Bytes(), &clashDoc); err != nil {
		t.Fatalf("parse clash yaml: %v\n%s", err, w.Body.String())
	}
	if len(clashDoc.Proxies) != 4 {
		t.Fatalf("expected 4 clash proxies, got %d", len(clashDoc.Proxies))
	}

	// 5. Reset token invalidates old token and activates new token
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions/1/reset-token", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("POST reset-token failed: %d %s", w.Code, w.Body.String())
	}
	var resetResp struct {
		Data models.GatewaySubscription `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resetResp)
	if resetResp.Data.Token == "" || resetResp.Data.Token == token {
		t.Fatalf("expected new distinct token after reset")
	}

	// 6. Old token returns fallback response; new token still serves 4 nodes; HEAD succeeds
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+token+"&client=uri", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /c/gateway with old token failed: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "无效的网关订阅链接") {
		t.Fatalf("expected invalid fallback for old token, got %q", w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+resetResp.Data.Token+"&client=surge", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "[Proxy]") {
		t.Fatalf("GET /c/gateway?client=surge unexpected: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/c/gateway?token="+resetResp.Data.Token+"&client=clash", nil))
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("HEAD /c/gateway unexpected: %d bodyLen=%d", w.Code, w.Body.Len())
	}

	// 7. Listener links endpoint returns 2 expanded VLESS links for vless_1
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy-gateway/listeners/vless_1/links", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vless://") {
		t.Fatalf("GET /listeners/vless_1/links unexpected: %d %s", w.Code, w.Body.String())
	}

	// 8. Preview endpoint returns 4 expanded entries
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions/preview", bytes.NewBufferString(`{
		"listenerIds": ["vless_1", "hy2_1"],
		"accountIds": ["jp_user", "default_user"]
	}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "日本住宅") {
		t.Fatalf("POST /subscriptions/preview unexpected: %d %s", w.Code, w.Body.String())
	}
}

func TestGatewaySubscriptionDisabledTokenRaceExpiryAndTimezoneRegressions(t *testing.T) {
	r := setupGatewaySubscriptionTestRouter(t)

	// #10: Creating with explicit enabled:false must persist false (not overridden by gorm default:true).
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions", bytes.NewBufferString(`{
		"name": "Disabled Sub",
		"enabled": false,
		"expireType": 1,
		"expireDays": 7
	}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("POST disabled subscription failed: %d %s", w.Code, w.Body.String())
	}
	var createResp struct {
		Code int                        `json:"code"`
		Data models.GatewaySubscription `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if createResp.Data.Enabled {
		t.Fatalf("expected created subscription to be disabled (enabled=false), got enabled=true")
	}
	subID := createResp.Data.ID
	origToken := createResp.Data.Token

	// Fetching /c/gateway for a disabled subscription must return the disabled/expired fallback.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+origToken+"&client=uri", nil))
	if !strings.Contains(w.Body.String(), "网关订阅已过期或已停用") {
		t.Fatalf("expected disabled subscription to be rejected, got %q", w.Body.String())
	}

	// #1: Editing name/enabled while keeping ExpireTypeDays + same ExpireDays must NOT extend/revive an expired subscription.
	past := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	if err := database.DB.Model(&models.GatewaySubscription{}).Where("id = ?", subID).Update("expire_at", past).Error; err != nil {
		t.Fatalf("backdate expire_at: %v", err)
	}
	if err := models.InitGatewaySubscriptionCache(); err != nil {
		t.Fatalf("reload cache: %v", err)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/proxy-gateway/subscriptions/"+strconv.Itoa(subID), bytes.NewBufferString(`{
		"name": "Renamed Expired Sub",
		"enabled": true,
		"expireType": 1,
		"expireDays": 7
	}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT subscription failed: %d %s", w.Code, w.Body.String())
	}
	var updateResp struct {
		Data models.GatewaySubscription `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &updateResp); err != nil {
		t.Fatalf("unmarshal update response: %v", err)
	}
	if updateResp.Data.ExpireAt == nil || !updateResp.Data.ExpireAt.UTC().Equal(past) {
		t.Fatalf("expected expireAt to stay %v on ordinary edit, got %v", past, updateResp.Data.ExpireAt)
	}
	if !updateResp.Data.IsExpired() {
		t.Fatalf("expected backdated subscription to remain expired after rename")
	}

	// Explicitly changing expireDays recomputes expireAt into the future.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/proxy-gateway/subscriptions/"+strconv.Itoa(subID), bytes.NewBufferString(`{
		"name": "Extended Sub",
		"enabled": true,
		"expireType": 1,
		"expireDays": 14
	}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT subscription with new expireDays failed: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &updateResp); err != nil {
		t.Fatalf("unmarshal extended response: %v", err)
	}
	if updateResp.Data.ExpireAt == nil || !updateResp.Data.ExpireAt.After(time.Now().Add(13*24*time.Hour)) {
		t.Fatalf("expected recomputed future expireAt after changing expireDays, got %v", updateResp.Data.ExpireAt)
	}

	// #11: Stale Update() must NOT resurrect a revoked token after ResetGatewaySubscriptionToken().
	stale, err := models.GetGatewaySubscriptionByID(subID)
	if err != nil {
		t.Fatalf("GetGatewaySubscriptionByID: %v", err)
	}
	rotated, err := models.ResetGatewaySubscriptionToken(subID)
	if err != nil {
		t.Fatalf("ResetGatewaySubscriptionToken: %v", err)
	}
	if rotated.Token == stale.Token {
		t.Fatalf("expected rotated token to differ from stale token")
	}
	stale.Name = "Updated After Token Reset"
	if err := stale.Update(); err != nil {
		t.Fatalf("stale.Update: %v", err)
	}
	if stale.Token != rotated.Token {
		t.Fatalf("expected Update to preserve rotated token %q, got %q", rotated.Token, stale.Token)
	}
	if _, err := models.GetGatewaySubscriptionByToken(origToken); err == nil {
		t.Fatalf("revoked token %q must not be resurrected by stale Update()", origToken)
	}
	if current, err := models.GetGatewaySubscriptionByToken(rotated.Token); err != nil || current.Name != "Updated After Token Reset" {
		t.Fatalf("expected rotated token to remain active with updated name, got sub=%+v err=%v", current, err)
	}

	// #6: parseOptionalExpireAt must reject timezone-less timestamps and accept RFC3339 with offset.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions", bytes.NewBufferString(`{
		"name": "Naive Time Sub",
		"enabled": true,
		"expireType": 2,
		"expireAt": "2027-06-01T18:00"
	}`)))
	var naiveResp struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &naiveResp)
	if naiveResp.Code == 200 {
		t.Fatalf("expected timezone-less expireAt to be rejected, got body=%s", w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions", bytes.NewBufferString(`{
		"name": "RFC3339 Time Sub",
		"enabled": true,
		"expireType": 2,
		"expireAt": "2027-06-01T18:00:00+08:00"
	}`)))
	var tzResp struct {
		Code int                        `json:"code"`
		Data models.GatewaySubscription `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tzResp); err != nil || tzResp.Code != 200 || tzResp.Data.ExpireAt == nil {
		t.Fatalf("expected RFC3339 expireAt to succeed, got body=%s", w.Body.String())
	}
	wantUTC := time.Date(2027, 6, 1, 10, 0, 0, 0, time.UTC)
	if !tzResp.Data.ExpireAt.UTC().Equal(wantUTC) {
		t.Fatalf("expected +08:00 timestamp to normalize to %v UTC, got %v", wantUTC, tzResp.Data.ExpireAt.UTC())
	}
}

func TestGatewayQuickRelayAPI(t *testing.T) {
	r := setupGatewaySubscriptionTestRouter(t)
	if err := database.DB.AutoMigrate(&models.Node{}); err != nil {
		t.Fatalf("AutoMigrate Node: %v", err)
	}
	if err := models.InitNodeCache(); err != nil {
		t.Fatalf("InitNodeCache: %v", err)
	}
	defer func() {
		socks5service.DefaultManager().Stop()
	}()

	n1 := models.Node{
		Name:        "东京01",
		Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.21:443#jp",
		LinkAddress: "203.0.113.21:443",
		LinkHost:    "203.0.113.21",
		LinkPort:    "443",
		LinkHash:    "api-qr-1",
	}
	n2 := models.Node{
		Name:        "大阪02",
		Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.22:443#osaka",
		LinkAddress: "203.0.113.22:443",
		LinkHost:    "203.0.113.22",
		LinkPort:    "443",
		LinkHash:    "api-qr-2",
	}
	if err := n1.Add(); err != nil {
		t.Fatalf("Add n1: %v", err)
	}
	if err := n2.Add(); err != nil {
		t.Fatalf("Add n2: %v", err)
	}

	if _, err := socks5service.SaveConfig(socks5service.Config{
		Enabled:       false,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		PublicHost:    "relay.example.com",
		RequireAuth:   false,
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	body := `{"nodeIds":[` + strconv.Itoa(n1.ID) + `,` + strconv.Itoa(n2.ID) + `],"newListener":{"protocol":"shadowsocks","port":18399,"listenAddress":"127.0.0.1"}}`
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/quick-relay", bytes.NewBufferString(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /quick-relay failed: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Code int                            `json:"code"`
		Data socks5service.QuickRelayResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Code != 200 {
		t.Fatalf("unexpected quick-relay response: err=%v body=%s", err, w.Body.String())
	}
	if resp.Data.Mode != socks5service.QuickRelayModePool || len(resp.Data.Nodes) != 1 {
		t.Fatalf("expected pool mode with 1 relay link, got mode=%q nodes=%d", resp.Data.Mode, len(resp.Data.Nodes))
	}
	if !strings.HasPrefix(resp.Data.Nodes[0].Name, "中转-东京01等2个-") || !strings.HasPrefix(resp.Data.Nodes[0].Link, "ss://") {
		t.Fatalf("unexpected materialized node: %+v", resp.Data.Nodes[0])
	}
}

func TestGatewayDockerPortConflictAndTemplateValidationAndPartialUpdates(t *testing.T) {
	r := setupGatewaySubscriptionTestRouter(t)
	group := r.Group("/api/v1/socks5")
	group.Use(func(c *gin.Context) {
		c.Set("username", "admin")
		c.Next()
	})
	{
		group.PUT("/routing-profiles/:id", UpdateSocks5RoutingProfile)
		group.PUT("/accounts/:id", UpdateSocks5Account)
		group.DELETE("/accounts/:id", DeleteSocks5Account)
	}

	base, err := socks5service.SaveConfig(socks5service.Config{
		Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com", RequireAuth: false,
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// 1. Remote template URLs must be rejected on subscription create (#14).
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-gateway/subscriptions", bytes.NewBufferString(`{
		"name": "Remote Surge",
		"enabled": true,
		"surgeTemplate": "https://evil.example/hang.conf"
	}`)))
	var remoteResp struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &remoteResp)
	if remoteResp.Code == 200 {
		t.Fatalf("expected remote surgeTemplate URL to be rejected, got %s", w.Body.String())
	}

	// 2. Host port conflict across two enabled listeners must fail GET /docker-ports with conflict details (#2).
	if _, err := socks5service.CreateListener(base, socks5service.ListenerSpec{
		ID: "vless_c1", Protocol: socks5service.ProtocolVLESS, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 1443, PublicPort: 443,
	}); err != nil {
		t.Fatalf("CreateListener vless_c1: %v", err)
	}
	if _, err := socks5service.CreateListener(base, socks5service.ListenerSpec{
		ID: "ss_c2", Protocol: socks5service.ProtocolShadowsocks, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 8388, PublicPort: 443,
	}); err != nil {
		t.Fatalf("CreateListener ss_c2: %v", err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy-gateway/docker-ports", nil))
	var dockerResp struct {
		Code int `json:"code"`
		Data struct {
			Conflicts []socks5service.DockerPortConflict `json:"conflicts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dockerResp); err != nil {
		t.Fatalf("unmarshal docker-ports response: %v body=%s", err, w.Body.String())
	}
	if dockerResp.Code == 200 || len(dockerResp.Data.Conflicts) != 1 {
		t.Fatalf("expected docker-ports to fail with 1 conflict, got code=%d conflicts=%+v body=%s", dockerResp.Code, dockerResp.Data.Conflicts, w.Body.String())
	}

	// 3. PUT /routing-profiles/:id without candidateNodeIds must preserve existing pinned CandidateNodeIDs (#26).
	if _, err := socks5service.CreateRoutingProfile(base, socks5service.RoutingProfile{
		ID: "pinned_api", Name: "Pinned", Enabled: true, Selection: "smart", CandidateNodeIDs: []int{5, 9},
	}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/socks5/routing-profiles/pinned_api", bytes.NewBufferString(`{
		"name": "Pinned Renamed",
		"enabled": true,
		"selection": "smart"
	}`)))
	var profResp struct {
		Code int                          `json:"code"`
		Data socks5service.RoutingProfile `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &profResp); err != nil || profResp.Code != 200 {
		t.Fatalf("PUT /routing-profiles failed: err=%v body=%s", err, w.Body.String())
	}
	if len(profResp.Data.CandidateNodeIDs) != 2 || profResp.Data.CandidateNodeIDs[0] != 5 || profResp.Data.CandidateNodeIDs[1] != 9 {
		t.Fatalf("expected PUT without candidateNodeIds to preserve [5 9], got %v", profResp.Data.CandidateNodeIDs)
	}

	// 4. PUT /accounts/:id without displayName must preserve existing DisplayName (#20).
	if _, err := socks5service.CreateAccount(base, socks5service.Account{
		ID: "acc_keep", Username: "acc_keep", DisplayName: "日本专线", ProfileID: "pinned_api", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/socks5/accounts/acc_keep", bytes.NewBufferString(`{
		"username": "acc_keep",
		"profileId": "pinned_api",
		"enabled": true
	}`)))
	var accResp struct {
		Code int                         `json:"code"`
		Data socks5service.PublicAccount `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &accResp); err != nil || accResp.Code != 200 {
		t.Fatalf("PUT /accounts failed: err=%v body=%s", err, w.Body.String())
	}
	if accResp.Data.DisplayName != "日本专线" {
		t.Fatalf("expected PUT /accounts without displayName to preserve 日本专线, got %q", accResp.Data.DisplayName)
	}

	// 5. #22: PUT /routing-profiles/:id with non-positive candidateNodeIds must fail and keep [5 9] intact.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/socks5/routing-profiles/pinned_api", bytes.NewBufferString(`{
		"name": "Pinned Invalid IDs",
		"enabled": true,
		"selection": "smart",
		"candidateNodeIds": [-1]
	}`)))
	var badProfResp struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &badProfResp)
	if badProfResp.Code == 200 {
		t.Fatalf("expected PUT /routing-profiles with candidateNodeIds=[-1] to fail, got %s", w.Body.String())
	}
	profilesAfter, err := socks5service.ListRoutingProfiles(base)
	if err != nil {
		t.Fatalf("ListRoutingProfiles: %v", err)
	}
	for _, p := range profilesAfter {
		if p.ID == "pinned_api" && (len(p.CandidateNodeIDs) != 2 || p.CandidateNodeIDs[0] != 5 || p.CandidateNodeIDs[1] != 9) {
			t.Fatalf("invalid PUT wiped pinned_api candidateNodeIds: got %v", p.CandidateNodeIDs)
		}
	}

	// 6. #6: A legacy remote surgeTemplate in DB must NOT break ?client=uri or ?client=clash downloads.
	legacySub := &models.GatewaySubscription{
		Name:          "Legacy Remote Surge",
		Token:         "legacy-remote-surge-token",
		Enabled:       true,
		ListenerIDs:   `["vless_c1"]`,
		AccountIDs:    `["acc_keep"]`,
		SurgeTemplate: "https://legacy.example/remote.conf",
	}
	if err := database.DB.Create(legacySub).Error; err != nil {
		t.Fatalf("insert legacySub: %v", err)
	}
	if err := models.InitGatewaySubscriptionCache(); err != nil {
		t.Fatalf("InitGatewaySubscriptionCache: %v", err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+legacySub.Token+"&client=uri", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vless://") {
		t.Fatalf("expected ?client=uri to succeed despite legacy remote surgeTemplate, got %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+legacySub.Token+"&client=clash", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "proxies:") || strings.Contains(w.Body.String(), "网关模板初始化失败") {
		t.Fatalf("expected ?client=clash to succeed despite legacy remote surgeTemplate, got %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/gateway?token="+legacySub.Token+"&client=surge", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "网关模板初始化失败") {
		t.Fatalf("expected ?client=surge to fail cleanly on legacy remote surgeTemplate, got %d %q", w.Code, w.Body.String())
	}

	// 7. DELETE /accounts/:id?deleteProfile=true deletes an exclusive custom profile and keeps a shared one.
	if _, err := socks5service.CreateRoutingProfile(base, socks5service.RoutingProfile{
		ID: "qr_solo", Name: "Solo Relay", Enabled: true, Selection: "best",
	}); err != nil {
		t.Fatalf("CreateRoutingProfile qr_solo: %v", err)
	}
	if _, err := socks5service.CreateAccount(base, socks5service.Account{
		ID: "acc_solo", Username: "acc_solo", ProfileID: "qr_solo", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount acc_solo: %v", err)
	}
	if _, err := socks5service.CreateAccount(base, socks5service.Account{
		ID: "acc_shared_2", Username: "acc_shared_2", ProfileID: "pinned_api", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount acc_shared_2: %v", err)
	}

	// Exclusive custom profile -> deleted alongside account.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/socks5/accounts/acc_solo?deleteProfile=true", nil))
	var delSoloResp struct {
		Code int `json:"code"`
		Data struct {
			ProfileDeleted bool `json:"profileDeleted"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &delSoloResp); err != nil || delSoloResp.Code != 200 || !delSoloResp.Data.ProfileDeleted {
		t.Fatalf("expected acc_solo delete with deleteProfile=true to delete qr_solo, got err=%v body=%s", err, w.Body.String())
	}
	profilesAfterDel, err := socks5service.ListRoutingProfiles(base)
	if err != nil {
		t.Fatalf("ListRoutingProfiles: %v", err)
	}
	for _, p := range profilesAfterDel {
		if p.ID == "qr_solo" {
			t.Fatalf("expected qr_solo to be deleted along with acc_solo")
		}
	}

	// Shared custom profile (still referenced by acc_keep) -> account deleted, profile safely preserved.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/socks5/accounts/acc_shared_2?deleteProfile=true", nil))
	var delSharedResp struct {
		Code int `json:"code"`
		Data struct {
			ProfileDeleted bool `json:"profileDeleted"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &delSharedResp); err != nil || delSharedResp.Code != 200 || delSharedResp.Data.ProfileDeleted {
		t.Fatalf("expected acc_shared_2 delete to preserve shared pinned_api, got err=%v body=%s", err, w.Body.String())
	}
	profilesAfterShared, err := socks5service.ListRoutingProfiles(base)
	if err != nil {
		t.Fatalf("ListRoutingProfiles: %v", err)
	}
	foundShared := false
	for _, p := range profilesAfterShared {
		if p.ID == "pinned_api" {
			foundShared = true
		}
	}
	if !foundShared {
		t.Fatalf("expected shared pinned_api profile to remain after deleting one of two accounts")
	}
}
