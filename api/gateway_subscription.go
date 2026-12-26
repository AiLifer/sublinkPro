package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sublink/models"
	"sublink/node/protocol"
	socks5service "sublink/services/socks5"
	"sublink/utils"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func ListGatewayProtocols(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	utils.OkDetailedI18n(c, "入站协议列表已加载", socks5service.ListInboundProtocols(), "settings.socks5.api.protocolsLoaded", nil)
}

func GenerateGatewayKey(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	var req struct {
		Type string `json:"type"`
		SNI  string `json:"sni"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.FailWithI18n(c, "参数错误", "settings.socks5.api.invalidRequest", nil)
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "reality":
		priv, pub, err := socks5service.GenerateRealityKeyPair()
		if err != nil {
			utils.FailWithI18n(c, "生成 Reality 密钥对失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		sid, err := socks5service.GenerateShortID()
		if err != nil {
			utils.FailWithI18n(c, "生成 ShortID 失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成 Reality 密钥对", gin.H{
			"privateKey": priv,
			"publicKey":  pub,
			"shortId":    sid,
		}, "settings.socks5.api.keygenSuccess", nil)
	case "shortid", "short_id":
		sid, err := socks5service.GenerateShortID()
		if err != nil {
			utils.FailWithI18n(c, "生成 ShortID 失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成 ShortID", gin.H{"shortId": sid}, "settings.socks5.api.keygenSuccess", nil)
	case "uuid":
		uid, err := socks5service.GenerateUUID()
		if err != nil {
			utils.FailWithI18n(c, "生成 UUID 失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成 UUID", gin.H{"uuid": uid}, "settings.socks5.api.keygenSuccess", nil)
	case "ss2022_128":
		key, err := socks5service.GenerateSS2022Key(16)
		if err != nil {
			utils.FailWithI18n(c, "生成 SS-2022 密钥失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成 SS-2022 128-bit 密钥", gin.H{"key": key}, "settings.socks5.api.keygenSuccess", nil)
	case "ss2022_256":
		key, err := socks5service.GenerateSS2022Key(32)
		if err != nil {
			utils.FailWithI18n(c, "生成 SS-2022 密钥失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成 SS-2022 256-bit 密钥", gin.H{"key": key}, "settings.socks5.api.keygenSuccess", nil)
	case "password":
		pass, err := socks5service.GenerateStrongPassword(20)
		if err != nil {
			utils.FailWithI18n(c, "生成强密码失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成密码", gin.H{"password": pass}, "settings.socks5.api.keygenSuccess", nil)
	case "selfsignedcert", "self_signed_cert", "cert":
		certPEM, keyPEM, fp, err := socks5service.GenerateSelfSignedCert(req.SNI)
		if err != nil {
			utils.FailWithI18n(c, "生成自签证书失败: "+err.Error(), "settings.socks5.api.keygenFailed", map[string]any{"message": err.Error()})
			return
		}
		utils.OkDetailedI18n(c, "已生成自签 TLS 证书", gin.H{
			"certificate":     certPEM,
			"privateKey":      keyPEM,
			"certFingerprint": fp,
		}, "settings.socks5.api.keygenSuccess", nil)
	default:
		utils.FailWithI18n(c, "不支持的密钥生成类型", "settings.socks5.api.invalidRequest", nil)
	}
}

func GetGatewayDockerPorts(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	cfg, err := socks5service.LoadConfig()
	if err != nil {
		utils.FailWithI18n(c, "读取网关配置失败: "+err.Error(), "settings.socks5.api.loadFailed", map[string]any{"message": err.Error()})
		return
	}
	listeners, err := socks5service.LoadListeners(cfg)
	if err != nil {
		utils.FailWithI18n(c, "读取监听入口失败: "+err.Error(), "settings.socks5.api.listenerLoadFailed", map[string]any{"message": err.Error()})
		return
	}
	mappings, conflicts := socks5service.BuildDockerPortMappingsChecked(cfg, listeners)
	if len(conflicts) > 0 {
		parts := make([]string, 0, len(conflicts))
		for _, conflict := range conflicts {
			parts = append(parts, fmt.Sprintf("%d/%s (%s)", conflict.HostPort, conflict.Transport, strings.Join(conflict.ListenerIDs, ", ")))
		}
		detail := strings.Join(parts, "; ")
		utils.FailWithDataI18n(c, "检测到宿主机端口冲突: "+detail, gin.H{
			"publicHost": cfg.PublicHost,
			"mappings":   mappings,
			"conflicts":  conflicts,
		}, "settings.socks5.api.dockerPortConflict", map[string]any{"conflicts": detail})
		return
	}
	composeLines := make([]string, 0, len(mappings))
	flags := make([]string, 0, len(mappings))
	for _, m := range mappings {
		composeLines = append(composeLines, "  - \""+m.ComposeEntry+"\"")
		flags = append(flags, m.DockerFlag)
	}
	composeSnippet := ""
	if len(composeLines) > 0 {
		composeSnippet = "ports:\n" + strings.Join(composeLines, "\n")
	}
	utils.OkDetailedI18n(c, "Docker 端口映射已生成", gin.H{
		"publicHost":     cfg.PublicHost,
		"mappings":       mappings,
		"conflicts":      conflicts,
		"composeSnippet": composeSnippet,
		"dockerFlags":    strings.Join(flags, " "),
	}, "settings.socks5.api.dockerPortsLoaded", nil)
}

func GetGatewayListenerLinks(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if id == "" || len(id) > 32 {
		utils.FailWithI18n(c, "监听入口 ID 无效", "settings.socks5.api.invalidListener", nil)
		return
	}
	cfg, err := socks5service.LoadConfig()
	if err != nil {
		utils.FailWithI18n(c, "读取网关设置失败: "+err.Error(), "settings.socks5.api.loadFailed", map[string]any{"message": err.Error()})
		return
	}
	nodes, err := socks5service.MaterializeGatewayListenerLinks(cfg, id, c.Query("template"))
	if err != nil {
		utils.FailWithI18n(c, "导出监听节点链接失败: "+err.Error(), "settings.socks5.api.exportLinksFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "监听节点链接已生成", nodes, "settings.socks5.api.exportLinksLoaded", nil)
}

type gatewaySubscriptionRequest struct {
	Name             string   `json:"name"`
	Enabled          *bool    `json:"enabled"`
	ListenerIDs      []string `json:"listenerIds"`
	AccountIDs       []string `json:"accountIds"`
	NodeNameTemplate string   `json:"nodeNameTemplate"`
	ClashTemplate    string   `json:"clashTemplate"`
	SurgeTemplate    string   `json:"surgeTemplate"`
	ExpireType       int      `json:"expireType"`
	ExpireDays       int      `json:"expireDays"`
	ExpireAt         string   `json:"expireAt"`
}

func parseOptionalExpireAt(raw string) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return &parsed, nil
		}
	}
	return nil, errors.New("invalid expireAt time format; RFC3339 with timezone is required")
}

func sanitizeGatewaySubscriptionForDemo(sub models.GatewaySubscription) models.GatewaySubscription {
	if models.IsDemoMode() && len(sub.Token) > 8 {
		sub.Token = sub.Token[:4] + "••••••••" + sub.Token[len(sub.Token)-4:]
	}
	return sub
}

func ListGatewaySubscriptions(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	subs, err := models.ListGatewaySubscriptions()
	if err != nil {
		utils.FailWithI18n(c, "读取网关订阅失败: "+err.Error(), "settings.socks5.api.subscriptionLoadFailed", map[string]any{"message": err.Error()})
		return
	}
	result := make([]models.GatewaySubscription, 0, len(subs))
	for _, sub := range subs {
		result = append(result, sanitizeGatewaySubscriptionForDemo(sub))
	}
	utils.OkDetailedI18n(c, "网关订阅已加载", result, "settings.socks5.api.subscriptionsLoaded", nil)
}

func CreateGatewaySubscription(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	var req gatewaySubscriptionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.FailWithI18n(c, "参数错误: "+err.Error(), "settings.socks5.api.invalidRequest", nil)
		return
	}
	expireAt, err := parseOptionalExpireAt(req.ExpireAt)
	if err != nil {
		utils.FailWithI18n(c, "过期时间格式无效", "settings.socks5.api.invalidRequest", nil)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sub := &models.GatewaySubscription{
		Name:             req.Name,
		Enabled:          enabled,
		ListenerIDList:   req.ListenerIDs,
		AccountIDList:    req.AccountIDs,
		NodeNameTemplate: req.NodeNameTemplate,
		ClashTemplate:    req.ClashTemplate,
		SurgeTemplate:    req.SurgeTemplate,
		ExpireType:       req.ExpireType,
		ExpireDays:       req.ExpireDays,
		ExpireAt:         expireAt,
	}
	if err := sub.Create(); err != nil {
		utils.FailWithI18n(c, "创建网关订阅失败: "+err.Error(), "settings.socks5.api.subscriptionSaveFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "网关订阅已创建", *sub, "settings.socks5.api.subscriptionCreated", nil)
}

func UpdateGatewaySubscription(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		utils.FailWithI18n(c, "网关订阅 ID 无效", "settings.socks5.api.invalidRequest", nil)
		return
	}
	existing, err := models.GetGatewaySubscriptionByID(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			utils.FailWithCodeI18n(c, http.StatusNotFound, "网关订阅不存在", "settings.socks5.api.subscriptionNotFound", nil)
			return
		}
		utils.FailWithI18n(c, "读取网关订阅失败: "+err.Error(), "settings.socks5.api.subscriptionLoadFailed", map[string]any{"message": err.Error()})
		return
	}
	var req gatewaySubscriptionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.FailWithI18n(c, "参数错误: "+err.Error(), "settings.socks5.api.invalidRequest", nil)
		return
	}
	expireAt, err := parseOptionalExpireAt(req.ExpireAt)
	if err != nil {
		utils.FailWithI18n(c, "过期时间格式无效", "settings.socks5.api.invalidRequest", nil)
		return
	}
	existing.Name = req.Name
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	existing.ListenerIDList = req.ListenerIDs
	existing.AccountIDList = req.AccountIDs
	existing.NodeNameTemplate = req.NodeNameTemplate
	existing.ClashTemplate = req.ClashTemplate
	existing.SurgeTemplate = req.SurgeTemplate
	existing.ExpireType = req.ExpireType
	existing.ExpireDays = req.ExpireDays
	existing.ExpireAt = expireAt

	if err := existing.Update(); err != nil {
		utils.FailWithI18n(c, "更新网关订阅失败: "+err.Error(), "settings.socks5.api.subscriptionSaveFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "网关订阅已更新", *existing, "settings.socks5.api.subscriptionUpdated", nil)
}

func DeleteGatewaySubscription(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		utils.FailWithI18n(c, "网关订阅 ID 无效", "settings.socks5.api.invalidRequest", nil)
		return
	}
	if err := models.DeleteGatewaySubscription(id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			utils.FailWithCodeI18n(c, http.StatusNotFound, "网关订阅不存在", "settings.socks5.api.subscriptionNotFound", nil)
			return
		}
		utils.FailWithI18n(c, "删除网关订阅失败: "+err.Error(), "settings.socks5.api.subscriptionDeleteFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "网关订阅已删除", nil, "settings.socks5.api.subscriptionDeleted", nil)
}

func ResetGatewaySubscriptionToken(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		utils.FailWithI18n(c, "网关订阅 ID 无效", "settings.socks5.api.invalidRequest", nil)
		return
	}
	updated, err := models.ResetGatewaySubscriptionToken(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			utils.FailWithCodeI18n(c, http.StatusNotFound, "网关订阅不存在", "settings.socks5.api.subscriptionNotFound", nil)
			return
		}
		utils.FailWithI18n(c, "重置订阅 Token 失败: "+err.Error(), "settings.socks5.api.subscriptionSaveFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "网关订阅 Token 已重置", *updated, "settings.socks5.api.subscriptionTokenReset", nil)
}

func PreviewGatewaySubscription(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	var req struct {
		ListenerIDs      []string `json:"listenerIds"`
		AccountIDs       []string `json:"accountIds"`
		NodeNameTemplate string   `json:"nodeNameTemplate"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.FailWithI18n(c, "参数错误: "+err.Error(), "settings.socks5.api.invalidRequest", nil)
		return
	}
	cfg, err := socks5service.LoadConfig()
	if err != nil {
		utils.FailWithI18n(c, "读取网关设置失败: "+err.Error(), "settings.socks5.api.loadFailed", map[string]any{"message": err.Error()})
		return
	}
	nodes, err := socks5service.MaterializeSubscriptionNodes(cfg, req.ListenerIDs, req.AccountIDs, req.NodeNameTemplate)
	if err != nil {
		utils.FailWithI18n(c, "预览网关节点失败: "+err.Error(), "settings.socks5.api.exportLinksFailed", map[string]any{"message": err.Error()})
		return
	}
	if models.IsDemoMode() {
		for i := range nodes {
			nodes[i].Link = ""
		}
	}
	utils.OkDetailedI18n(c, "网关节点预览已生成", nodes, "settings.socks5.api.exportLinksLoaded", nil)
}

func buildGatewaySubscriptionTemplateConfig(clientType, clashTemplate, surgeTemplate string) (string, error) {
	clashPath, surgePath, err := getSyntheticTemplatePaths()
	if err != nil {
		return "", err
	}
	normalizedClient := strings.ToLower(strings.TrimSpace(clientType))
	usesClashTemplate := normalizedClient == "clash" || normalizedClient == "mihomo"
	usesSurgeTemplate := normalizedClient == "surge"
	if trimmed := strings.TrimSpace(clashTemplate); trimmed != "" {
		if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "..") {
			if usesClashTemplate {
				return "", errors.New("clash template must be a local template path")
			}
			utils.Warn("网关订阅包含无效 Clash 模板路径 %q，已为非 Clash 客户端忽略", trimmed)
		} else {
			clashPath = trimmed
		}
	}
	if trimmed := strings.TrimSpace(surgeTemplate); trimmed != "" {
		if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "..") {
			if usesSurgeTemplate {
				return "", errors.New("surge template must be a local template path")
			}
			utils.Warn("网关订阅包含无效 Surge 模板路径 %q，已为非 Surge 客户端忽略", trimmed)
		} else {
			surgePath = trimmed
		}
	}
	encoded, err := json.Marshal(map[string]string{
		"clash": clashPath,
		"surge": surgePath,
	})
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// GetGatewaySubscriptionClient serves /c/gateway?token=... across all SublinkPro client formats
// (Clash/Mihomo, Surge, V2Ray/URI Base64, Sing-box, Shadowrocket, Stash, Loon, etc.).
func GetGatewaySubscriptionClient(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	token := strings.ToLower(strings.TrimSpace(c.Query("token")))
	if token == "" {
		utils.Warn("网关订阅 token 为空")
		_, _ = c.Writer.WriteString("Not Found")
		return
	}
	clientType := resolveSubscriptionClient(c)
	sub, err := models.GetGatewaySubscriptionByToken(token)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			utils.Warn("查询网关订阅失败: %v", err)
		}
		prepared := buildSyntheticFallbackResponse(clientType, "无效的网关订阅链接")
		setResolvedSubscriptionName(c, prepared.SubName)
		dispatchPreparedClientResponse(c, prepared)
		return
	}
	if sub.IsExpired() {
		prepared := buildSyntheticFallbackResponse(clientType, "网关订阅已过期或已停用")
		setResolvedSubscriptionName(c, prepared.SubName)
		dispatchPreparedClientResponse(c, prepared)
		return
	}
	cfg, err := socks5service.LoadConfig()
	if err != nil {
		utils.Warn("加载网关配置失败: %v", err)
		prepared := buildSyntheticFallbackResponse(clientType, "网关配置不可用")
		setResolvedSubscriptionName(c, prepared.SubName)
		dispatchPreparedClientResponse(c, prepared)
		return
	}
	materialized, err := socks5service.MaterializeGatewaySubscription(cfg, *sub)
	if err != nil || len(materialized) == 0 {
		msg := "暂无可用的前置网关节点"
		if err != nil {
			utils.Warn("展开网关订阅 %d 失败: %v", sub.ID, err)
		}
		prepared := buildSyntheticFallbackResponse(clientType, msg)
		setResolvedSubscriptionName(c, prepared.SubName)
		dispatchPreparedClientResponse(c, prepared)
		return
	}

	nodes := make([]models.Node, 0, len(materialized))
	for idx, item := range materialized {
		nodes = append(nodes, models.Node{
			ID:       idx + 1,
			Name:     item.Name,
			LinkName: item.Name,
			Link:     item.Link,
			Protocol: protocol.GetProtocolFromLink(item.Link),
			Source:   "gateway",
		})
	}
	tmplConfig, err := buildGatewaySubscriptionTemplateConfig(clientType, sub.ClashTemplate, sub.SurgeTemplate)
	if err != nil {
		utils.Warn("构建网关订阅模板配置失败: %v", err)
		prepared := buildSyntheticFallbackResponse(clientType, "网关模板初始化失败")
		setResolvedSubscriptionName(c, prepared.SubName)
		dispatchPreparedClientResponse(c, prepared)
		return
	}

	sub.RecordAccessAsync()
	prepared := preparedClientResponse{
		ClientType: clientType,
		Mode:       clientResponseNormal,
		Subscription: models.Subcription{
			Name:                  sub.Name,
			Config:                tmplConfig,
			Nodes:                 nodes,
			RefreshUsageOnRequest: false,
		},
		SubName:          sub.Name,
		FallbackIdentity: fallbackIdentityOriginalEnvelope,
	}
	setResolvedSubscriptionName(c, prepared.SubName)
	dispatchPreparedClientResponse(c, prepared)
}

func QuickCreateGatewayRelay(c *gin.Context) {
	if !requireSocks5Admin(c) {
		return
	}
	var req socks5service.QuickRelayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.FailWithI18n(c, "参数错误: "+err.Error(), "settings.socks5.api.invalidRequest", nil)
		return
	}
	result, err := socks5service.QuickCreateRelay(req)
	if err != nil {
		utils.FailWithI18n(c, "创建一键中转失败: "+err.Error(), "settings.socks5.api.quickRelayFailed", map[string]any{"message": err.Error()})
		return
	}
	utils.OkDetailedI18n(c, "一键中转已创建", result, "settings.socks5.api.quickRelayCreated", nil)
}
