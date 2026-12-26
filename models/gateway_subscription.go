package models

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sublink/cache"
	"sublink/database"
	"sublink/utils"
	"sync"
	"time"

	"gorm.io/gorm"
)

// GatewaySubscription stores a token-gated subscription that dynamically materializes
// proxy nodes from enabled Proxy Relay Gateway listeners × accounts/profiles.
type GatewaySubscription struct {
	ID               int        `gorm:"primaryKey;autoIncrement" json:"id"`
	Name             string     `gorm:"size:100;not null" json:"name"`
	Token            string     `gorm:"uniqueIndex;size:64;not null" json:"token"`
	Enabled          bool       `json:"enabled"`
	ListenerIDs      string     `gorm:"type:text" json:"-"`
	AccountIDs       string     `gorm:"type:text" json:"-"`
	ListenerIDList   []string   `gorm:"-" json:"listenerIds"`
	AccountIDList    []string   `gorm:"-" json:"accountIds"`
	NodeNameTemplate string     `gorm:"size:128" json:"nodeNameTemplate"`
	ClashTemplate    string     `gorm:"size:255" json:"clashTemplate"`
	SurgeTemplate    string     `gorm:"size:255" json:"surgeTemplate"`
	ExpireType       int        `gorm:"default:0" json:"expireType"`
	ExpireDays       int        `gorm:"default:0" json:"expireDays"`
	ExpireAt         *time.Time `json:"expireAt"`
	AccessCount      int        `gorm:"default:0" json:"accessCount"`
	LastAccessAt     *time.Time `json:"lastAccessAt"`
	CreatedAt        time.Time  `gorm:"autoCreateTime" json:"createdAt"`
	UpdatedAt        time.Time  `gorm:"autoUpdateTime" json:"updatedAt"`
}

var (
	gatewaySubCache          *cache.MapCache[int, GatewaySubscription]
	gatewaySubCacheRefreshMu sync.Mutex
)

func init() {
	gatewaySubCache = cache.NewMapCache(func(s GatewaySubscription) int { return s.ID })
	gatewaySubCache.AddIndex("token", func(s GatewaySubscription) string { return strings.ToLower(s.Token) })
}

func hydrateGatewaySubscription(sub GatewaySubscription) GatewaySubscription {
	sub.ListenerIDList = decodeGatewayIDList(sub.ListenerIDs)
	sub.AccountIDList = decodeGatewayIDList(sub.AccountIDs)
	return sub
}

func decodeGatewayIDList(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var ids []string
	if err := json.Unmarshal([]byte(trimmed), &ids); err != nil {
		return []string{}
	}
	return normalizeGatewayIDList(ids)
}

func encodeGatewayIDList(ids []string) string {
	normalized := normalizeGatewayIDList(ids)
	encoded, _ := json.Marshal(normalized)
	return string(encoded)
}

func normalizeGatewayIDList(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// InitGatewaySubscriptionCache loads all gateway subscriptions into the in-memory cache.
func InitGatewaySubscriptionCache() error {
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	if database.DB == nil {
		gatewaySubCache.LoadAll(nil)
		return nil
	}
	var subs []GatewaySubscription
	if err := database.DB.Find(&subs).Error; err != nil {
		return err
	}
	hydrated := make([]GatewaySubscription, 0, len(subs))
	for _, sub := range subs {
		hydrated = append(hydrated, hydrateGatewaySubscription(sub))
	}
	gatewaySubCache.LoadAll(hydrated)
	cache.Manager.Register("gateway_subscriptions", gatewaySubCache)
	utils.Info("网关订阅缓存初始化完成，共加载 %d 条记录", gatewaySubCache.Count())
	return nil
}

func (s *GatewaySubscription) prepareForSave(recomputeExpireDays bool) error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || len(s.Name) > 100 {
		return errors.New("gateway subscription name must contain 1-100 bytes")
	}
	s.Token = strings.ToLower(strings.TrimSpace(s.Token))
	if s.Token == "" {
		token, err := GenerateToken()
		if err != nil {
			return err
		}
		s.Token = token
	}
	if len(s.Token) < 8 || len(s.Token) > 64 {
		return errors.New("gateway subscription token must contain 8-64 characters")
	}
	s.NodeNameTemplate = strings.TrimSpace(s.NodeNameTemplate)
	if len(s.NodeNameTemplate) > 128 {
		return errors.New("node name template must be at most 128 bytes")
	}
	s.ClashTemplate = strings.TrimSpace(s.ClashTemplate)
	s.SurgeTemplate = strings.TrimSpace(s.SurgeTemplate)
	if err := validateGatewayTemplatePath(s.ClashTemplate, "clash"); err != nil {
		return err
	}
	if err := validateGatewayTemplatePath(s.SurgeTemplate, "surge"); err != nil {
		return err
	}
	s.ListenerIDList = normalizeGatewayIDList(s.ListenerIDList)
	s.AccountIDList = normalizeGatewayIDList(s.AccountIDList)
	s.ListenerIDs = encodeGatewayIDList(s.ListenerIDList)
	s.AccountIDs = encodeGatewayIDList(s.AccountIDList)

	switch s.ExpireType {
	case ExpireTypeNever:
		s.ExpireDays = 0
		s.ExpireAt = nil
	case ExpireTypeDays:
		if s.ExpireDays <= 0 {
			return errors.New("expire days must be greater than 0")
		}
		if recomputeExpireDays || s.ExpireAt == nil || s.ExpireAt.IsZero() {
			target := time.Now().AddDate(0, 0, s.ExpireDays)
			s.ExpireAt = &target
		}
	case ExpireTypeDateTime:
		if s.ExpireAt == nil || s.ExpireAt.IsZero() {
			return errors.New("expire timestamp is required")
		}
		s.ExpireDays = 0
	default:
		return errors.New("invalid expire type")
	}
	return nil
}

func validateGatewayTemplatePath(raw, kind string) error {
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, "://") {
		return errors.New("gateway " + kind + " template must be a local template path, remote URLs are not allowed")
	}
	if strings.Contains(raw, "..") {
		return errors.New("gateway " + kind + " template path cannot contain parent directory traversal")
	}
	return nil
}

// IsExpired reports whether this gateway subscription is disabled or past its expiry time.
func (s *GatewaySubscription) IsExpired() bool {
	if !s.Enabled {
		return true
	}
	if s.ExpireType == ExpireTypeNever || s.ExpireAt == nil || s.ExpireAt.IsZero() {
		return false
	}
	return time.Now().After(*s.ExpireAt)
}

func (s *GatewaySubscription) Create() error {
	if err := s.prepareForSave(true); err != nil {
		return err
	}
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	if err := database.DB.Create(s).Error; err != nil {
		return err
	}
	hydrated := hydrateGatewaySubscription(*s)
	*s = hydrated
	gatewaySubCache.Set(hydrated.ID, hydrated)
	return nil
}

func (s *GatewaySubscription) Update() error {
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	var current GatewaySubscription
	if err := database.DB.First(&current, s.ID).Error; err != nil {
		return err
	}
	// Never overwrite token during ordinary updates; token rotation belongs strictly to ResetGatewaySubscriptionToken.
	s.Token = current.Token
	recomputeExpireDays := false
	if s.ExpireType == ExpireTypeDays {
		if current.ExpireType != ExpireTypeDays || current.ExpireDays != s.ExpireDays || current.ExpireAt == nil || current.ExpireAt.IsZero() {
			recomputeExpireDays = true
		} else {
			preserved := *current.ExpireAt
			s.ExpireAt = &preserved
		}
	}
	if err := s.prepareForSave(recomputeExpireDays); err != nil {
		return err
	}
	s.UpdatedAt = time.Now()
	if err := database.DB.Model(s).Select(
		"name", "enabled", "listener_ids", "account_ids",
		"node_name_template", "clash_template", "surge_template",
		"expire_type", "expire_days", "expire_at", "updated_at",
	).Updates(s).Error; err != nil {
		return err
	}
	var saved GatewaySubscription
	if err := database.DB.First(&saved, s.ID).Error; err != nil {
		return err
	}
	hydrated := hydrateGatewaySubscription(saved)
	*s = hydrated
	gatewaySubCache.Set(hydrated.ID, hydrated)
	return nil
}

func DeleteGatewaySubscription(id int) error {
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	res := database.DB.Delete(&GatewaySubscription{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	gatewaySubCache.Delete(id)
	return nil
}

// RenameGatewaySubscriptionListenerID replaces references to oldID with newID across all
// persisted gateway subscriptions in a single transaction, returning each affected
// subscription's original listener ID list so callers can roll back exactly on apply failure.
func RenameGatewaySubscriptionListenerID(oldID, newID string) (map[int][]string, error) {
	oldID = strings.ToLower(strings.TrimSpace(oldID))
	newID = strings.ToLower(strings.TrimSpace(newID))
	if oldID == "" || newID == "" || oldID == newID {
		return nil, nil
	}
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	if database.DB == nil {
		return nil, nil
	}
	var rows []GatewaySubscription
	if err := database.DB.Order("id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	previous := make(map[int][]string)
	updated := make([]GatewaySubscription, 0)
	now := time.Now()
	for _, row := range rows {
		orig := decodeGatewayIDList(row.ListenerIDs)
		changed := false
		replaced := make([]string, 0, len(orig))
		for _, id := range orig {
			if id == oldID {
				replaced = append(replaced, newID)
				changed = true
			} else {
				replaced = append(replaced, id)
			}
		}
		if !changed {
			continue
		}
		previous[row.ID] = orig
		row.ListenerIDList = normalizeGatewayIDList(replaced)
		row.ListenerIDs = encodeGatewayIDList(row.ListenerIDList)
		row.UpdatedAt = now
		updated = append(updated, row)
	}
	if len(updated) == 0 {
		return nil, nil
	}
	if err := database.DB.Transaction(func(tx *gorm.DB) error {
		for _, row := range updated {
			if err := tx.Model(&GatewaySubscription{}).Where("id = ?", row.ID).Updates(map[string]any{
				"listener_ids": row.ListenerIDs,
				"updated_at":   row.UpdatedAt,
			}).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, row := range updated {
		gatewaySubCache.Set(row.ID, hydrateGatewaySubscription(row))
	}
	return previous, nil
}

// RestoreGatewaySubscriptionListenerIDs restores listener ID lists captured before a failed rename.
func RestoreGatewaySubscriptionListenerIDs(previous map[int][]string) error {
	if len(previous) == 0 {
		return nil
	}
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	if database.DB == nil {
		return nil
	}
	ids := make([]int, 0, len(previous))
	for id := range previous {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	now := time.Now()
	encodedByID := make(map[int]string, len(ids))
	for _, id := range ids {
		encodedByID[id] = encodeGatewayIDList(previous[id])
	}
	if err := database.DB.Transaction(func(tx *gorm.DB) error {
		for _, id := range ids {
			if err := tx.Model(&GatewaySubscription{}).Where("id = ?", id).Updates(map[string]any{
				"listener_ids": encodedByID[id],
				"updated_at":   now,
			}).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var refreshed []GatewaySubscription
	if err := database.DB.Where("id IN ?", ids).Find(&refreshed).Error; err != nil {
		return err
	}
	for _, row := range refreshed {
		gatewaySubCache.Set(row.ID, hydrateGatewaySubscription(row))
	}
	return nil
}

func ResetGatewaySubscriptionToken(id int) (*GatewaySubscription, error) {
	token, err := GenerateToken()
	if err != nil {
		return nil, err
	}
	gatewaySubCacheRefreshMu.Lock()
	defer gatewaySubCacheRefreshMu.Unlock()
	var saved GatewaySubscription
	if err := database.DB.First(&saved, id).Error; err != nil {
		return nil, err
	}
	if err := database.DB.Model(&saved).Updates(map[string]any{
		"token":      token,
		"updated_at": time.Now(),
	}).Error; err != nil {
		return nil, err
	}
	saved.Token = token
	hydrated := hydrateGatewaySubscription(saved)
	gatewaySubCache.Set(hydrated.ID, hydrated)
	return &hydrated, nil
}

func ListGatewaySubscriptions() ([]GatewaySubscription, error) {
	items := gatewaySubCache.GetAll()
	if len(items) == 0 && database.DB != nil {
		var rows []GatewaySubscription
		if err := database.DB.Order("id ASC").Find(&rows).Error; err != nil {
			return nil, err
		}
		items = make([]GatewaySubscription, 0, len(rows))
		for _, row := range rows {
			hydrated := hydrateGatewaySubscription(row)
			gatewaySubCache.Set(hydrated.ID, hydrated)
			items = append(items, hydrated)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

func GetGatewaySubscriptionByID(id int) (*GatewaySubscription, error) {
	if sub, ok := gatewaySubCache.Get(id); ok {
		hydrated := hydrateGatewaySubscription(sub)
		return &hydrated, nil
	}
	if database.DB == nil {
		return nil, gorm.ErrRecordNotFound
	}
	var sub GatewaySubscription
	if err := database.DB.First(&sub, id).Error; err != nil {
		return nil, err
	}
	hydrated := hydrateGatewaySubscription(sub)
	gatewaySubCache.Set(hydrated.ID, hydrated)
	return &hydrated, nil
}

func GetGatewaySubscriptionByToken(token string) (*GatewaySubscription, error) {
	normalized := strings.ToLower(strings.TrimSpace(token))
	if normalized == "" {
		return nil, gorm.ErrRecordNotFound
	}
	matches := gatewaySubCache.GetByIndex("token", normalized)
	if len(matches) > 0 {
		hydrated := hydrateGatewaySubscription(matches[0])
		return &hydrated, nil
	}
	if database.DB == nil {
		return nil, gorm.ErrRecordNotFound
	}
	var sub GatewaySubscription
	if err := database.DB.Where("LOWER(token) = ?", normalized).First(&sub).Error; err != nil {
		return nil, err
	}
	hydrated := hydrateGatewaySubscription(sub)
	gatewaySubCache.Set(hydrated.ID, hydrated)
	return &hydrated, nil
}

func (s *GatewaySubscription) RecordAccessAsync() {
	id := s.ID
	db := database.DB
	if db == nil || id <= 0 {
		return
	}
	go func() {
		now := time.Now()
		if err := db.Model(&GatewaySubscription{}).Where("id = ?", id).Updates(map[string]any{
			"access_count":   gorm.Expr("access_count + 1"),
			"last_access_at": now,
		}).Error; err != nil {
			return
		}
		gatewaySubCacheRefreshMu.Lock()
		defer gatewaySubCacheRefreshMu.Unlock()
		var saved GatewaySubscription
		if err := db.First(&saved, id).Error; err == nil {
			gatewaySubCache.Set(saved.ID, hydrateGatewaySubscription(saved))
		}
	}()
}
