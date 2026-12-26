package socks5

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"sublink/models"
)

const (
	settingAccounts = "socks5_accounts"
	maxAccounts     = 128
)

var (
	accountIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	accountsMu       sync.Mutex
)

// Account is an independently authenticated gateway identity bound to a routing profile.
// A single account carries protocol-compatible secrets (Password, UUID, SS-2022 PSKs)
// so it can be exposed across VLESS Reality, Shadowsocks, Hysteria2, and SOCKS5/HTTP listeners.
type Account struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"displayName,omitempty"`
	Password     string `json:"-"`
	UUID         string `json:"-"`
	SS2022Key128 string `json:"-"`
	SS2022Key256 string `json:"-"`
	ProfileID    string `json:"profileId"`
	Enabled      bool   `json:"enabled"`
}

func (a Account) EffectiveDisplayName() string {
	if strings.TrimSpace(a.DisplayName) != "" {
		return strings.TrimSpace(a.DisplayName)
	}
	if strings.TrimSpace(a.Username) != "" {
		return strings.TrimSpace(a.Username)
	}
	return a.ID
}

type storedAccount struct {
	ID                    string `json:"id"`
	Username              string `json:"username"`
	DisplayName           string `json:"displayName,omitempty"`
	EncryptedPassword     string `json:"password"`
	EncryptedUUID         string `json:"uuid,omitempty"`
	EncryptedSS2022Key128 string `json:"ss2022Key128,omitempty"`
	EncryptedSS2022Key256 string `json:"ss2022Key256,omitempty"`
	ProfileID             string `json:"profileId"`
	Enabled               bool   `json:"enabled"`
}

// PublicAccount is safe for API responses and never exposes raw secrets.
type PublicAccount struct {
	ID              string `json:"id"`
	Username        string `json:"username"`
	DisplayName     string `json:"displayName,omitempty"`
	ProfileID       string `json:"profileId"`
	Enabled         bool   `json:"enabled"`
	HasPassword     bool   `json:"hasPassword"`
	MaskedPassword  string `json:"maskedPassword,omitempty"`
	HasUUID         bool   `json:"hasUuid"`
	MaskedUUID      string `json:"maskedUuid,omitempty"`
	HasSS2022Key128 bool   `json:"hasSs2022Key128"`
	HasSS2022Key256 bool   `json:"hasSs2022Key256"`
}

func maskShortSecret(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 8 {
		return "••••••••"
	}
	return trimmed[:4] + "••••" + trimmed[len(trimmed)-4:]
}

func accountToPublic(account Account) PublicAccount {
	masked := ""
	if account.Password != "" {
		masked = "••••••••"
	}
	return PublicAccount{
		ID: account.ID, Username: account.Username, DisplayName: account.DisplayName,
		ProfileID: account.ProfileID, Enabled: account.Enabled,
		HasPassword: account.Password != "", MaskedPassword: masked,
		HasUUID: account.UUID != "", MaskedUUID: maskShortSecret(account.UUID),
		HasSS2022Key128: account.SS2022Key128 != "",
		HasSS2022Key256: account.SS2022Key256 != "",
	}
}

func ensureAccountProtocolSecrets(account *Account) (bool, error) {
	changed := false
	if strings.TrimSpace(account.UUID) == "" {
		uid, err := GenerateUUID()
		if err != nil {
			return false, err
		}
		account.UUID = uid
		changed = true
	}
	if strings.TrimSpace(account.SS2022Key128) == "" {
		key, err := GenerateSS2022Key(16)
		if err != nil {
			return false, err
		}
		account.SS2022Key128 = key
		changed = true
	}
	if strings.TrimSpace(account.SS2022Key256) == "" {
		key, err := GenerateSS2022Key(32)
		if err != nil {
			return false, err
		}
		account.SS2022Key256 = key
		changed = true
	}
	return changed, nil
}

func normalizeAccountFields(account Account) (Account, error) {
	account.ID = strings.ToLower(strings.TrimSpace(account.ID))
	account.Username = strings.TrimSpace(account.Username)
	account.DisplayName = strings.TrimSpace(account.DisplayName)
	account.ProfileID = strings.ToLower(strings.TrimSpace(account.ProfileID))
	account.UUID = strings.TrimSpace(account.UUID)
	account.SS2022Key128 = strings.TrimSpace(account.SS2022Key128)
	account.SS2022Key256 = strings.TrimSpace(account.SS2022Key256)
	if account.ProfileID == "" {
		account.ProfileID = defaultProfileID
	}
	if !accountIDPattern.MatchString(account.ID) {
		return account, errors.New("SOCKS5 account ID must start with a letter or digit and contain only lowercase letters, digits, underscores, or hyphens")
	}
	if account.Username == "" || len(account.Username) > 255 {
		return account, errors.New("SOCKS5 account username must contain 1-255 bytes")
	}
	if len(account.DisplayName) > 64 {
		return account, errors.New("gateway account display name must be at most 64 bytes")
	}
	if strings.ContainsAny(account.Username, "@\x00") {
		return account, errors.New("SOCKS5 account username cannot contain @ or NUL")
	}
	if account.Password == "" || len(account.Password) > 255 {
		return account, errors.New("SOCKS5 account password must contain 1-255 bytes")
	}
	if account.SS2022Key128 != "" {
		canonical, err := canonicalizeBase64Key(account.SS2022Key128, 16)
		if err != nil {
			return account, fmt.Errorf("invalid SS-2022 128-bit user key: %w", err)
		}
		account.SS2022Key128 = canonical
	}
	if account.SS2022Key256 != "" {
		canonical, err := canonicalizeBase64Key(account.SS2022Key256, 32)
		if err != nil {
			return account, fmt.Errorf("invalid SS-2022 256-bit user key: %w", err)
		}
		account.SS2022Key256 = canonical
	}
	return account, nil
}

func normalizeAccount(base Config, account Account) (Account, error) {
	account, err := normalizeAccountFields(account)
	if err != nil {
		return account, err
	}
	if strings.EqualFold(account.Username, strings.TrimSpace(base.Username)) {
		return account, errors.New("SOCKS5 account username conflicts with the legacy gateway username")
	}
	profiles, err := newRoutingProfileStore(base)
	if err != nil {
		return account, err
	}
	if _, _, ok := profiles.resolve(account.ProfileID); !ok {
		return account, errors.New("SOCKS5 account routing profile was not found or is disabled")
	}
	return account, nil
}

// loadAccountsRaw reads and decrypts persisted accounts without mutating storage.
func loadAccountsRaw() ([]Account, bool, error) {
	value, err := models.GetSetting(settingAccounts)
	if err != nil || strings.TrimSpace(value) == "" {
		return []Account{}, false, nil
	}
	var stored []storedAccount
	if err := json.Unmarshal([]byte(value), &stored); err != nil {
		return nil, false, fmt.Errorf("invalid SOCKS5 accounts: %w", err)
	}
	if len(stored) > maxAccounts {
		return nil, false, fmt.Errorf("SOCKS5 accounts exceed the limit of %d", maxAccounts)
	}
	accounts := make([]Account, 0, len(stored))
	seenIDs := make(map[string]struct{}, len(stored))
	seenUsers := make(map[string]struct{}, len(stored))
	needsSave := false
	for _, item := range stored {
		password, decryptErr := models.DecryptLocalSecret(item.EncryptedPassword)
		if decryptErr != nil {
			return nil, false, fmt.Errorf("decrypt SOCKS5 account %q password: %w", item.ID, decryptErr)
		}
		uid, err := decryptOptionalSecret(item.EncryptedUUID)
		if err != nil {
			return nil, false, fmt.Errorf("decrypt gateway account %q uuid: %w", item.ID, err)
		}
		k128, err := decryptOptionalSecret(item.EncryptedSS2022Key128)
		if err != nil {
			return nil, false, fmt.Errorf("decrypt gateway account %q ss2022Key128: %w", item.ID, err)
		}
		k256, err := decryptOptionalSecret(item.EncryptedSS2022Key256)
		if err != nil {
			return nil, false, fmt.Errorf("decrypt gateway account %q ss2022Key256: %w", item.ID, err)
		}
		account, normalizeErr := normalizeAccountFields(Account{
			ID: item.ID, Username: item.Username, DisplayName: item.DisplayName,
			Password: password, UUID: uid, SS2022Key128: k128, SS2022Key256: k256,
			ProfileID: item.ProfileID, Enabled: item.Enabled,
		})
		if normalizeErr != nil {
			return nil, false, fmt.Errorf("invalid SOCKS5 account %q: %w", item.ID, normalizeErr)
		}
		if (k128 != "" && account.SS2022Key128 != k128) || (k256 != "" && account.SS2022Key256 != k256) {
			needsSave = true
		}
		backfilled, backfillErr := ensureAccountProtocolSecrets(&account)
		if backfillErr != nil {
			return nil, false, fmt.Errorf("generate protocol secrets for account %q: %w", item.ID, backfillErr)
		}
		if backfilled {
			needsSave = true
		}
		usernameKey := strings.ToLower(account.Username)
		if _, exists := seenIDs[account.ID]; exists {
			return nil, false, fmt.Errorf("duplicate SOCKS5 account ID %q", account.ID)
		}
		if _, exists := seenUsers[usernameKey]; exists {
			return nil, false, fmt.Errorf("duplicate SOCKS5 account username %q", account.Username)
		}
		seenIDs[account.ID] = struct{}{}
		seenUsers[usernameKey] = struct{}{}
		accounts = append(accounts, account)
	}
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].ID < accounts[j].ID })
	return accounts, needsSave, nil
}

// loadAccountsLocked must be called while holding accountsMu.
func loadAccountsLocked() ([]Account, error) {
	accounts, needsSave, err := loadAccountsRaw()
	if err != nil {
		return nil, err
	}
	if needsSave {
		if err := saveAccounts(accounts); err != nil {
			return nil, fmt.Errorf("save backfilled gateway account secrets: %w", err)
		}
	}
	return accounts, nil
}

func loadAccounts(_ Config) ([]Account, error) {
	accounts, needsSave, err := loadAccountsRaw()
	if err != nil {
		return nil, err
	}
	if !needsSave {
		return accounts, nil
	}
	// Serialize legacy backfill under accountsMu and re-read fresh storage so a concurrent
	// Create/Update/Delete can never be overwritten by an older snapshot.
	accountsMu.Lock()
	defer accountsMu.Unlock()
	return loadAccountsLocked()
}

func validateAccountsForEnabledListeners(base Config, accounts []Account) error {
	listeners, err := LoadListeners(base)
	if err != nil {
		return err
	}
	for _, spec := range listeners {
		if !spec.Enabled {
			continue
		}
		handler, ok := getInboundProtocol(spec.Protocol)
		if !ok {
			continue
		}
		if err := handler.ValidateAccounts(spec, accounts); err != nil {
			return err
		}
	}
	return nil
}

// RestoreAccounts persists a previous account snapshot under accountsMu for rollback on reload failure.
func RestoreAccounts(accounts []Account) error {
	accountsMu.Lock()
	defer accountsMu.Unlock()
	return saveAccounts(accounts)
}

func saveAccounts(accounts []Account) error {
	stored := make([]storedAccount, 0, len(accounts))
	for _, account := range accounts {
		encrypted, err := models.EncryptLocalSecret(account.Password)
		if err != nil {
			return fmt.Errorf("encrypt SOCKS5 account %q password: %w", account.ID, err)
		}
		encUUID, err := encryptOptionalSecret(account.UUID)
		if err != nil {
			return fmt.Errorf("encrypt gateway account %q uuid: %w", account.ID, err)
		}
		encK128, err := encryptOptionalSecret(account.SS2022Key128)
		if err != nil {
			return fmt.Errorf("encrypt gateway account %q ss2022Key128: %w", account.ID, err)
		}
		encK256, err := encryptOptionalSecret(account.SS2022Key256)
		if err != nil {
			return fmt.Errorf("encrypt gateway account %q ss2022Key256: %w", account.ID, err)
		}
		stored = append(stored, storedAccount{
			ID: account.ID, Username: account.Username, DisplayName: account.DisplayName,
			EncryptedPassword: encrypted, EncryptedUUID: encUUID,
			EncryptedSS2022Key128: encK128, EncryptedSS2022Key256: encK256,
			ProfileID: account.ProfileID, Enabled: account.Enabled,
		})
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return models.SetSetting(settingAccounts, string(encoded))
}

// LoadAccounts returns all gateway accounts with decrypted secrets (internal/server use only).
func LoadAccounts(base Config) ([]Account, error) {
	return loadAccounts(base)
}

func ListAccounts(base Config) ([]PublicAccount, error) {
	accounts, err := loadAccounts(base)
	if err != nil {
		return nil, err
	}
	result := make([]PublicAccount, 0, len(accounts))
	for _, account := range accounts {
		result = append(result, accountToPublic(account))
	}
	return result, nil
}

func CreateAccount(base Config, input Account) (PublicAccount, error) {
	accountsMu.Lock()
	defer accountsMu.Unlock()
	accounts, err := loadAccountsLocked()
	if err != nil {
		return PublicAccount{}, err
	}
	if len(accounts) >= maxAccounts {
		return PublicAccount{}, fmt.Errorf("SOCKS5 accounts are limited to %d", maxAccounts)
	}
	if strings.TrimSpace(input.Password) == "" {
		generated, genErr := GenerateStrongPassword(20)
		if genErr != nil {
			return PublicAccount{}, genErr
		}
		input.Password = generated
	}
	if _, genErr := ensureAccountProtocolSecrets(&input); genErr != nil {
		return PublicAccount{}, genErr
	}
	normalized, err := normalizeAccount(base, input)
	if err != nil {
		return PublicAccount{}, err
	}
	for _, account := range accounts {
		if account.ID == normalized.ID {
			return PublicAccount{}, errors.New("SOCKS5 account ID already exists")
		}
		if strings.EqualFold(account.Username, normalized.Username) {
			return PublicAccount{}, errors.New("SOCKS5 account username already exists")
		}
		if normalized.UUID != "" && strings.EqualFold(account.UUID, normalized.UUID) {
			return PublicAccount{}, errors.New("gateway account UUID already exists")
		}
	}
	accounts = append(accounts, normalized)
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].ID < accounts[j].ID })
	if err := validateAccountsForEnabledListeners(base, accounts); err != nil {
		return PublicAccount{}, err
	}
	if err := saveAccounts(accounts); err != nil {
		return PublicAccount{}, err
	}
	return accountToPublic(normalized), nil
}

func UpdateAccount(base Config, id string, input Account, clearPassword bool) (PublicAccount, error) {
	accountsMu.Lock()
	defer accountsMu.Unlock()
	id = strings.ToLower(strings.TrimSpace(id))
	accounts, err := loadAccountsLocked()
	if err != nil {
		return PublicAccount{}, err
	}
	index := -1
	for i := range accounts {
		if accounts[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return PublicAccount{}, errors.New("SOCKS5 account was not found")
	}
	input.ID = id
	if clearPassword {
		return PublicAccount{}, errors.New("SOCKS5 account password cannot be cleared")
	}
	if input.Password == "" {
		input.Password = accounts[index].Password
	}
	if strings.TrimSpace(input.UUID) == "" {
		input.UUID = accounts[index].UUID
	}
	if strings.TrimSpace(input.SS2022Key128) == "" {
		input.SS2022Key128 = accounts[index].SS2022Key128
	}
	if strings.TrimSpace(input.SS2022Key256) == "" {
		input.SS2022Key256 = accounts[index].SS2022Key256
	}
	if _, genErr := ensureAccountProtocolSecrets(&input); genErr != nil {
		return PublicAccount{}, genErr
	}
	normalized, err := normalizeAccount(base, input)
	if err != nil {
		return PublicAccount{}, err
	}
	for i, account := range accounts {
		if i != index && strings.EqualFold(account.Username, normalized.Username) {
			return PublicAccount{}, errors.New("SOCKS5 account username already exists")
		}
		if i != index && normalized.UUID != "" && strings.EqualFold(account.UUID, normalized.UUID) {
			return PublicAccount{}, errors.New("gateway account UUID already exists")
		}
	}
	accounts[index] = normalized
	if err := validateAccountsForEnabledListeners(base, accounts); err != nil {
		return PublicAccount{}, err
	}
	if err := saveAccounts(accounts); err != nil {
		return PublicAccount{}, err
	}
	return accountToPublic(normalized), nil
}

func DeleteAccount(base Config, id string) error {
	accountsMu.Lock()
	defer accountsMu.Unlock()
	id = strings.ToLower(strings.TrimSpace(id))
	accounts, err := loadAccountsLocked()
	if err != nil {
		return err
	}
	result := make([]Account, 0, len(accounts))
	found := false
	for _, account := range accounts {
		if account.ID == id {
			found = true
			continue
		}
		result = append(result, account)
	}
	if !found {
		return errors.New("SOCKS5 account was not found")
	}
	if err := validateAccountsForEnabledListeners(base, result); err != nil {
		return err
	}
	return saveAccounts(result)
}

func RoutingProfileReferencedByAccount(base Config, profileID string) (bool, error) {
	accounts, err := loadAccounts(base)
	if err != nil {
		return false, err
	}
	profileID = strings.ToLower(strings.TrimSpace(profileID))
	for _, account := range accounts {
		if account.ProfileID == profileID {
			return true, nil
		}
	}
	return false, nil
}

type accountStore struct {
	mu        sync.RWMutex
	accounts  map[string]Account
	byIDMap   map[string]Account
	byUUIDMap map[string]Account
}

func newAccountStore(base Config) (*accountStore, error) {
	accounts, err := loadAccounts(base)
	if err != nil {
		return nil, err
	}
	store := &accountStore{}
	store.replace(accounts)
	return store, nil
}

func (s *accountStore) replace(accounts []Account) {
	mapped := make(map[string]Account, len(accounts))
	byID := make(map[string]Account, len(accounts))
	byUUID := make(map[string]Account, len(accounts))
	for _, account := range accounts {
		mapped[account.Username] = account
		byID[account.ID] = account
		if uid := strings.ToLower(strings.TrimSpace(account.UUID)); uid != "" {
			byUUID[uid] = account
		}
	}
	s.mu.Lock()
	s.accounts = mapped
	s.byIDMap = byID
	s.byUUIDMap = byUUID
	s.mu.Unlock()
}

func (s *accountStore) byID(id string) (Account, bool) {
	s.mu.RLock()
	account, ok := s.byIDMap[strings.ToLower(strings.TrimSpace(id))]
	s.mu.RUnlock()
	return account, ok
}

func (s *accountStore) byUUID(uid string) (Account, bool) {
	s.mu.RLock()
	account, ok := s.byUUIDMap[strings.ToLower(strings.TrimSpace(uid))]
	s.mu.RUnlock()
	return account, ok
}

func (s *accountStore) byUsername(username string) (Account, bool) {
	s.mu.RLock()
	account, ok := s.accounts[username]
	s.mu.RUnlock()
	return account, ok
}

func (s *accountStore) authenticate(username string, password []byte) (account Account, found bool, authenticated bool) {
	s.mu.RLock()
	account, found = s.accounts[username]
	s.mu.RUnlock()
	if !found || !account.Enabled {
		return account, found, false
	}
	if subtle.ConstantTimeCompare(password, []byte(account.Password)) != 1 {
		return account, true, false
	}
	return account, true, true
}
