package socks5

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sublink/models"
	"sublink/utils"

	"github.com/metacubex/mihomo/constant"
)

const (
	settingEnabled                      = "socks5_enabled"
	settingListenAddress                = "socks5_listen_address"
	settingPort                         = "socks5_port"
	settingUsername                     = "socks5_username"
	settingPassword                     = "socks5_password"
	settingNodeID                       = "socks5_node_id"
	settingSelection                    = "socks5_selection"
	settingRequireAuth                  = "socks5_require_auth"
	settingMaxAttempts                  = "socks5_max_attempts"
	settingDialTimeoutSeconds           = "socks5_dial_timeout_seconds"
	settingFailureCooldownSeconds       = "socks5_failure_cooldown_seconds"
	settingSpecificFallback             = "socks5_specific_fallback"
	settingMaxConnections               = "socks5_max_connections"
	settingMaxConnectionsPerClient      = "socks5_max_connections_per_client"
	settingIdleTimeoutSeconds           = "socks5_idle_timeout_seconds"
	settingMaxConnectionDurationSeconds = "socks5_max_connection_duration_seconds"
	settingHealthCheckEnabled           = "socks5_health_check_enabled"
	settingHealthCheckIntervalSeconds   = "socks5_health_check_interval_seconds"
	settingHealthCheckTimeoutSeconds    = "socks5_health_check_timeout_seconds"
	settingCandidateGroups              = "socks5_candidate_groups"
	settingCandidateSources             = "socks5_candidate_sources"
	settingCandidateProtocols           = "socks5_candidate_protocols"
	settingCandidateCountries           = "socks5_candidate_countries"
	settingCandidateTags                = "socks5_candidate_tags"
	settingStickySessionEnabled         = "socks5_sticky_session_enabled"
	settingStickySessionMode            = "socks5_sticky_session_mode"
	settingStickySessionTTLSeconds      = "socks5_sticky_session_ttl_seconds"
	settingPublicHost                   = "socks5_public_host"
	settingRespectNodeDialer            = "socks5_respect_node_dialer"

	defaultListenAddress                = "127.0.0.1"
	defaultPort                         = 1080
	defaultSelection                    = "best"
	defaultMaxAttempts                  = 1
	defaultDialTimeoutSeconds           = 30
	defaultFailureCooldownSeconds       = 0
	defaultMaxConnections               = 256
	defaultMaxConnectionsPerClient      = 32
	defaultIdleTimeoutSeconds           = 600
	defaultMaxConnectionDurationSeconds = 0
	defaultHealthCheckIntervalSeconds   = 60
	defaultHealthCheckTimeoutSeconds    = 5
	defaultStickySessionMode            = "client_ip"
	stickySessionModeTargetHost         = "target_host"
	defaultStickySessionTTLSeconds      = 1800
	handshakeTimeout                    = 15 * time.Second
)

// Config controls the SOCKS5 gateway.
type Config struct {
	Enabled                      bool
	ListenAddress                string
	Port                         int
	Username                     string
	Password                     string
	NodeID                       int
	Selection                    string
	RequireAuth                  bool
	MaxAttempts                  int
	DialTimeoutSeconds           int
	FailureCooldownSeconds       int
	SpecificFallback             bool
	MaxConnections               int
	MaxConnectionsPerClient      int
	IdleTimeoutSeconds           int
	MaxConnectionDurationSeconds int
	HealthCheckEnabled           bool
	HealthCheckIntervalSeconds   int
	HealthCheckTimeoutSeconds    int
	CandidateGroups              []string
	CandidateSources             []string
	CandidateProtocols           []string
	CandidateCountries           []string
	CandidateTags                []string
	CandidateNodeIDs             []int
	StickySessionEnabled         bool
	StickySessionMode            string
	StickySessionTTLSeconds      int
	PublicHost                   string
	RespectNodeDialer            bool
	SelfLoopEndpoints            []string
	ClearPassword                bool
}

// PublicConfig is safe to return from the settings API.
type PublicConfig struct {
	Enabled                      bool     `json:"enabled"`
	ListenAddress                string   `json:"listenAddress"`
	Port                         int      `json:"port"`
	Username                     string   `json:"username"`
	HasPassword                  bool     `json:"hasPassword"`
	MaskedPassword               string   `json:"maskedPassword,omitempty"`
	NodeID                       int      `json:"nodeId"`
	Selection                    string   `json:"selection"`
	RequireAuth                  bool     `json:"requireAuth"`
	MaxAttempts                  int      `json:"maxAttempts"`
	DialTimeoutSeconds           int      `json:"dialTimeoutSeconds"`
	FailureCooldownSeconds       int      `json:"failureCooldownSeconds"`
	SpecificFallback             bool     `json:"specificFallback"`
	MaxConnections               int      `json:"maxConnections"`
	MaxConnectionsPerClient      int      `json:"maxConnectionsPerClient"`
	IdleTimeoutSeconds           int      `json:"idleTimeoutSeconds"`
	MaxConnectionDurationSeconds int      `json:"maxConnectionDurationSeconds"`
	HealthCheckEnabled           bool     `json:"healthCheckEnabled"`
	HealthCheckIntervalSeconds   int      `json:"healthCheckIntervalSeconds"`
	HealthCheckTimeoutSeconds    int      `json:"healthCheckTimeoutSeconds"`
	CandidateGroups              []string `json:"candidateGroups"`
	CandidateSources             []string `json:"candidateSources"`
	CandidateProtocols           []string `json:"candidateProtocols"`
	CandidateCountries           []string `json:"candidateCountries"`
	CandidateTags                []string `json:"candidateTags"`
	StickySessionEnabled         bool     `json:"stickySessionEnabled"`
	StickySessionMode            string   `json:"stickySessionMode"`
	StickySessionTTLSeconds      int      `json:"stickySessionTtlSeconds"`
	PublicHost                   string   `json:"publicHost"`
	RespectNodeDialer            bool     `json:"respectNodeDialer"`
	Running                      bool     `json:"running"`
	BoundAddress                 string   `json:"boundAddress,omitempty"`
}

func defaultConfig() Config {
	return Config{ListenAddress: defaultListenAddress, Port: defaultPort, Selection: defaultSelection, RequireAuth: true, MaxAttempts: defaultMaxAttempts, DialTimeoutSeconds: defaultDialTimeoutSeconds, FailureCooldownSeconds: defaultFailureCooldownSeconds, MaxConnections: defaultMaxConnections, MaxConnectionsPerClient: defaultMaxConnectionsPerClient, IdleTimeoutSeconds: defaultIdleTimeoutSeconds, MaxConnectionDurationSeconds: defaultMaxConnectionDurationSeconds, HealthCheckIntervalSeconds: defaultHealthCheckIntervalSeconds, HealthCheckTimeoutSeconds: defaultHealthCheckTimeoutSeconds, StickySessionMode: defaultStickySessionMode, StickySessionTTLSeconds: defaultStickySessionTTLSeconds}
}

func LoadConfig() (Config, error) {
	cfg := defaultConfig()
	if value, err := models.GetSetting(settingEnabled); err == nil {
		cfg.Enabled = value == "true"
	}
	if value, err := models.GetSetting(settingListenAddress); err == nil && strings.TrimSpace(value) != "" {
		cfg.ListenAddress = strings.TrimSpace(value)
	}
	if value, err := models.GetSetting(settingPort); err == nil && strings.TrimSpace(value) != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			return cfg, fmt.Errorf("invalid SOCKS5 port: %w", parseErr)
		}
		cfg.Port = parsed
	}
	if value, err := models.GetSetting(settingUsername); err == nil {
		cfg.Username = value
	}
	if value, err := models.GetSetting(settingPassword); err == nil && strings.TrimSpace(value) != "" {
		password, decryptErr := models.DecryptLocalSecret(value)
		if decryptErr != nil {
			return cfg, fmt.Errorf("decrypt SOCKS5 password: %w", decryptErr)
		}
		cfg.Password = password
	}
	if value, err := models.GetSetting(settingNodeID); err == nil && strings.TrimSpace(value) != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			return cfg, fmt.Errorf("invalid SOCKS5 node ID: %w", parseErr)
		}
		cfg.NodeID = parsed
	}
	if value, err := models.GetSetting(settingSelection); err == nil && strings.TrimSpace(value) != "" {
		cfg.Selection = strings.ToLower(strings.TrimSpace(value))
	}
	if value, err := models.GetSetting(settingRequireAuth); err == nil && strings.TrimSpace(value) != "" {
		cfg.RequireAuth = value != "false"
	}
	if value, err := models.GetSetting(settingMaxAttempts); err == nil && strings.TrimSpace(value) != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			return cfg, fmt.Errorf("invalid SOCKS5 max attempts: %w", parseErr)
		}
		cfg.MaxAttempts = parsed
	}
	if value, err := models.GetSetting(settingDialTimeoutSeconds); err == nil && strings.TrimSpace(value) != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			return cfg, fmt.Errorf("invalid SOCKS5 dial timeout: %w", parseErr)
		}
		cfg.DialTimeoutSeconds = parsed
	}
	if value, err := models.GetSetting(settingFailureCooldownSeconds); err == nil && strings.TrimSpace(value) != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil {
			return cfg, fmt.Errorf("invalid SOCKS5 failure cooldown: %w", parseErr)
		}
		cfg.FailureCooldownSeconds = parsed
	}
	if value, err := models.GetSetting(settingSpecificFallback); err == nil && strings.TrimSpace(value) != "" {
		cfg.SpecificFallback = value == "true"
	}
	if value, err := models.GetSetting(settingHealthCheckEnabled); err == nil && strings.TrimSpace(value) != "" {
		cfg.HealthCheckEnabled = value == "true"
	}
	if value, err := models.GetSetting(settingStickySessionEnabled); err == nil && strings.TrimSpace(value) != "" {
		cfg.StickySessionEnabled = value == "true"
	}
	if value, err := models.GetSetting(settingStickySessionMode); err == nil && strings.TrimSpace(value) != "" {
		cfg.StickySessionMode = strings.ToLower(strings.TrimSpace(value))
	}
	if value, err := models.GetSetting(settingPublicHost); err == nil {
		cfg.PublicHost = strings.TrimSpace(value)
	}
	if value, err := models.GetSetting(settingRespectNodeDialer); err == nil && strings.TrimSpace(value) != "" {
		cfg.RespectNodeDialer = value == "true"
	}
	for key, target := range map[string]*int{settingMaxConnections: &cfg.MaxConnections, settingMaxConnectionsPerClient: &cfg.MaxConnectionsPerClient, settingIdleTimeoutSeconds: &cfg.IdleTimeoutSeconds, settingMaxConnectionDurationSeconds: &cfg.MaxConnectionDurationSeconds, settingHealthCheckIntervalSeconds: &cfg.HealthCheckIntervalSeconds, settingHealthCheckTimeoutSeconds: &cfg.HealthCheckTimeoutSeconds, settingStickySessionTTLSeconds: &cfg.StickySessionTTLSeconds} {
		if value, err := models.GetSetting(key); err == nil && strings.TrimSpace(value) != "" {
			parsed, parseErr := strconv.Atoi(value)
			if parseErr != nil {
				return cfg, fmt.Errorf("invalid SOCKS5 setting %s: %w", key, parseErr)
			}
			*target = parsed
		}
	}
	for key, target := range map[string]*[]string{
		settingCandidateGroups:    &cfg.CandidateGroups,
		settingCandidateSources:   &cfg.CandidateSources,
		settingCandidateProtocols: &cfg.CandidateProtocols,
		settingCandidateCountries: &cfg.CandidateCountries,
		settingCandidateTags:      &cfg.CandidateTags,
	} {
		values, loadErr := loadStringListSetting(key)
		if loadErr != nil {
			return cfg, loadErr
		}
		*target = values
	}
	return normalizeGatewayConfig(cfg, true)
}

// NormalizeConfig validates a config that will be used by an individual listener.
func NormalizeConfig(cfg Config) (Config, error) {
	cfg, err := normalizeGatewayConfig(cfg, false)
	if err != nil {
		return cfg, err
	}
	if cfg.Enabled && !cfg.RequireAuth && !isLoopbackListenAddress(cfg.ListenAddress) {
		return cfg, errors.New("SOCKS5 authentication can only be disabled on a loopback listen address")
	}
	return cfg, nil
}

// The base address is a fallback value. Persisted listeners define their own addresses.
// When allowEmptyLegacyCredentials is true, legacy shared username/password validation is deferred
// to individual legacy (socks5/http/mixed) listeners so encrypted-only deployments don't need them.
func normalizeGatewayConfig(cfg Config, allowEmptyLegacyCredentials ...bool) (Config, error) {
	skipLegacyCreds := len(allowEmptyLegacyCredentials) > 0 && allowEmptyLegacyCredentials[0]
	cfg.PublicHost = strings.TrimSpace(cfg.PublicHost)
	if len(cfg.PublicHost) > 255 {
		return cfg, errors.New("gateway public host must be at most 255 bytes")
	}
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		cfg.ListenAddress = defaultListenAddress
	}
	cfg.ListenAddress = strings.TrimSpace(cfg.ListenAddress)
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return cfg, errors.New("SOCKS5 port must be between 1 and 65535")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Selection)) {
	case "", "best":
		cfg.Selection = defaultSelection
	case "random", "round_robin", "smart", "specific":
		cfg.Selection = strings.ToLower(strings.TrimSpace(cfg.Selection))
	default:
		return cfg, errors.New("SOCKS5 selection must be best, random, round_robin, smart, or specific")
	}
	if cfg.MaxAttempts == 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.MaxAttempts < 1 || cfg.MaxAttempts > 5 {
		return cfg, errors.New("SOCKS5 max attempts must be between 1 and 5")
	}
	if cfg.DialTimeoutSeconds == 0 {
		cfg.DialTimeoutSeconds = defaultDialTimeoutSeconds
	}
	if cfg.DialTimeoutSeconds < 1 || cfg.DialTimeoutSeconds > 120 {
		return cfg, errors.New("SOCKS5 dial timeout must be between 1 and 120 seconds")
	}
	if cfg.FailureCooldownSeconds < 0 || cfg.FailureCooldownSeconds > 3600 {
		return cfg, errors.New("SOCKS5 failure cooldown must be between 0 and 3600 seconds")
	}
	if !skipLegacyCreds && cfg.Enabled && cfg.RequireAuth && (strings.TrimSpace(cfg.Username) == "" || cfg.Password == "") {
		return cfg, errors.New("SOCKS5 username and password are required when authentication is enabled")
	}
	if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
		return cfg, errors.New("SOCKS5 username and password must be at most 255 bytes")
	}
	if cfg.Selection == "specific" && cfg.NodeID <= 0 {
		return cfg, errors.New("a node ID is required for specific SOCKS5 selection")
	}
	if cfg.Selection == "specific" && cfg.SpecificFallback && cfg.MaxAttempts < 2 {
		return cfg, errors.New("SOCKS5 max attempts must be at least 2 when specific-node fallback is enabled")
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxConnections < 1 || cfg.MaxConnections > 10000 {
		return cfg, errors.New("SOCKS5 max connections must be between 1 and 10000")
	}
	if cfg.MaxConnectionsPerClient == 0 {
		cfg.MaxConnectionsPerClient = defaultMaxConnectionsPerClient
	}
	if cfg.MaxConnectionsPerClient < 1 || cfg.MaxConnectionsPerClient > cfg.MaxConnections {
		return cfg, errors.New("SOCKS5 per-client connection limit is invalid")
	}
	if cfg.IdleTimeoutSeconds < 0 || cfg.IdleTimeoutSeconds > 86400 {
		return cfg, errors.New("SOCKS5 idle timeout must be between 0 and 86400 seconds")
	}
	if cfg.MaxConnectionDurationSeconds < 0 || cfg.MaxConnectionDurationSeconds > 604800 {
		return cfg, errors.New("SOCKS5 max connection duration must be between 0 and 604800 seconds")
	}
	if cfg.HealthCheckIntervalSeconds == 0 {
		cfg.HealthCheckIntervalSeconds = defaultHealthCheckIntervalSeconds
	}
	if cfg.HealthCheckIntervalSeconds < 10 || cfg.HealthCheckIntervalSeconds > 3600 {
		return cfg, errors.New("SOCKS5 health check interval must be between 10 and 3600 seconds")
	}
	if cfg.HealthCheckTimeoutSeconds == 0 {
		cfg.HealthCheckTimeoutSeconds = defaultHealthCheckTimeoutSeconds
	}
	if cfg.HealthCheckTimeoutSeconds < 1 || cfg.HealthCheckTimeoutSeconds > 30 {
		return cfg, errors.New("SOCKS5 health check timeout must be between 1 and 30 seconds")
	}
	switch cfg.StickySessionMode = strings.ToLower(strings.TrimSpace(cfg.StickySessionMode)); cfg.StickySessionMode {
	case "":
		cfg.StickySessionMode = defaultStickySessionMode
	case "client_ip", "username", stickySessionModeTargetHost:
	default:
		return cfg, errors.New("SOCKS5 sticky session mode must be client_ip, username, or target_host")
	}
	if cfg.StickySessionTTLSeconds == 0 {
		cfg.StickySessionTTLSeconds = defaultStickySessionTTLSeconds
	}
	if cfg.StickySessionTTLSeconds < 60 || cfg.StickySessionTTLSeconds > 604800 {
		return cfg, errors.New("SOCKS5 sticky session TTL must be between 60 and 604800 seconds")
	}
	if cfg.StickySessionEnabled && cfg.StickySessionMode == "username" && !cfg.RequireAuth {
		return cfg, errors.New("SOCKS5 username sticky sessions require authentication")
	}
	cfg.CandidateGroups = normalizeStringList(cfg.CandidateGroups, nil, strings.ToLower)
	cfg.CandidateSources = normalizeStringList(cfg.CandidateSources, nil, strings.ToLower)
	cfg.CandidateProtocols = normalizeStringList(cfg.CandidateProtocols, strings.ToLower, strings.ToLower)
	cfg.CandidateCountries = normalizeStringList(cfg.CandidateCountries, strings.ToUpper, strings.ToLower)
	cfg.CandidateTags = normalizeStringList(cfg.CandidateTags, nil, nil)
	for name, values := range map[string][]string{
		"groups": cfg.CandidateGroups, "sources": cfg.CandidateSources,
		"protocols": cfg.CandidateProtocols, "countries": cfg.CandidateCountries, "tags": cfg.CandidateTags,
	} {
		if len(values) > 256 {
			return cfg, fmt.Errorf("SOCKS5 candidate %s must contain at most 256 values", name)
		}
		for _, value := range values {
			if len(value) > 255 {
				return cfg, fmt.Errorf("SOCKS5 candidate %s values must be at most 255 bytes", name)
			}
		}
	}
	return cfg, nil
}

func normalizeStringList(values []string, transform, comparisonKey func(string) string) []string {
	normalized := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if transform != nil {
			value = transform(value)
		}
		if value == "" {
			continue
		}
		key := value
		if comparisonKey != nil {
			key = comparisonKey(value)
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized
}

func loadStringListSetting(key string) ([]string, error) {
	value, err := models.GetSetting(key)
	if err != nil || strings.TrimSpace(value) == "" {
		return []string{}, nil
	}
	var values []string
	if err := json.Unmarshal([]byte(value), &values); err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 setting %s: %w", key, err)
	}
	return values, nil
}

func encodeStringListSetting(values []string) string {
	encoded, _ := json.Marshal(values)
	return string(encoded)
}

func SaveConfig(input Config) (Config, error) {
	cfg, err := normalizeGatewayConfig(input, true)
	if err != nil {
		return cfg, err
	}
	if cfg.Enabled {
		listeners, err := LoadListeners(cfg)
		if err != nil {
			return cfg, err
		}
		hasEnabledLegacy := false
		hasEnabledEncrypted := false
		for _, listener := range listeners {
			if listener.Enabled {
				if IsMihomoInboundProtocol(listener.Protocol) {
					hasEnabledEncrypted = true
				} else {
					hasEnabledLegacy = true
				}
				if _, err := listenerConfig(cfg, listener); err != nil {
					return cfg, fmt.Errorf("invalid SOCKS5 listener %q: %w", listener.ID, err)
				}
			}
		}
		if !hasEnabledEncrypted && !hasEnabledLegacy {
			if _, err := normalizeGatewayConfig(cfg, false); err != nil {
				return cfg, err
			}
		}
	}
	accounts, err := loadAccounts(cfg)
	if err != nil {
		return cfg, err
	}
	for _, account := range accounts {
		if strings.EqualFold(account.Username, strings.TrimSpace(cfg.Username)) {
			return cfg, errors.New("SOCKS5 gateway username conflicts with an independent account")
		}
	}
	values := map[string]string{
		settingEnabled:                      strconv.FormatBool(cfg.Enabled),
		settingListenAddress:                cfg.ListenAddress,
		settingPort:                         strconv.Itoa(cfg.Port),
		settingUsername:                     strings.TrimSpace(cfg.Username),
		settingNodeID:                       strconv.Itoa(cfg.NodeID),
		settingSelection:                    cfg.Selection,
		settingRequireAuth:                  strconv.FormatBool(cfg.RequireAuth),
		settingMaxAttempts:                  strconv.Itoa(cfg.MaxAttempts),
		settingDialTimeoutSeconds:           strconv.Itoa(cfg.DialTimeoutSeconds),
		settingFailureCooldownSeconds:       strconv.Itoa(cfg.FailureCooldownSeconds),
		settingSpecificFallback:             strconv.FormatBool(cfg.SpecificFallback),
		settingMaxConnections:               strconv.Itoa(cfg.MaxConnections),
		settingMaxConnectionsPerClient:      strconv.Itoa(cfg.MaxConnectionsPerClient),
		settingIdleTimeoutSeconds:           strconv.Itoa(cfg.IdleTimeoutSeconds),
		settingMaxConnectionDurationSeconds: strconv.Itoa(cfg.MaxConnectionDurationSeconds),
		settingHealthCheckEnabled:           strconv.FormatBool(cfg.HealthCheckEnabled),
		settingHealthCheckIntervalSeconds:   strconv.Itoa(cfg.HealthCheckIntervalSeconds),
		settingHealthCheckTimeoutSeconds:    strconv.Itoa(cfg.HealthCheckTimeoutSeconds),
		settingCandidateGroups:              encodeStringListSetting(cfg.CandidateGroups),
		settingCandidateSources:             encodeStringListSetting(cfg.CandidateSources),
		settingCandidateProtocols:           encodeStringListSetting(cfg.CandidateProtocols),
		settingCandidateCountries:           encodeStringListSetting(cfg.CandidateCountries),
		settingCandidateTags:                encodeStringListSetting(cfg.CandidateTags),
		settingStickySessionEnabled:         strconv.FormatBool(cfg.StickySessionEnabled),
		settingStickySessionMode:            cfg.StickySessionMode,
		settingStickySessionTTLSeconds:      strconv.Itoa(cfg.StickySessionTTLSeconds),
		settingPublicHost:                   cfg.PublicHost,
		settingRespectNodeDialer:            strconv.FormatBool(cfg.RespectNodeDialer),
	}
	if cfg.ClearPassword {
		values[settingPassword] = ""
	} else if cfg.Password != "" {
		encrypted, encryptErr := models.EncryptLocalSecret(cfg.Password)
		if encryptErr != nil {
			return cfg, fmt.Errorf("encrypt SOCKS5 password: %w", encryptErr)
		}
		values[settingPassword] = encrypted
	} else if existing, getErr := models.GetSetting(settingPassword); getErr != nil || existing == "" {
		values[settingPassword] = ""
	}
	settings := make([]models.SystemSetting, 0, len(values))
	for key, value := range values {
		settings = append(settings, models.SystemSetting{Key: key, Value: value})
	}
	if err := models.SetSettings(settings); err != nil {
		return cfg, err
	}
	return LoadConfig()
}

func ToPublicConfig(cfg Config, running bool, boundAddress string) PublicConfig {
	masked := ""
	if cfg.Password != "" {
		masked = "••••••••"
	}
	return PublicConfig{
		Enabled: cfg.Enabled, ListenAddress: cfg.ListenAddress, Port: cfg.Port, Username: cfg.Username,
		HasPassword: cfg.Password != "", MaskedPassword: masked, NodeID: cfg.NodeID, Selection: cfg.Selection,
		RequireAuth: cfg.RequireAuth, MaxAttempts: cfg.MaxAttempts, DialTimeoutSeconds: cfg.DialTimeoutSeconds,
		FailureCooldownSeconds: cfg.FailureCooldownSeconds, SpecificFallback: cfg.SpecificFallback,
		MaxConnections: cfg.MaxConnections, MaxConnectionsPerClient: cfg.MaxConnectionsPerClient,
		IdleTimeoutSeconds: cfg.IdleTimeoutSeconds, MaxConnectionDurationSeconds: cfg.MaxConnectionDurationSeconds,
		HealthCheckEnabled: cfg.HealthCheckEnabled, HealthCheckIntervalSeconds: cfg.HealthCheckIntervalSeconds,
		HealthCheckTimeoutSeconds: cfg.HealthCheckTimeoutSeconds,
		CandidateGroups:           append([]string{}, cfg.CandidateGroups...), CandidateSources: append([]string{}, cfg.CandidateSources...),
		CandidateProtocols: append([]string{}, cfg.CandidateProtocols...), CandidateCountries: append([]string{}, cfg.CandidateCountries...),
		CandidateTags:        append([]string{}, cfg.CandidateTags...),
		StickySessionEnabled: cfg.StickySessionEnabled, StickySessionMode: cfg.StickySessionMode,
		StickySessionTTLSeconds: cfg.StickySessionTTLSeconds,
		PublicHost:              cfg.PublicHost, RespectNodeDialer: cfg.RespectNodeDialer,
		Running: running, BoundAddress: boundAddress,
	}
}

// DialFunc allows tests and future routing implementations to replace mihomo dialing.
type DialFunc func(ctx context.Context, node models.Node, host string, port uint16) (net.Conn, error)

// Server serves proxy requests over a supplied listener or mihomo inbound tunnel.
type Server struct {
	protocol         string
	cfg              Config
	idMu             sync.RWMutex
	listenerID       string
	defaultProfileID string
	dial             DialFunc
	packetDial       PacketDialFunc
	pool             *adapterPool
	dialerPool       *adapterPool
	router           *nodeRouter
	profiles         *routingProfileStore
	accounts         *accountStore
	registry         *sessionRegistry
	healthProbe      HealthProbeFunc
	healthSweep      healthSweepState
	connMu           sync.Mutex
	activeConns      int
	connZero         chan struct{}
	closing          bool
	closeOnce        sync.Once
	closed           chan struct{}
}

func (s *Server) currentListenerID() string {
	if s == nil {
		return ""
	}
	s.idMu.RLock()
	id := s.listenerID
	s.idMu.RUnlock()
	return id
}

func (s *Server) renameListenerID(listenerID string) {
	if s == nil {
		return
	}
	normalized := strings.TrimSpace(listenerID)
	s.idMu.Lock()
	s.listenerID = normalized
	s.idMu.Unlock()
	if s.registry != nil {
		s.registry.renameListenerID(normalized)
	}
}

func (s *Server) migrateRuntimeStateFrom(src *Server) {
	if s == nil || src == nil || s == src {
		return
	}
	if s.registry != nil && src.registry != nil {
		s.registry.copyCumulativeStatsFrom(src.registry)
	}
	if s.router != nil && src.router != nil {
		s.router.health.copyFrom(src.router.health)
		s.router.dialerHealth.copyFrom(src.router.dialerHealth)
		s.router.runtime.copyFrom(src.router.runtime)
		s.router.sticky.copyFrom(src.router.sticky)
	}
	src.healthSweep.mu.Lock()
	lastSweepAt := src.healthSweep.lastSweepAt
	src.healthSweep.mu.Unlock()
	if !lastSweepAt.IsZero() {
		s.healthSweep.mu.Lock()
		s.healthSweep.lastSweepAt = lastSweepAt
		s.healthSweep.mu.Unlock()
	}
}

func NewServer(cfg Config, dial DialFunc) (*Server, error) {
	return newServerForListener(cfg, dial, "", defaultProfileID, ProtocolSOCKS5)
}

func newServerForListener(cfg Config, dial DialFunc, listenerID, defaultProfile, protocol string) (*Server, error) {
	protocol, err := normalizeInboundProtocol(protocol)
	if err != nil {
		return nil, err
	}
	var normalized Config
	if IsMihomoInboundProtocol(protocol) {
		normalized, err = normalizeGatewayConfig(cfg, true)
	} else {
		normalized, err = NormalizeConfig(cfg)
	}
	if err != nil {
		return nil, err
	}
	profiles, err := newRoutingProfileStore(normalized)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(defaultProfile) == "" {
		defaultProfile = defaultProfileID
	}
	if _, _, ok := profiles.resolve(defaultProfile); !ok {
		return nil, errors.New("SOCKS5 listener default routing profile was not found or is disabled")
	}
	accounts, err := newAccountStore(normalized)
	if err != nil {
		return nil, err
	}
	registry := newSessionRegistry(normalized.MaxConnections, normalized.MaxConnectionsPerClient)
	registry.setListenerID(listenerID)
	server := &Server{protocol: protocol, cfg: normalized, listenerID: listenerID, defaultProfileID: defaultProfile, dial: dial, router: newNodeRouter(), profiles: profiles, accounts: accounts, registry: registry, closed: make(chan struct{})}
	if server.dial == nil {
		server.pool = newAdapterPool(nil)
		server.dialerPool = newAdapterPoolWithDialer(true)
		server.dial = server.dialWithPool
		server.packetDial = server.dialPacketWithPool
	}
	server.healthProbe = server.defaultHealthProbe
	return server, nil
}

func (s *Server) beginConnection() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closing {
		return false
	}
	if s.activeConns == 0 {
		s.connZero = make(chan struct{})
	}
	s.activeConns++
	return true
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	s.startHealthLoop(ctx)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !s.beginConnection() {
			_ = conn.Close()
			continue
		}
		go func() {
			defer s.finishConnection()
			s.serveConn(ctx, conn)
		}()
	}
}

func (s *Server) finishConnection() {
	s.connMu.Lock()
	if s.activeConns > 0 {
		s.activeConns--
		if s.activeConns == 0 && s.connZero != nil {
			close(s.connZero)
			s.connZero = nil
		}
	}
	s.connMu.Unlock()
}

func (s *Server) serveConn(ctx context.Context, client net.Conn) {
	session, connCtx, ok := s.registry.register(ctx, client)
	if !ok {
		_ = client.Close()
		return
	}
	ctx = connCtx
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			session.close()
		case <-watchDone:
		}
	}()
	established := false
	defer func() {
		close(watchDone)
		if !established {
			s.registry.recordFailure()
		}
		session.close()
		s.registry.remove(session.ID)
	}()
	markEstablished := func() {
		if !established {
			established = true
			s.registry.recordSuccess()
		}
	}
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	protocol := s.protocol
	session.setInbound(protocol, "")
	if protocol == ProtocolMixed {
		reader := bufio.NewReader(client)
		first, err := reader.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x05 {
			protocol = ProtocolSOCKS5
		} else if isHTTPMethodByte(first[0]) {
			protocol = ProtocolHTTP
		} else {
			return
		}
		client = &bufferedConn{Conn: client, reader: reader}
	}
	if protocol == ProtocolHTTP {
		s.serveHTTPConn(ctx, session, client, markEstablished)
		return
	}
	session.setInbound(ProtocolSOCKS5, "")
	s.serveSOCKSConn(ctx, session, client, markEstablished)
}

func (s *Server) serveSOCKSConn(ctx context.Context, session *connectionInfo, client net.Conn, established func()) {
	identity := defaultRoutingIdentity()
	identity.ProfileID = s.defaultProfileID
	if s.cfg.RequireAuth {
		var err error
		identity, err = s.authenticate(client)
		if err != nil {
			return
		}
	} else if err := negotiateNoAuth(client); err != nil {
		return
	}
	host, port, err := readConnectRequest(client)
	if err != nil {
		return
	}
	// Header/handshake timeout is independent from the configured per-node dial budget.
	_ = client.SetDeadline(time.Time{})
	upstream, release, err := s.dialTarget(ctx, session, identity, host, port, ProtocolSOCKS5)
	if err != nil {
		_ = client.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		_ = writeReply(client, 0x01)
		return
	}
	defer release()
	defer func() { _ = upstream.Close() }()
	_ = client.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	if err := writeReply(client, 0x00); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	established()
	pumpWithSession(ctx, session, client, upstream, s.cfg.IdleTimeoutSeconds, s.cfg.MaxConnectionDurationSeconds)
}

// dialTarget is the single routing/retry/sticky/health path for every inbound.
// Retries end before any application request bytes are written to an outbound.
func (s *Server) dialTarget(ctx context.Context, session *connectionInfo, identity routingIdentity, host string, port uint16, protocol string) (net.Conn, func(), error) {
	profile, routingCfg, ok := s.profiles.resolve(identity.ProfileID)
	if !ok {
		return nil, nil, errors.New("routing profile is unavailable")
	}
	identity.ProfileName = profile.Name
	session.setRoutingIdentity(identity)
	session.mu.Lock()
	session.Target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	session.Phase = "handshake"
	session.NodeName = ""
	session.mu.Unlock()
	affinityKey := routingProfileStickyKey(profile, routingCfg, identity, session.ClientAddress, host)
	if routingCfg.StickySessionMode == stickySessionModeTargetHost && affinityKey != "" {
		finish, err := s.router.sticky.awaitBinding(ctx, affinityKey)
		if err != nil {
			return nil, nil, err
		}
		if finish != nil {
			defer finish()
		}
	}
	nodes, err := s.router.candidatesForScope(routingCfg, affinityKey, profile.ID)
	if err != nil {
		return nil, nil, err
	}
	ctx = context.WithValue(ctx, inboundProtocolKey{}, protocol)
	ctx = context.WithValue(ctx, respectNodeDialerKey{}, routingCfg.RespectNodeDialer)
	health := s.router.healthFor(routingCfg.RespectNodeDialer)
	for _, node := range nodes {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		healthKey := health.nodeKey(node)
		dialCtx, cancel := context.WithTimeout(ctx, time.Duration(routingCfg.DialTimeoutSeconds)*time.Second)
		upstream, dialErr := s.dial(dialCtx, node, host, port)
		cancel()
		if dialErr == nil && upstream != nil {
			health.recordSuccessForKey(healthKey, node)
			release := s.router.runtime.start(node)
			s.router.sticky.bind(affinityKey, node, time.Duration(routingCfg.StickySessionTTLSeconds)*time.Second)
			session.setUpstream(upstream, node)
			return upstream, release, nil
		}
		if dialErr == nil {
			dialErr = errors.New("outbound returned no connection")
		}
		s.router.runtime.recordFailure(node)
		health.recordFailureReasonForKey(healthKey, node, time.Duration(routingCfg.FailureCooldownSeconds)*time.Second, s.sanitizeProbeError(node, dialErr))
	}
	s.router.sticky.remove(affinityKey)
	return nil, nil, errors.New("no outbound node could connect")
}

var errOutboundUDPNotSupported = errors.New("outbound node does not support UDP")

func (s *Server) dialPacketTarget(ctx context.Context, session *connectionInfo, identity routingIdentity, host string, port uint16, protocol string) (constant.PacketConn, func(), error) {
	if s.packetDial == nil {
		return nil, nil, errors.New("UDP packet dialing is unavailable")
	}
	profile, routingCfg, ok := s.profiles.resolve(identity.ProfileID)
	if !ok {
		return nil, nil, errors.New("routing profile is unavailable")
	}
	identity.ProfileName = profile.Name
	session.setRoutingIdentity(identity)
	session.mu.Lock()
	session.Target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	session.Phase = "handshake"
	session.NodeName = ""
	session.mu.Unlock()
	affinityKey := routingProfileStickyKey(profile, routingCfg, identity, session.ClientAddress, host)
	if routingCfg.StickySessionMode == stickySessionModeTargetHost && affinityKey != "" {
		finish, err := s.router.sticky.awaitBinding(ctx, affinityKey)
		if err != nil {
			return nil, nil, err
		}
		if finish != nil {
			defer finish()
		}
	}
	nodes, err := s.router.candidatesForScopeUnlimited(routingCfg, affinityKey, profile.ID)
	if err != nil {
		return nil, nil, err
	}
	ctx = context.WithValue(ctx, inboundProtocolKey{}, protocol)
	ctx = context.WithValue(ctx, respectNodeDialerKey{}, routingCfg.RespectNodeDialer)
	health := s.router.healthFor(routingCfg.RespectNodeDialer)
	meta := newTargetMetadata(constant.UDP, inboundConstantType(protocol), host, port)
	attempts := 0
	for _, node := range nodes {
		if routingCfg.MaxAttempts > 0 && attempts >= routingCfg.MaxAttempts {
			break
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		healthKey := health.nodeKey(node)
		dialCtx, cancel := context.WithTimeout(ctx, time.Duration(routingCfg.DialTimeoutSeconds)*time.Second)
		pc, dialErr := s.packetDial(dialCtx, node, meta)
		cancel()
		if dialErr == nil && pc != nil {
			health.recordSuccessForKey(healthKey, node)
			release := s.router.runtime.start(node)
			s.router.sticky.bind(affinityKey, node, time.Duration(routingCfg.StickySessionTTLSeconds)*time.Second)
			session.mu.Lock()
			session.NodeName = node.EffectiveName()
			session.Phase = "connected"
			session.LastActivity = time.Now()
			session.mu.Unlock()
			return pc, release, nil
		}
		if errors.Is(dialErr, errOutboundUDPNotSupported) {
			// Capability mismatch is not a node outage and does not consume UDP retry budget.
			continue
		}
		attempts++
		if dialErr == nil {
			dialErr = errors.New("outbound returned no UDP packet connection")
		}
		s.router.runtime.recordFailure(node)
		health.recordFailureReasonForKey(healthKey, node, time.Duration(routingCfg.FailureCooldownSeconds)*time.Second, s.sanitizeProbeError(node, dialErr))
	}
	s.router.sticky.remove(affinityKey)
	return nil, nil, errors.New("no outbound node could connect UDP")
}

func (s *Server) authenticate(conn net.Conn) (routingIdentity, error) {
	invalidIdentity := routingIdentity{}
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x05 {
		return invalidIdentity, errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return invalidIdentity, err
	}
	offered := false
	for _, method := range methods {
		if method == 0x02 {
			offered = true
			break
		}
	}
	if !offered {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return invalidIdentity, errors.New("username/password authentication not offered")
	}
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return invalidIdentity, err
	}
	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHeader); err != nil || authHeader[0] != 0x01 {
		return invalidIdentity, errors.New("invalid SOCKS5 auth version")
	}
	username := make([]byte, int(authHeader[1]))
	if _, err := io.ReadFull(conn, username); err != nil {
		return invalidIdentity, err
	}
	length := make([]byte, 1)
	if _, err := io.ReadFull(conn, length); err != nil {
		return invalidIdentity, err
	}
	password := make([]byte, int(length[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return invalidIdentity, err
	}

	identity, err := s.authenticateCredentials(string(username), password)
	if err != nil {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return invalidIdentity, err
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return invalidIdentity, err
	}
	return identity, nil
}

// authenticateCredentials contains no protocol I/O. Exact independent accounts
// take precedence and never fall through to legacy credentials on failure.
func (s *Server) authenticateCredentials(rawUsername string, password []byte) (routingIdentity, error) {
	invalid := routingIdentity{}
	if account, found, authenticated := s.accounts.authenticate(rawUsername, password); found {
		profile, _, ok := s.profiles.resolve(account.ProfileID)
		if !authenticated || !ok {
			return invalid, errors.New("invalid proxy credentials")
		}
		return routingIdentity{RawUsername: rawUsername, ProfileID: profile.ID, ProfileName: profile.Name, AccountKey: "id:" + account.ID, Account: account.Username, Extended: true}, nil
	}
	username := []byte(rawUsername)
	baseUsername := []byte(s.cfg.Username)
	baseMatch := subtle.ConstantTimeCompare(username, baseUsername) == 1
	extendedBaseMatch := len(username) > len(baseUsername)+1 && username[len(baseUsername)] == '@' && subtle.ConstantTimeCompare(username[:len(baseUsername)], baseUsername) == 1
	profileID, account, extended, parsed := parseRoutingUsername(s.cfg.Username, rawUsername)
	if parsed && !extended && profileID == defaultProfileID {
		profileID = s.defaultProfileID
	}
	profile, _, found := s.profiles.resolve(profileID)
	if !baseMatch && !extendedBaseMatch || !parsed || !found || subtle.ConstantTimeCompare(password, []byte(s.cfg.Password)) != 1 {
		return invalid, errors.New("invalid proxy credentials")
	}
	return routingIdentity{RawUsername: rawUsername, ProfileID: profile.ID, ProfileName: profile.Name, Account: account, Extended: extended}, nil
}

func negotiateNoAuth(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x05 {
		return errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == 0x00 {
			_, err := conn.Write([]byte{0x05, 0x00})
			return err
		}
	}
	_, _ = conn.Write([]byte{0x05, 0xff})
	return errors.New("no-auth method not offered")
}

func readConnectRequest(conn net.Conn) (string, uint16, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x05 {
		return "", 0, errors.New("invalid SOCKS5 request")
	}
	if header[1] != 0x01 {
		_ = writeReply(conn, 0x07)
		return "", 0, errors.New("SOCKS5 command is not CONNECT")
	}
	var host string
	switch header[3] {
	case 0x01:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return "", 0, err
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = string(address)
	case 0x04:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	default:
		_ = writeReply(conn, 0x08)
		return "", 0, errors.New("unsupported SOCKS5 address type")
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return "", 0, err
	}
	return host, uint16(portBytes[0])<<8 | uint16(portBytes[1]), nil
}

func writeReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{0x05, code, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return err
}

type respectNodeDialerKey struct{}

func inboundConstantType(protocol string) constant.Type {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case ProtocolHTTP:
		return constant.HTTP
	case ProtocolVLESS, ProtocolVLESSWS:
		return constant.VLESS
	case ProtocolShadowsocks:
		return constant.SHADOWSOCKS
	case ProtocolHysteria2:
		return constant.HYSTERIA2
	case ProtocolTrojan:
		return constant.TROJAN
	case ProtocolVMess:
		return constant.VMESS
	case ProtocolTUIC:
		return constant.TUIC
	case ProtocolAnyTLS:
		return constant.ANYTLS
	default:
		return constant.SOCKS5
	}
}

func (s *Server) poolForContext(ctx context.Context) *adapterPool {
	if respect, _ := ctx.Value(respectNodeDialerKey{}).(bool); respect && s.dialerPool != nil {
		return s.dialerPool
	}
	return s.pool
}

func newTargetMetadata(network constant.NetWork, inboundType constant.Type, host string, port uint16) *constant.Metadata {
	trimmed := strings.TrimSpace(strings.Trim(host, "[]"))
	meta := &constant.Metadata{
		NetWork: network,
		Type:    inboundType,
		DstPort: port,
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		meta.DstIP = addr.Unmap()
	} else {
		meta.Host = trimmed
	}
	return meta
}

func (s *Server) dialWithPool(ctx context.Context, node models.Node, host string, port uint16) (net.Conn, error) {
	adapter, lease, err := s.poolForContext(ctx).acquire(node)
	if err != nil {
		return nil, err
	}
	protocol, _ := ctx.Value(inboundProtocolKey{}).(string)
	conn, err := adapter.DialContext(ctx, newTargetMetadata(constant.TCP, inboundConstantType(protocol), host, port))
	if err != nil {
		lease.release(true)
		return nil, err
	}
	return &pooledConn{Conn: conn, lease: lease}, nil
}

func (s *Server) dialPacketWithPool(ctx context.Context, node models.Node, metadata *constant.Metadata) (constant.PacketConn, error) {
	adapter, lease, err := s.poolForContext(ctx).acquire(node)
	if err != nil {
		return nil, err
	}
	if !adapter.SupportUDP() {
		lease.release(false)
		return nil, errOutboundUDPNotSupported
	}
	pc, err := adapter.ListenPacketContext(ctx, metadata)
	if err != nil {
		lease.release(true)
		return nil, err
	}
	return &pooledPacketConn{PacketConn: pc, lease: lease}, nil
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.connMu.Lock()
		s.closing = true
		s.connMu.Unlock()
		s.stopHealthChecks()
		if s.registry != nil {
			s.registry.closeAll()
		}
		s.connMu.Lock()
		activeConnections := s.activeConns
		done := s.connZero
		s.connMu.Unlock()
		if activeConnections > 0 && done != nil {
			timer := time.NewTimer(5 * time.Second)
			select {
			case <-done:
				if !timer.Stop() {
					<-timer.C
				}
			case <-timer.C:
			}
		}
		if s.pool != nil {
			s.pool.close()
		}
		if s.dialerPool != nil {
			s.dialerPool.close()
		}
		close(s.closed)
	})
	<-s.closed
}

func (s *Server) Connections() []ConnectionSnapshot { return s.registry.snapshot() }
func (s *Server) Stats() GatewaySnapshot            { return s.registry.snapshotStats() }

func isLoopbackListenAddress(address string) bool {
	host := strings.TrimSpace(strings.Trim(address, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Manager owns the optional long-lived listeners (both legacy TCP and mihomo encrypted inbounds).
type listenerRuntime struct {
	spec      ListenerSpec
	cfg       Config
	listener  net.Listener
	inbound   constant.InboundListener
	tunnel    *gatewayTunnel
	accounts  []Account
	ctx       context.Context
	cancel    context.CancelFunc
	server    *Server
	closeOnce sync.Once
}

func (r *listenerRuntime) isRunning() bool {
	return r != nil && (r.listener != nil || r.inbound != nil)
}

func (r *listenerRuntime) currentID() string {
	if r == nil {
		return ""
	}
	if r.server != nil {
		if id := r.server.currentListenerID(); id != "" {
			return id
		}
	}
	return r.spec.ID
}

func (r *listenerRuntime) boundAddress() string {
	if r == nil {
		return ""
	}
	if r.listener != nil && r.listener.Addr() != nil {
		return r.listener.Addr().String()
	}
	if r.inbound != nil {
		if addr := strings.TrimSpace(r.inbound.Address()); addr != "" {
			return addr
		}
		return strings.TrimSpace(r.inbound.RawAddress())
	}
	return ""
}

type Manager struct {
	applyMu    sync.Mutex
	mu         sync.Mutex
	cfg        Config
	specs      []ListenerSpec
	dial       DialFunc
	packetDial PacketDialFunc
	listeners  map[string]*listenerRuntime
}

var defaultManager = &Manager{}

// configurationMu serializes configuration changes with listener lifecycle and store reloads.
var configurationMu sync.Mutex

func LockConfiguration() func() {
	configurationMu.Lock()
	return configurationMu.Unlock
}

func DefaultManager() *Manager { return defaultManager }

// SaveAndApplyConfig rolls the saved settings back if applying them fails.
func (m *Manager) SaveAndApplyConfig(cfg, previous Config) (Config, error) {
	saved, err := SaveConfig(cfg)
	if err != nil {
		return saved, err
	}
	if err := m.Apply(saved); err != nil {
		_, restoreErr := SaveConfig(previous)
		return saved, errors.Join(err, restoreErr)
	}
	return saved, nil
}

var localInterfaceIPsFunc = localInterfaceIPs

func localInterfaceIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		switch v := addr.(type) {
		case *net.IPNet:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		case *net.IPAddr:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		}
	}
	return ips
}

func collectSelfLoopEndpoints(base Config, listeners []ListenerSpec) []string {
	endpoints := make([]string, 0, len(listeners)*4)
	seen := make(map[string]struct{}, len(listeners)*4)
	addExact := func(host string, port int) {
		if port <= 0 {
			return
		}
		ep := normalizeEndpointHostPort(host, strconv.Itoa(port))
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		endpoints = append(endpoints, ep)
	}
	add := func(host string, port int, expandWildcard bool) {
		if port <= 0 {
			return
		}
		normalized := normalizeEndpointHost(host)
		ip := net.ParseIP(normalized)
		if normalized == "" || (ip != nil && ip.IsUnspecified()) {
			if !expandWildcard {
				return
			}
			isIPv6Wildcard := ip != nil && ip.To4() == nil
			addExact("127.0.0.1", port)
			addExact("localhost", port)
			if isIPv6Wildcard {
				addExact("::1", port)
			}
			for _, ifaceIP := range localInterfaceIPsFunc() {
				if ifaceIP == nil || ifaceIP.IsUnspecified() {
					continue
				}
				if !isIPv6Wildcard && ifaceIP.To4() == nil {
					continue
				}
				addExact(ifaceIP.String(), port)
			}
			return
		}
		addExact(normalized, port)
		if ip != nil && ip.IsLoopback() {
			addExact("localhost", port)
		}
	}
	for _, spec := range listeners {
		if !spec.Enabled {
			continue
		}
		add(spec.ListenAddress, spec.Port, true)
		pubHost, pubPort := ResolveEffectivePublicEndpoint(base, spec)
		add(pubHost, pubPort, false)
	}
	return endpoints
}

func (m *Manager) Apply(cfg Config) error {
	return m.ApplyWithRenames(cfg, nil)
}

// ApplyWithRenames loads saved listeners and applies them while migrating runtime state
// for any listeners listed in renames (newID -> oldID).
func (m *Manager) ApplyWithRenames(cfg Config, renames map[string]string) error {
	normalized, err := normalizeGatewayConfig(cfg, true)
	if err != nil {
		return err
	}
	listeners, err := LoadListeners(normalized)
	if err != nil {
		return err
	}
	return m.ApplyListenersWithRenames(normalized, listeners, renames)
}

func (m *Manager) ApplyListeners(cfg Config, listeners []ListenerSpec) error {
	return m.ApplyListenersWithRenames(cfg, listeners, nil)
}

// ApplyListenersWithRenames reconciles running listeners with listeners and preserves or
// migrates runtime state for entries mapped in renames (newID -> oldID).
func (m *Manager) ApplyListenersWithRenames(cfg Config, listeners []ListenerSpec, renames map[string]string) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	normalized, err := normalizeGatewayConfig(cfg, true)
	if err != nil {
		return err
	}
	normalizedListeners, err := normalizeListeners(normalized, listeners)
	if err != nil {
		return err
	}
	normalized.SelfLoopEndpoints = collectSelfLoopEndpoints(normalized, normalizedListeners)

	allAccounts, err := loadAccounts(normalized)
	if err != nil {
		return err
	}

	m.mu.Lock()
	old := maps.Clone(m.listeners)
	dial := m.dial
	packetDial := m.packetDial
	m.mu.Unlock()

	type pendingRuntimeRename struct {
		runtime *listenerRuntime
		spec    ListenerSpec
	}

	prepared := make(map[string]*listenerRuntime)
	reused := make(map[*listenerRuntime]struct{})
	displaced := make(map[string]*listenerRuntime)
	pendingRenames := make([]pendingRuntimeRename, 0)
	rollback := func() {
		closeNewListenerRuntimes(prepared, reused)
		for id, runtime := range displaced {
			m.restoreRuntime(id, runtime, dial, packetDial)
		}
	}
	if normalized.Enabled {
		for _, spec := range normalizedListeners {
			if !spec.Enabled {
				continue
			}
			listenerCfg, cfgErr := listenerConfig(normalized, spec)
			if cfgErr != nil {
				rollback()
				return cfgErr
			}
			listenerCfg.SelfLoopEndpoints = append([]string{}, normalized.SelfLoopEndpoints...)

			sourceID := spec.ID
			if oldID, ok := renames[spec.ID]; ok {
				if normalizedOld := strings.ToLower(strings.TrimSpace(oldID)); normalizedOld != "" {
					sourceID = normalizedOld
				}
			}
			existing := old[sourceID]
			renamed := sourceID != spec.ID

			if handler, isMihomo := getInboundProtocol(spec.Protocol); isMihomo {
				eligible := resolveListenerAccounts(spec, allAccounts)
				if existing != nil && existing.inbound != nil && configsEqual(existing.cfg, listenerCfg) && listenerSpecsEqualIgnoringID(existing.spec, spec) && reflect.DeepEqual(existing.accounts, eligible) {
					prepared[spec.ID] = existing
					reused[existing] = struct{}{}
					if existing.spec.ID != spec.ID {
						pendingRenames = append(pendingRenames, pendingRuntimeRename{runtime: existing, spec: spec})
					}
					continue
				}
				server, serverErr := newServerForListener(listenerCfg, dial, spec.ID, spec.DefaultProfileID, spec.Protocol)
				if serverErr != nil {
					rollback()
					return serverErr
				}
				if packetDial != nil {
					server.packetDial = packetDial
				}
				if renamed && existing != nil && existing.server != nil {
					server.migrateRuntimeStateFrom(existing.server)
				}
				inboundListener, buildErr := handler.BuildListener(spec, allAccounts)
				if buildErr != nil {
					server.Close()
					rollback()
					return buildErr
				}
				ctx, cancel := context.WithCancel(context.Background())
				tunnel := newGatewayTunnel(ctx, server, spec)
				listenErr := inboundListener.Listen(tunnel)
				if listenErr != nil {
					if listenerConflictsWithEndpoint(existing, spec) {
						displaced[sourceID] = existing
						m.mu.Lock()
						delete(m.listeners, sourceID)
						m.mu.Unlock()
						closeListenerRuntime(existing)
						listenErr = inboundListener.Listen(tunnel)
					}
				}
				if listenErr != nil {
					cancel()
					safeCloseInbound(inboundListener)
					server.Close()
					rollback()
					return fmt.Errorf("listen %s %s: %w", spec.Protocol, spec.ID, listenErr)
				}
				server.startHealthLoop(ctx)
				prepared[spec.ID] = &listenerRuntime{
					spec: spec, cfg: listenerCfg, inbound: inboundListener, tunnel: tunnel,
					accounts: eligible, ctx: ctx, cancel: cancel, server: server,
				}
				continue
			}

			endpoint := net.JoinHostPort(spec.ListenAddress, strconv.Itoa(spec.Port))
			if existing != nil && listenerMatchesEndpoint(existing, spec) && configsEqual(existing.cfg, listenerCfg) && listenerSpecsEqualIgnoringID(existing.spec, spec) {
				prepared[spec.ID] = existing
				reused[existing] = struct{}{}
				if existing.spec.ID != spec.ID {
					pendingRenames = append(pendingRenames, pendingRuntimeRename{runtime: existing, spec: spec})
				}
				continue
			}
			server, serverErr := newServerForListener(listenerCfg, dial, spec.ID, spec.DefaultProfileID, spec.Protocol)
			if serverErr != nil {
				rollback()
				return serverErr
			}
			if renamed && existing != nil && existing.server != nil {
				server.migrateRuntimeStateFrom(existing.server)
			}
			var listenConfig net.ListenConfig
			listener, listenErr := listenConfig.Listen(context.Background(), "tcp", endpoint)
			if listenErr != nil {
				if listenerConflictsWithEndpoint(existing, spec) {
					displaced[sourceID] = existing
					m.mu.Lock()
					delete(m.listeners, sourceID)
					m.mu.Unlock()
					closeListenerRuntime(existing)
					listener, listenErr = listenConfig.Listen(context.Background(), "tcp", endpoint)
				}
			}
			if listenErr != nil {
				server.Close()
				rollback()
				return fmt.Errorf("listen SOCKS5 %s: %w", spec.ID, listenErr)
			}
			ctx, cancel := context.WithCancel(context.Background())
			prepared[spec.ID] = &listenerRuntime{spec: spec, cfg: listenerCfg, listener: listener, ctx: ctx, cancel: cancel, server: server}
		}
	}

	m.mu.Lock()
	for _, rename := range pendingRenames {
		rename.runtime.spec = rename.spec
		if rename.runtime.server != nil {
			rename.runtime.server.renameListenerID(rename.spec.ID)
		}
	}
	m.cfg = normalized
	m.specs = append([]ListenerSpec{}, normalizedListeners...)
	m.listeners = prepared
	m.mu.Unlock()

	for _, runtime := range old {
		if _, kept := reused[runtime]; kept {
			continue
		}
		closeListenerRuntime(runtime)
	}
	for _, runtime := range prepared {
		if _, kept := reused[runtime]; kept || runtime.listener == nil {
			continue
		}
		go m.serveRuntime(runtime)
	}
	return nil
}

func configsEqual(a, b Config) bool {
	return reflect.DeepEqual(a, b)
}

func listenerSpecsEqualIgnoringID(a, b ListenerSpec) bool {
	a.ID = ""
	b.ID = ""
	return reflect.DeepEqual(a, b)
}

// Dual-stack wildcard binds such as 0.0.0.0:port report a bound address of
// [::]:port on Linux, so compare normalized host IPs and ports instead of raw strings.
func listenerAddrHostPort(addr net.Addr) (string, int, bool) {
	if addr == nil {
		return "", 0, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		if len(tcpAddr.IP) == 0 {
			return "::", tcpAddr.Port, true
		}
		return tcpAddr.IP.String(), tcpAddr.Port, true
	}
	host, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", 0, false
	}
	if strings.TrimSpace(host) == "" {
		host = "::"
	}
	return host, port, true
}

func normalizeListenIP(host string) net.IP {
	trimmed := strings.TrimSpace(host)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if zoneIndex := strings.IndexByte(trimmed, '%'); zoneIndex >= 0 {
		trimmed = trimmed[:zoneIndex]
	}
	return net.ParseIP(trimmed)
}

func listenerMatchesEndpoint(existing *listenerRuntime, spec ListenerSpec) bool {
	if existing == nil || existing.listener == nil {
		return false
	}
	boundHost, boundPort, ok := listenerAddrHostPort(existing.listener.Addr())
	if !ok || boundPort != spec.Port {
		return false
	}
	if existing.spec.Port == spec.Port && strings.EqualFold(strings.TrimSpace(existing.spec.ListenAddress), strings.TrimSpace(spec.ListenAddress)) {
		return true
	}
	boundIP := normalizeListenIP(boundHost)
	wantIP := normalizeListenIP(spec.ListenAddress)
	if boundIP != nil && wantIP != nil {
		return boundIP.Equal(wantIP) || (boundIP.IsUnspecified() && wantIP.IsUnspecified())
	}
	return false
}

func transportsOverlap(a, b []TransportProtocol) bool {
	for _, ta := range a {
		for _, tb := range b {
			if ta == tb {
				return true
			}
		}
	}
	return false
}

func runtimeEndpointHostPort(existing *listenerRuntime) (string, int, bool) {
	if existing == nil {
		return "", 0, false
	}
	if existing.listener != nil {
		return listenerAddrHostPort(existing.listener.Addr())
	}
	if existing.inbound != nil {
		raw := strings.TrimSpace(existing.inbound.Address())
		if raw != "" {
			first := strings.TrimSpace(strings.Split(raw, ",")[0])
			if host, portText, err := net.SplitHostPort(first); err == nil {
				if port, convErr := strconv.Atoi(portText); convErr == nil {
					if strings.TrimSpace(host) == "" {
						host = "::"
					}
					return host, port, true
				}
			}
		}
		if existing.spec.Port > 0 {
			return existing.spec.ListenAddress, existing.spec.Port, true
		}
	}
	return "", 0, false
}

func listenerConflictsWithEndpoint(existing *listenerRuntime, spec ListenerSpec) bool {
	if existing == nil || !existing.isRunning() {
		return false
	}
	if !transportsOverlap(listenerTransports(existing.spec), listenerTransports(spec)) {
		return false
	}
	if listenerMatchesEndpoint(existing, spec) {
		return true
	}
	boundHost, boundPort, ok := runtimeEndpointHostPort(existing)
	if !ok || boundPort != spec.Port {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(existing.spec.ListenAddress), strings.TrimSpace(spec.ListenAddress)) {
		return true
	}
	boundIP := normalizeListenIP(boundHost)
	wantIP := normalizeListenIP(spec.ListenAddress)
	if boundIP != nil && wantIP != nil && boundIP.Equal(wantIP) {
		return true
	}
	if (boundIP != nil && boundIP.IsUnspecified()) || (wantIP != nil && wantIP.IsUnspecified()) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(spec.ListenAddress), "localhost") && boundIP != nil && boundIP.IsLoopback() {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(existing.spec.ListenAddress), "localhost") && wantIP != nil && wantIP.IsLoopback() {
		return true
	}
	return false
}

func (m *Manager) restoreRuntime(id string, previous *listenerRuntime, dial DialFunc, packetDial PacketDialFunc) {
	if previous == nil {
		return
	}
	server, err := newServerForListener(previous.cfg, dial, previous.spec.ID, previous.spec.DefaultProfileID, previous.spec.Protocol)
	if err != nil {
		return
	}
	if previous.server != nil {
		server.migrateRuntimeStateFrom(previous.server)
	}
	if packetDial != nil {
		server.packetDial = packetDial
	}
	if handler, isMihomo := getInboundProtocol(previous.spec.Protocol); isMihomo {
		inboundListener, buildErr := handler.BuildListener(previous.spec, previous.accounts)
		if buildErr != nil {
			server.Close()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		tunnel := newGatewayTunnel(ctx, server, previous.spec)
		if listenErr := inboundListener.Listen(tunnel); listenErr != nil {
			cancel()
			safeCloseInbound(inboundListener)
			server.Close()
			return
		}
		server.startHealthLoop(ctx)
		restored := &listenerRuntime{
			spec: previous.spec, cfg: previous.cfg, inbound: inboundListener, tunnel: tunnel,
			accounts: previous.accounts, ctx: ctx, cancel: cancel, server: server,
		}
		m.mu.Lock()
		if m.listeners == nil {
			m.listeners = make(map[string]*listenerRuntime)
		}
		m.listeners[id] = restored
		m.mu.Unlock()
		return
	}

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", net.JoinHostPort(previous.spec.ListenAddress, strconv.Itoa(previous.spec.Port)))
	if err != nil {
		server.Close()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	restored := &listenerRuntime{spec: previous.spec, cfg: previous.cfg, listener: listener, ctx: ctx, cancel: cancel, server: server}
	m.mu.Lock()
	if m.listeners == nil {
		m.listeners = make(map[string]*listenerRuntime)
	}
	m.listeners[id] = restored
	m.mu.Unlock()
	go m.serveRuntime(restored)
}

func safeCloseInbound(in constant.InboundListener) {
	if in == nil {
		return
	}
	defer func() { _ = recover() }()
	_ = in.Close()
}

func closeListenerRuntime(runtime *listenerRuntime) {
	if runtime == nil {
		return
	}
	runtime.closeOnce.Do(func() {
		if runtime.cancel != nil {
			runtime.cancel()
		}
		if runtime.tunnel != nil {
			runtime.tunnel.Close()
		}
		if runtime.inbound != nil {
			safeCloseInbound(runtime.inbound)
		}
		if runtime.listener != nil {
			_ = runtime.listener.Close()
		}
		if runtime.server != nil {
			runtime.server.Close()
		}
	})
}

func closeListenerRuntimes(runtimes map[string]*listenerRuntime) {
	for _, runtime := range runtimes {
		closeListenerRuntime(runtime)
	}
}

func closeNewListenerRuntimes(runtimes map[string]*listenerRuntime, reused map[*listenerRuntime]struct{}) {
	for _, runtime := range runtimes {
		if _, kept := reused[runtime]; !kept {
			closeListenerRuntime(runtime)
		}
	}
}

func (m *Manager) serveRuntime(runtime *listenerRuntime) {
	if serveErr := runtime.server.Serve(runtime.ctx, runtime.listener); serveErr != nil {
		utils.Warn("SOCKS5 listener %s stopped: %v", runtime.currentID(), serveErr)
	}
	runtime.server.Close()
	m.mu.Lock()
	for id, current := range m.listeners {
		if current == runtime {
			delete(m.listeners, id)
		}
	}
	m.mu.Unlock()
}

func (m *Manager) StartFromSettings() error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	return m.Apply(cfg)
}

func (m *Manager) Stop() {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	runtimes := m.listeners
	m.listeners = nil
	m.mu.Unlock()
	closeListenerRuntimes(runtimes)
}

func (m *Manager) runtimeSnapshot() []*listenerRuntime {
	m.mu.Lock()
	result := make([]*listenerRuntime, 0, len(m.listeners))
	for _, runtime := range m.listeners {
		result = append(result, runtime)
	}
	m.mu.Unlock()
	sort.Slice(result, func(i, j int) bool { return result[i].currentID() < result[j].currentID() })
	return result
}

func (m *Manager) GatewaySnapshot() GatewaySnapshot {
	var result GatewaySnapshot
	for _, runtime := range m.runtimeSnapshot() {
		stats := runtime.server.Stats()
		result.ActiveConnections += stats.ActiveConnections
		result.TotalConnections += stats.TotalConnections
		result.SuccessfulConnections += stats.SuccessfulConnections
		result.FailedConnections += stats.FailedConnections
		result.UploadBytes += stats.UploadBytes
		result.DownloadBytes += stats.DownloadBytes
	}
	return result
}

func (m *Manager) Connections() []ConnectionSnapshot {
	result := make([]ConnectionSnapshot, 0)
	for _, runtime := range m.runtimeSnapshot() {
		result = append(result, runtime.server.Connections()...)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].StartedAt.Before(result[j].StartedAt) })
	return result
}

func (m *Manager) HealthSnapshot() HealthSnapshot {
	summary, health := m.collectHealth()
	nodes := make([]NodeHealthSnapshot, 0, len(health))
	for _, node := range health {
		snapshot := node.state.snapshot(time.Now())
		snapshot.ListenerID = node.listenerID
		snapshot.DialerMode = node.dialerMode
		nodes = append(nodes, snapshot)
	}
	sortHealthSnapshots(nodes)
	truncated := len(nodes) > healthSnapshotNodeLimit
	if truncated {
		nodes = nodes[:healthSnapshotNodeLimit]
	}
	return HealthSnapshot{HealthSummary: summary, Nodes: nodes, Truncated: truncated}
}

func (m *Manager) HealthSummary() HealthSummary {
	summary, _ := m.collectHealth()
	return summary
}

// ApplyAccountChange applies the latest saved accounts and rolls back both persisted storage
// and in-memory account tables if reapplying encrypted listeners fails.
func (m *Manager) ApplyAccountChange(cfg Config, previous []Account) error {
	if err := m.ReloadAccounts(); err != nil {
		restoreErr := RestoreAccounts(previous)
		for _, runtime := range m.runtimeSnapshot() {
			runtime.server.accounts.replace(previous)
		}
		return errors.Join(err, restoreErr)
	}
	return nil
}

func (m *Manager) ReloadAccounts() error {
	base, err := LoadConfig()
	if err != nil {
		return err
	}
	accounts, err := loadAccounts(base)
	if err != nil {
		return err
	}
	runningEncrypted := false
	for _, runtime := range m.runtimeSnapshot() {
		if runtime.inbound != nil {
			runningEncrypted = true
			break
		}
	}
	if runningEncrypted && base.Enabled {
		if err := m.Apply(base); err != nil {
			return err
		}
	}
	for _, runtime := range m.runtimeSnapshot() {
		runtime.server.accounts.replace(accounts)
	}
	return nil
}

func (m *Manager) ReloadRoutingProfiles() error {
	base, err := LoadConfig()
	if err != nil {
		return err
	}
	profiles, err := ListRoutingProfiles(base)
	if err != nil {
		return err
	}
	listeners, loadErr := LoadListeners(base)
	var selfEndpoints []string
	if loadErr == nil {
		selfEndpoints = collectSelfLoopEndpoints(base, listeners)
	}
	for _, runtime := range m.runtimeSnapshot() {
		runtimeBase := base
		if len(selfEndpoints) > 0 {
			runtimeBase.SelfLoopEndpoints = append([]string{}, selfEndpoints...)
		} else if len(runtime.cfg.SelfLoopEndpoints) > 0 {
			runtimeBase.SelfLoopEndpoints = append([]string{}, runtime.cfg.SelfLoopEndpoints...)
		}
		runtime.server.profiles.replace(runtimeBase, profiles)
	}
	return nil
}

var ErrListenerNotRunning = errors.New("proxy gateway listener is not running")

func (m *Manager) monitoringServers(listenerID string) ([]*Server, error) {
	runtimes := m.runtimeSnapshot()
	servers := make([]*Server, 0, len(runtimes))
	for _, runtime := range runtimes {
		if listenerID == "" || listenerID == runtime.currentID() {
			servers = append(servers, runtime.server)
		}
	}
	if listenerID != "" && len(servers) == 0 {
		return nil, ErrListenerNotRunning
	}
	return servers, nil
}

func (m *Manager) RoutingSnapshot(query RoutingSnapshotQuery) (RoutingSnapshotPage, error) {
	servers, err := m.monitoringServers(query.ListenerID)
	if err != nil {
		return emptyRoutingSnapshot(query), err
	}
	return routingSnapshot(query, servers)
}

func (m *Manager) ResetGatewayStats() bool {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	runtimes := m.runtimeSnapshot()
	for _, runtime := range runtimes {
		runtime.server.registry.resetStats()
	}
	return len(runtimes) > 0
}

func (m *Manager) ResetNodeRuntimeStats() {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	runtimes := m.runtimeSnapshot()
	for _, runtime := range runtimes {
		runtime.server.router.runtime.reset()
	}
}

func (m *Manager) TriggerHealthProbe(listenerID, profileID string) (started bool, available bool, err error) {
	servers, err := m.monitoringServers(listenerID)
	if err != nil || len(servers) == 0 {
		return false, false, err
	}
	var targets []models.Node
	respectDialer := false
	if profileID != "" {
		var profile RoutingProfile
		profile, targets, err = servers[0].candidateNodesForProfile(profileID)
		if err != nil {
			return false, false, err
		}
		respectDialer = profile.RespectNodeDialer
	}
	for _, server := range servers {
		began, ready := server.triggerHealthProbeForMode(targets, respectDialer, profileID != "")
		started = started || began
		available = available || ready
	}
	return started, available, nil
}

func (m *Manager) CloseConnection(id string) bool {
	for _, runtime := range m.runtimeSnapshot() {
		if runtime.server.registry.close(id) {
			return true
		}
	}
	return false
}

func (m *Manager) CloseAllConnections() {
	for _, runtime := range m.runtimeSnapshot() {
		runtime.server.registry.closeAll()
	}
}

func (m *Manager) Status() (bool, string) {
	statuses := m.ListenerStatuses()
	if len(statuses) == 0 {
		return false, ""
	}
	for _, status := range statuses {
		if status.ID == defaultProfileID && status.Running {
			return true, status.BoundAddress
		}
	}
	for _, status := range statuses {
		if status.Running {
			return true, status.BoundAddress
		}
	}
	return false, ""
}

func (m *Manager) ListenerStatuses() []ListenerStatus {
	m.mu.Lock()
	base := m.cfg
	listeners := append([]ListenerSpec{}, m.specs...)
	runtimes := make(map[string]*listenerRuntime, len(m.listeners))
	for id, runtime := range m.listeners {
		runtimes[id] = runtime
	}
	m.mu.Unlock()
	if strings.TrimSpace(base.ListenAddress) == "" {
		if loaded, loadErr := LoadConfig(); loadErr == nil {
			base = loaded
		}
	}
	if len(listeners) == 0 {
		loaded, err := LoadListeners(base)
		if err == nil {
			listeners = loaded
		}
	}
	allAccounts, _ := loadAccounts(base)
	result := make([]ListenerStatus, 0, len(listeners))
	for _, spec := range listeners {
		pubHost, pubPort := ResolveEffectivePublicEndpoint(base, spec)
		expandedCount := 0
		if IsMihomoInboundProtocol(spec.Protocol) {
			expandedCount = len(resolveListenerAccounts(spec, allAccounts))
		}
		supportsUDP, udpMode := listenerUDPCapability(spec)
		status := ListenerStatus{
			ListenerSpec:        SanitizeListenerSpec(spec),
			EffectivePublicHost: pubHost,
			EffectivePublicPort: pubPort,
			Transports:          listenerTransports(spec),
			SupportsUDP:         supportsUDP,
			UDPMode:             udpMode,
			ExpandedNodeCount:   expandedCount,
		}
		if runtime := runtimes[spec.ID]; runtime != nil && runtime.isRunning() {
			status.Running = true
			status.BoundAddress = runtime.boundAddress()
			requireAuth := runtime.cfg.RequireAuth
			status.EffectiveRequireAuth = &requireAuth
		}
		result = append(result, status)
	}
	return result
}

func (m *Manager) SetDialFuncForTest(dial DialFunc) func() {
	m.mu.Lock()
	previous := m.dial
	m.dial = dial
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		m.dial = previous
		m.mu.Unlock()
	}
}

func (m *Manager) SetPacketDialFuncForTest(dial PacketDialFunc) func() {
	m.mu.Lock()
	previous := m.packetDial
	m.packetDial = dial
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		m.packetDial = previous
		m.mu.Unlock()
	}
}
