package socks5

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"sublink/models"
)

const (
	ProtocolSOCKS5   = "socks5"
	ProtocolHTTP     = "http"
	ProtocolMixed    = "mixed"
	settingListeners = "socks5_listeners"
	maxListeners     = 64
)

var (
	listenerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	listenersMu       sync.Mutex
)

// ListenerSpec describes one proxy inbound endpoint (local SOCKS5/HTTP/Mixed or
// public encrypted VLESS Reality / Shadowsocks / Hysteria2).
type ListenerSpec struct {
	Protocol          string                  `json:"protocol"`
	ID                string                  `json:"id"`
	Enabled           bool                    `json:"enabled"`
	ListenAddress     string                  `json:"listenAddress"`
	Port              int                     `json:"port"`
	PublicHost        string                  `json:"publicHost,omitempty"`
	PublicPort        int                     `json:"publicPort,omitempty"`
	NodeNamePrefix    string                  `json:"nodeNamePrefix,omitempty"`
	DefaultProfileID  string                  `json:"defaultProfileId"`
	RequireAuth       *bool                   `json:"requireAuth,omitempty"`
	AllowedAccountIDs []string                `json:"allowedAccountIds,omitempty"`
	ProtocolOptions   ListenerProtocolOptions `json:"protocolOptions,omitempty"`
}

type ListenerStatus struct {
	ListenerSpec
	Running              bool                `json:"running"`
	BoundAddress         string              `json:"boundAddress,omitempty"`
	EffectiveRequireAuth *bool               `json:"effectiveRequireAuth,omitempty"`
	EffectivePublicHost  string              `json:"effectivePublicHost,omitempty"`
	EffectivePublicPort  int                 `json:"effectivePublicPort,omitempty"`
	Transports           []TransportProtocol `json:"transports,omitempty"`
	SupportsUDP          bool                `json:"supportsUdp"`
	UDPMode              string              `json:"udpMode,omitempty"`
	ExpandedNodeCount    int                 `json:"expandedNodeCount"`
}

// SanitizeListenerSpec removes encrypted/plaintext secrets from a listener before returning it via API.
func SanitizeListenerSpec(spec ListenerSpec) ListenerSpec {
	out := spec
	out.AllowedAccountIDs = append([]string{}, spec.AllowedAccountIDs...)
	out.ProtocolOptions = sanitizeListenerProtocolOptions(spec.Protocol, spec.ProtocolOptions)
	return out
}

func legacyListener(base Config) ListenerSpec {
	return ListenerSpec{
		ID: defaultProfileID, Protocol: ProtocolSOCKS5, Enabled: true, ListenAddress: base.ListenAddress,
		Port: base.Port, DefaultProfileID: defaultProfileID,
	}
}

func normalizeInboundProtocol(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ProtocolSOCKS5, nil
	}
	switch value {
	case ProtocolSOCKS5, ProtocolHTTP, ProtocolMixed:
		return value, nil
	}
	if IsMihomoInboundProtocol(value) {
		return value, nil
	}
	return "", errors.New("listener protocol must be socks5, http, mixed, vless, vless_ws, shadowsocks, hysteria2, trojan, vmess, tuic, or anytls")
}

func normalizeListenerWithExisting(base Config, input ListenerSpec, existing *ListenerSpec) (ListenerSpec, error) {
	protocol, err := normalizeInboundProtocol(input.Protocol)
	if err != nil {
		return input, err
	}
	input.Protocol = protocol
	input.ID = strings.ToLower(strings.TrimSpace(input.ID))
	input.ListenAddress = strings.TrimSpace(input.ListenAddress)
	input.PublicHost = strings.TrimSpace(input.PublicHost)
	input.NodeNamePrefix = strings.TrimSpace(input.NodeNamePrefix)
	input.DefaultProfileID = strings.ToLower(strings.TrimSpace(input.DefaultProfileID))
	input.AllowedAccountIDs = normalizeStringList(input.AllowedAccountIDs, strings.ToLower, strings.ToLower)
	if !listenerIDPattern.MatchString(input.ID) {
		return input, errors.New("SOCKS5 listener ID must start with a letter or digit and contain only lowercase letters, digits, underscores, or hyphens")
	}
	if input.ListenAddress == "" {
		if IsMihomoInboundProtocol(protocol) {
			input.ListenAddress = "0.0.0.0"
		} else {
			input.ListenAddress = defaultListenAddress
		}
	}
	if input.Port < 1 || input.Port > 65535 {
		return input, errors.New("SOCKS5 listener port must be between 1 and 65535")
	}
	if input.PublicPort < 0 || input.PublicPort > 65535 {
		return input, errors.New("listener public port must be between 0 and 65535")
	}
	if len(input.PublicHost) > 255 {
		return input, errors.New("listener public host must be at most 255 bytes")
	}
	if len(input.NodeNamePrefix) > 64 {
		return input, errors.New("listener node name prefix must be at most 64 bytes")
	}
	if input.DefaultProfileID == "" {
		input.DefaultProfileID = defaultProfileID
	}
	profiles, err := newRoutingProfileStore(base)
	if err != nil {
		return input, err
	}
	if _, _, ok := profiles.resolve(input.DefaultProfileID); !ok {
		return input, errors.New("SOCKS5 listener default routing profile was not found or is disabled")
	}
	if IsMihomoInboundProtocol(protocol) {
		// Encrypted public protocols always authenticate via user credentials (UUID/PSK/password).
		reqAuth := true
		input.RequireAuth = &reqAuth
		var existingOpts *ListenerProtocolOptions
		if existing != nil && existing.Protocol == protocol {
			existingOpts = &existing.ProtocolOptions
		}
		normalizedOpts, optErr := normalizeListenerProtocolOptions(protocol, input.ProtocolOptions, existingOpts)
		if optErr != nil {
			return input, optErr
		}
		input.ProtocolOptions = normalizedOpts
		return input, nil
	}

	input.ProtocolOptions = ListenerProtocolOptions{}
	requireAuth := base.RequireAuth
	if input.RequireAuth != nil {
		requireAuth = *input.RequireAuth
	}
	if input.Enabled && !requireAuth && !isLoopbackListenAddress(input.ListenAddress) {
		return input, errors.New("SOCKS5 authentication can only be disabled on a loopback listen address")
	}
	return input, nil
}

func normalizeListener(base Config, input ListenerSpec) (ListenerSpec, error) {
	return normalizeListenerWithExisting(base, input, nil)
}

func normalizeListeners(base Config, listeners []ListenerSpec) ([]ListenerSpec, error) {
	if len(listeners) > maxListeners {
		return nil, fmt.Errorf("SOCKS5 listeners exceed the limit of %d", maxListeners)
	}
	result := make([]ListenerSpec, 0, len(listeners))
	seenIDs := make(map[string]struct{}, len(listeners))
	seenEndpoints := make(map[string]struct{}, len(listeners))
	for _, item := range listeners {
		normalized, err := normalizeListener(base, item)
		if err != nil {
			return nil, fmt.Errorf("invalid SOCKS5 listener %q: %w", item.ID, err)
		}
		if _, exists := seenIDs[normalized.ID]; exists {
			return nil, fmt.Errorf("duplicate SOCKS5 listener ID %q", normalized.ID)
		}
		if normalized.Enabled {
			addrPort := strings.ToLower(net.JoinHostPort(normalized.ListenAddress, strconv.Itoa(normalized.Port)))
			for _, transport := range listenerTransports(normalized) {
				endpoint := string(transport) + "://" + addrPort
				if _, exists := seenEndpoints[endpoint]; exists {
					return nil, fmt.Errorf("duplicate SOCKS5 listener endpoint %q", endpoint)
				}
				seenEndpoints[endpoint] = struct{}{}
			}
		}
		seenIDs[normalized.ID] = struct{}{}
		result = append(result, normalized)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func LoadListeners(base Config) ([]ListenerSpec, error) {
	value, err := models.GetSetting(settingListeners)
	if err != nil || strings.TrimSpace(value) == "" {
		return []ListenerSpec{legacyListener(base)}, nil
	}
	var listeners []ListenerSpec
	if err := json.Unmarshal([]byte(value), &listeners); err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 listeners: %w", err)
	}
	for i := range listeners {
		if IsMihomoInboundProtocol(listeners[i].Protocol) {
			decrypted, decErr := decryptListenerProtocolOptions(listeners[i].Protocol, listeners[i].ProtocolOptions)
			if decErr != nil {
				return nil, fmt.Errorf("decrypt listener %q protocol secrets: %w", listeners[i].ID, decErr)
			}
			listeners[i].ProtocolOptions = decrypted
		}
	}
	return normalizeListeners(base, listeners)
}

func SaveListeners(base Config, listeners []ListenerSpec) ([]ListenerSpec, error) {
	normalized, err := normalizeListeners(base, listeners)
	if err != nil {
		return nil, err
	}
	stored := make([]ListenerSpec, len(normalized))
	for i, item := range normalized {
		stored[i] = item
		if IsMihomoInboundProtocol(item.Protocol) {
			encrypted, encErr := encryptListenerProtocolOptions(item.Protocol, item.ProtocolOptions)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt listener %q protocol secrets: %w", item.ID, encErr)
			}
			stored[i].ProtocolOptions = encrypted
		}
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if err := models.SetSetting(settingListeners, string(encoded)); err != nil {
		return nil, err
	}
	return normalized, nil
}

func ListListeners(base Config) ([]ListenerSpec, error) {
	listeners, err := LoadListeners(base)
	if err != nil {
		return nil, err
	}
	sanitized := make([]ListenerSpec, 0, len(listeners))
	for _, item := range listeners {
		sanitized = append(sanitized, SanitizeListenerSpec(item))
	}
	return sanitized, nil
}

func CreateListener(base Config, input ListenerSpec) (ListenerSpec, error) {
	listenersMu.Lock()
	defer listenersMu.Unlock()
	listeners, err := LoadListeners(base)
	if err != nil {
		return input, err
	}
	if len(listeners) >= maxListeners {
		return input, fmt.Errorf("SOCKS5 listeners are limited to %d", maxListeners)
	}
	normalized, err := normalizeListenerWithExisting(base, input, nil)
	if err != nil {
		return input, err
	}
	listeners = append(listeners, normalized)
	if _, err := SaveListeners(base, listeners); err != nil {
		return input, err
	}
	return SanitizeListenerSpec(normalized), nil
}

func UpdateListener(base Config, id string, input ListenerSpec) (ListenerSpec, error) {
	listenersMu.Lock()
	defer listenersMu.Unlock()
	id = strings.ToLower(strings.TrimSpace(id))
	listeners, err := LoadListeners(base)
	if err != nil {
		return input, err
	}
	targetID := strings.ToLower(strings.TrimSpace(input.ID))
	if targetID == "" {
		targetID = id
	}
	input.ID = targetID
	index := -1
	for i := range listeners {
		if listeners[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return input, errors.New("SOCKS5 listener was not found")
	}
	normalized, err := normalizeListenerWithExisting(base, input, &listeners[index])
	if err != nil {
		return input, err
	}
	listeners[index] = normalized
	if _, err := SaveListeners(base, listeners); err != nil {
		return input, err
	}
	return SanitizeListenerSpec(normalized), nil
}

// DockerPortConflict describes two or more enabled listeners sharing the same host port and transport.
type DockerPortConflict struct {
	HostPort    int               `json:"hostPort"`
	Transport   TransportProtocol `json:"transport"`
	ListenerIDs []string          `json:"listenerIds"`
}

// BuildDockerPortMappings computes the Docker port publish list (TCP/UDP) needed
// for all enabled listeners so Docker VPS deployments don't miss UDP mappings.
func BuildDockerPortMappings(base Config, listeners []ListenerSpec) []DockerPortMapping {
	mappings, _ := BuildDockerPortMappingsChecked(base, listeners)
	return mappings
}

// BuildDockerPortMappingsChecked builds Docker port mappings and detects hostPort/transport
// collisions across enabled listeners that would prevent Docker from starting.
func BuildDockerPortMappingsChecked(base Config, listeners []ListenerSpec) ([]DockerPortMapping, []DockerPortConflict) {
	mappings := make([]DockerPortMapping, 0, len(listeners)*2)
	type bindingKey struct {
		hostPort  int
		transport TransportProtocol
	}
	byBinding := make(map[bindingKey][]string, len(listeners)*2)
	for _, spec := range listeners {
		if !spec.Enabled {
			continue
		}
		_, hostPort := ResolveEffectivePublicEndpoint(base, spec)
		for _, transport := range listenerTransports(spec) {
			entry := fmt.Sprintf("%d:%d/%s", hostPort, spec.Port, transport)
			mappings = append(mappings, DockerPortMapping{
				ListenerID:    spec.ID,
				Protocol:      spec.Protocol,
				Transport:     transport,
				ContainerPort: spec.Port,
				HostPort:      hostPort,
				ComposeEntry:  entry,
				DockerFlag:    "-p " + entry,
			})
			key := bindingKey{hostPort: hostPort, transport: transport}
			byBinding[key] = append(byBinding[key], spec.ID)
		}
	}
	conflicts := make([]DockerPortConflict, 0)
	for key, ids := range byBinding {
		if len(ids) > 1 {
			sortedIDs := append([]string(nil), ids...)
			sort.Strings(sortedIDs)
			conflicts = append(conflicts, DockerPortConflict{
				HostPort:    key.hostPort,
				Transport:   key.transport,
				ListenerIDs: sortedIDs,
			})
		}
	}
	sort.Slice(conflicts, func(i, j int) bool {
		if conflicts[i].HostPort != conflicts[j].HostPort {
			return conflicts[i].HostPort < conflicts[j].HostPort
		}
		return conflicts[i].Transport < conflicts[j].Transport
	})
	return mappings, conflicts
}

func DeleteListener(base Config, id string) error {
	listenersMu.Lock()
	defer listenersMu.Unlock()
	id = strings.ToLower(strings.TrimSpace(id))
	listeners, err := LoadListeners(base)
	if err != nil {
		return err
	}
	result := make([]ListenerSpec, 0, len(listeners))
	found := false
	for _, listener := range listeners {
		if listener.ID == id {
			found = true
			continue
		}
		result = append(result, listener)
	}
	if !found {
		return errors.New("SOCKS5 listener was not found")
	}
	_, err = SaveListeners(base, result)
	return err
}

func RoutingProfileReferencedByListener(base Config, profileID string) (bool, error) {
	listeners, err := LoadListeners(base)
	if err != nil {
		return false, err
	}
	profileID = strings.ToLower(strings.TrimSpace(profileID))
	for _, listener := range listeners {
		if listener.DefaultProfileID == profileID {
			return true, nil
		}
	}
	return false, nil
}

func listenerConfig(base Config, spec ListenerSpec) (Config, error) {
	cfg := base
	cfg.ListenAddress = spec.ListenAddress
	cfg.Port = spec.Port
	if spec.RequireAuth != nil {
		cfg.RequireAuth = *spec.RequireAuth
	}
	if IsMihomoInboundProtocol(spec.Protocol) {
		cfg.RequireAuth = true
		return normalizeGatewayConfig(cfg, true)
	}
	return NormalizeConfig(cfg)
}

// ApplyListenerChange publishes the saved listener definitions or restores the previous definitions.
func (m *Manager) ApplyListenerChange(cfg Config, previous []ListenerSpec) error {
	return m.ApplyListenerChangeWithRename(cfg, previous, "", "", nil)
}

// ApplyListenerChangeWithRename publishes saved listeners while migrating runtime state for
// an optional oldID -> newID rename. On failure it restores previous listeners and any
// migrated gateway subscription references.
func (m *Manager) ApplyListenerChangeWithRename(cfg Config, previous []ListenerSpec, oldID, newID string, previousSubscriptions map[int][]string) error {
	oldID = strings.ToLower(strings.TrimSpace(oldID))
	newID = strings.ToLower(strings.TrimSpace(newID))
	var renames map[string]string
	if oldID != "" && newID != "" && oldID != newID {
		renames = map[string]string{newID: oldID}
	}
	if err := m.ApplyWithRenames(cfg, renames); err != nil {
		_, restoreListenerErr := SaveListeners(cfg, previous)
		restoreSubErr := models.RestoreGatewaySubscriptionListenerIDs(previousSubscriptions)
		return errors.Join(err, restoreListenerErr, restoreSubErr)
	}
	return nil
}
