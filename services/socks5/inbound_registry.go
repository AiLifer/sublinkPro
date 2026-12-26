package socks5

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"sublink/models"

	"github.com/metacubex/mihomo/constant"
)

const (
	ProtocolVLESS       = "vless"
	ProtocolVLESSWS     = "vless_ws"
	ProtocolShadowsocks = "shadowsocks"
	ProtocolHysteria2   = "hysteria2"
	ProtocolTrojan      = "trojan"
	ProtocolVMess       = "vmess"
	ProtocolTUIC        = "tuic"
	ProtocolAnyTLS      = "anytls"
)

// TransportProtocol describes the L4 socket protocol(s) bound by an inbound listener.
type TransportProtocol string

const (
	TransportTCP TransportProtocol = "tcp"
	TransportUDP TransportProtocol = "udp"
)

// UDP capability modes exposed to operators and client UIs.
const (
	UDPModeNative = "native" // Native UDP / QUIC relay (requires UDP port open on host/Docker)
	UDPModeTunnel = "tunnel" // UDP carried inside TCP/TLS tunnel (no host UDP port needed)
	UDPModeNone   = "none"   // TCP only, UDP not supported
)

// ListenerProtocolOptions stores protocol-specific settings for encrypted inbounds.
// Sensitive fields (RealityPrivateKey, TLSPrivateKey, ServerPassword, ObfsPassword)
// are encrypted at rest via models.EncryptLocalSecret and stripped from public API output.
type ListenerProtocolOptions struct {
	// VLESS Reality
	RealityDest        string   `json:"realityDest,omitempty"`
	RealityServerNames []string `json:"realityServerNames,omitempty"`
	RealityPrivateKey  string   `json:"realityPrivateKey,omitempty"`
	RealityPublicKey   string   `json:"realityPublicKey,omitempty"`
	RealityShortIDs    []string `json:"realityShortIds,omitempty"`
	RealityFingerprint string   `json:"realityFingerprint,omitempty"`
	VLESSFlow          string   `json:"vlessFlow,omitempty"`

	// Shadowsocks
	Cipher         string `json:"cipher,omitempty"`
	ServerPassword string `json:"serverPassword,omitempty"`
	UDPEnabled     *bool  `json:"udpEnabled,omitempty"`

	// Hysteria2 / TLS (shared across TLS-backed protocols)
	TLSMode         string `json:"tlsMode,omitempty"` // none | self_signed | custom_pem
	TLSCertificate  string `json:"tlsCertificate,omitempty"`
	TLSPrivateKey   string `json:"tlsPrivateKey,omitempty"`
	TLSSNI          string `json:"tlsSni,omitempty"`
	CertFingerprint string `json:"certFingerprint,omitempty"`
	DisableCertPin  bool   `json:"disableCertPin,omitempty"`
	AllowInsecure   *bool  `json:"allowInsecure,omitempty"`
	Obfs            string `json:"obfs,omitempty"` // "" | salamander
	ObfsPassword    string `json:"obfsPassword,omitempty"`
	UpMbps          int    `json:"upMbps,omitempty"`
	DownMbps        int    `json:"downMbps,omitempty"`
	Masquerade      string `json:"masquerade,omitempty"`

	// WebSocket / Transport (VLESS WS+TLS, Trojan, VMess)
	Transport         string `json:"transport,omitempty"` // tcp | ws
	WSPath            string `json:"wsPath,omitempty"`
	WSHost            string `json:"wsHost,omitempty"`
	WSMaxEarlyData    int    `json:"wsMaxEarlyData,omitempty"`
	WSEarlyDataHeader string `json:"wsEarlyDataHeader,omitempty"`

	// TUIC v5
	CongestionControl string   `json:"congestionControl,omitempty"` // bbr | cubic | new_reno
	UDPRelayMode      string   `json:"udpRelayMode,omitempty"`      // native | quic
	ALPN              []string `json:"alpn,omitempty"`

	// AnyTLS
	PaddingScheme string `json:"paddingScheme,omitempty"`

	HasRealityKey   bool `json:"hasRealityKey,omitempty"`
	HasTLSKey       bool `json:"hasTlsKey,omitempty"`
	HasServerPass   bool `json:"hasServerPassword,omitempty"`
	HasObfsPassword bool `json:"hasObfsPassword,omitempty"`
	ClearObfsPass   bool `json:"clearObfsPassword,omitempty"`
}

// InboundProtocolMeta describes a registered gateway inbound protocol for UI/API consumers.
type InboundProtocolMeta struct {
	Name              string              `json:"name"`
	Label             string              `json:"label"`
	Category          string              `json:"category"` // encrypted | local
	Transports        []TransportProtocol `json:"transports"`
	DefaultPort       int                 `json:"defaultPort"`
	SupportsMultiUser bool                `json:"supportsMultiUser"`
	SupportsExport    bool                `json:"supportsExport"`
	RequiresCert      bool                `json:"requiresCert"`
	SupportsUDP       bool                `json:"supportsUdp"`
	UDPMode           string              `json:"udpMode,omitempty"`
	Badge             string              `json:"badge,omitempty"`
}

// MaterializedNode represents one client-importable proxy node produced by a
// (listener, account/profile) pair.
type MaterializedNode struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	ListenerID  string `json:"listenerId"`
	AccountID   string `json:"accountId"`
	AccountName string `json:"accountName"`
	ProfileID   string `json:"profileId"`
	ProfileName string `json:"profileName"`
	PublicHost  string `json:"publicHost"`
	PublicPort  int    `json:"publicPort"`
	Link        string `json:"link"`
	Warning     string `json:"warning,omitempty"`
}

// DockerPortMapping summarizes one container-to-host port binding needed for Docker VPS deployments.
type DockerPortMapping struct {
	ListenerID    string            `json:"listenerId"`
	Protocol      string            `json:"protocol"`
	Transport     TransportProtocol `json:"transport"`
	ContainerPort int               `json:"containerPort"`
	HostPort      int               `json:"hostPort"`
	ComposeEntry  string            `json:"composeEntry"`
	DockerFlag    string            `json:"dockerFlag"`
}

// InboundProtocolHandler encapsulates protocol-specific validation, secret encryption,
// mihomo listener construction, and node link materialization.
type InboundProtocolHandler interface {
	Meta() InboundProtocolMeta
	Transports(opts ListenerProtocolOptions) []TransportProtocol
	SupportsUDP(opts ListenerProtocolOptions) (bool, string)
	NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error)
	EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error)
	DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error)
	SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions
	ValidateAccounts(spec ListenerSpec, accounts []Account) error
	BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error)
	MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error)
}

var (
	inboundRegistryMu sync.RWMutex
	inboundRegistry   = map[string]InboundProtocolHandler{}
)

func registerInboundProtocol(handler InboundProtocolHandler) {
	inboundRegistryMu.Lock()
	defer inboundRegistryMu.Unlock()
	name := strings.ToLower(strings.TrimSpace(handler.Meta().Name))
	if name == "" {
		panic("inbound protocol name cannot be empty")
	}
	if _, exists := inboundRegistry[name]; exists {
		panic("duplicate inbound protocol registration: " + name)
	}
	inboundRegistry[name] = handler
}

func getInboundProtocol(name string) (InboundProtocolHandler, bool) {
	inboundRegistryMu.RLock()
	defer inboundRegistryMu.RUnlock()
	h, ok := inboundRegistry[strings.ToLower(strings.TrimSpace(name))]
	return h, ok
}

// IsMihomoInboundProtocol reports whether protocol uses the mihomo listener/inbound engine.
func IsMihomoInboundProtocol(protocol string) bool {
	_, ok := getInboundProtocol(protocol)
	return ok
}

// ListInboundProtocols returns metadata for all supported gateway inbound protocols
// (encrypted mihomo inbounds first, followed by local/legacy protocols).
func ListInboundProtocols() []InboundProtocolMeta {
	inboundRegistryMu.RLock()
	encrypted := make([]InboundProtocolMeta, 0, len(inboundRegistry))
	for _, h := range inboundRegistry {
		encrypted = append(encrypted, h.Meta())
	}
	inboundRegistryMu.RUnlock()

	order := map[string]int{
		ProtocolVLESS:       1,
		ProtocolVLESSWS:     2,
		ProtocolShadowsocks: 3,
		ProtocolHysteria2:   4,
		ProtocolTrojan:      5,
		ProtocolVMess:       6,
		ProtocolTUIC:        7,
		ProtocolAnyTLS:      8,
	}
	sort.Slice(encrypted, func(i, j int) bool {
		oi, oki := order[encrypted[i].Name]
		oj, okj := order[encrypted[j].Name]
		if oki && okj && oi != oj {
			return oi < oj
		}
		return encrypted[i].Name < encrypted[j].Name
	})

	locals := []InboundProtocolMeta{
		{
			Name:              ProtocolMixed,
			Label:             "Mixed (SOCKS5 + HTTP)",
			Category:          "local",
			Transports:        []TransportProtocol{TransportTCP},
			DefaultPort:       7890,
			SupportsMultiUser: true,
			SupportsExport:    false,
			SupportsUDP:       false,
			UDPMode:           UDPModeNone,
		},
		{
			Name:              ProtocolSOCKS5,
			Label:             "SOCKS5",
			Category:          "local",
			Transports:        []TransportProtocol{TransportTCP},
			DefaultPort:       1080,
			SupportsMultiUser: true,
			SupportsExport:    false,
			SupportsUDP:       false,
			UDPMode:           UDPModeNone,
		},
		{
			Name:              ProtocolHTTP,
			Label:             "HTTP",
			Category:          "local",
			Transports:        []TransportProtocol{TransportTCP},
			DefaultPort:       8080,
			SupportsMultiUser: true,
			SupportsExport:    false,
			SupportsUDP:       false,
			UDPMode:           UDPModeNone,
		},
	}
	return append(encrypted, locals...)
}

func listenerTransports(spec ListenerSpec) []TransportProtocol {
	if h, ok := getInboundProtocol(spec.Protocol); ok {
		return h.Transports(spec.ProtocolOptions)
	}
	return []TransportProtocol{TransportTCP}
}

func listenerUDPCapability(spec ListenerSpec) (bool, string) {
	if h, ok := getInboundProtocol(spec.Protocol); ok {
		return h.SupportsUDP(spec.ProtocolOptions)
	}
	return false, UDPModeNone
}

func encryptOptionalSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return models.EncryptLocalSecret(plain)
}

func decryptOptionalSecret(cipher string) (string, error) {
	if strings.TrimSpace(cipher) == "" {
		return "", nil
	}
	return models.DecryptLocalSecret(cipher)
}

func normalizeListenerProtocolOptions(protocol string, input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	h, ok := getInboundProtocol(protocol)
	if !ok {
		return ListenerProtocolOptions{}, nil
	}
	return h.NormalizeOptions(input, existing)
}

func encryptListenerProtocolOptions(protocol string, opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	h, ok := getInboundProtocol(protocol)
	if !ok {
		return ListenerProtocolOptions{}, nil
	}
	return h.EncryptSecrets(opts)
}

func decryptListenerProtocolOptions(protocol string, opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	h, ok := getInboundProtocol(protocol)
	if !ok {
		return ListenerProtocolOptions{}, nil
	}
	return h.DecryptSecrets(opts)
}

func sanitizeListenerProtocolOptions(protocol string, opts ListenerProtocolOptions) ListenerProtocolOptions {
	h, ok := getInboundProtocol(protocol)
	if !ok {
		return ListenerProtocolOptions{}
	}
	return h.SanitizePublic(opts)
}

// resolveListenerAccounts filters enabled accounts allowed on a specific listener.
func resolveListenerAccounts(spec ListenerSpec, allAccounts []Account) []Account {
	allowedSet := make(map[string]struct{}, len(spec.AllowedAccountIDs))
	for _, id := range spec.AllowedAccountIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		if id != "" {
			allowedSet[id] = struct{}{}
		}
	}
	result := make([]Account, 0, len(allAccounts))
	for _, acc := range allAccounts {
		if !acc.Enabled {
			continue
		}
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[acc.ID]; !ok {
				continue
			}
		}
		result = append(result, acc)
	}
	return result
}

// ResolveEffectivePublicEndpoint returns the advertised host and port for a listener.
func ResolveEffectivePublicEndpoint(base Config, spec ListenerSpec) (host string, port int) {
	host = strings.TrimSpace(spec.PublicHost)
	if host == "" {
		host = strings.TrimSpace(base.PublicHost)
	}
	port = spec.PublicPort
	if port <= 0 {
		port = spec.Port
	}
	return host, port
}

// RenderGatewayNodeName formats a materialized node name using the template and placeholders.
func RenderGatewayNodeName(template, listenerID, protocolLabel, accountName, profileName string) string {
	tmpl := strings.TrimSpace(template)
	if tmpl == "" {
		tmpl = "{{account}} · {{protocol}}"
	}
	replacer := strings.NewReplacer(
		"{{account}}", accountName,
		"{{profile}}", profileName,
		"{{protocol}}", protocolLabel,
		"{{listener}}", listenerID,
	)
	name := strings.TrimSpace(replacer.Replace(tmpl))
	if name == "" {
		name = fmt.Sprintf("%s-%s", listenerID, accountName)
	}
	return name
}

// MaterializeListenerNodes builds client-importable proxy nodes for one encrypted listener
// across all eligible accounts (or a subset when accountIDs is non-empty).
func MaterializeListenerNodes(base Config, spec ListenerSpec, accounts []Account, profiles map[string]RoutingProfile, nameTemplate string) ([]MaterializedNode, error) {
	h, ok := getInboundProtocol(spec.Protocol)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support node export", spec.Protocol)
	}
	publicHost, publicPort := ResolveEffectivePublicEndpoint(base, spec)
	if publicHost == "" {
		return nil, errors.New("public host is not configured for this gateway or listener")
	}
	eligible := resolveListenerAccounts(spec, accounts)
	protoLabel := h.Meta().Label
	if spec.NodeNamePrefix != "" {
		protoLabel = spec.NodeNamePrefix
	}
	nodes := make([]MaterializedNode, 0, len(eligible))
	for _, acc := range eligible {
		profileName := acc.ProfileID
		if profile, found := profiles[acc.ProfileID]; found && strings.TrimSpace(profile.Name) != "" {
			profileName = profile.Name
		}
		accountLabel := acc.EffectiveDisplayName()
		nodeName := RenderGatewayNodeName(nameTemplate, spec.ID, protoLabel, accountLabel, profileName)
		link, err := h.MaterializeLink(spec, acc, publicHost, publicPort, nodeName)
		if err != nil {
			return nil, fmt.Errorf("materialize %s for account %q: %w", spec.ID, acc.ID, err)
		}
		nodes = append(nodes, MaterializedNode{
			Name:        nodeName,
			Protocol:    spec.Protocol,
			ListenerID:  spec.ID,
			AccountID:   acc.ID,
			AccountName: accountLabel,
			ProfileID:   acc.ProfileID,
			ProfileName: profileName,
			PublicHost:  publicHost,
			PublicPort:  publicPort,
			Link:        link,
		})
	}
	return nodes, nil
}
