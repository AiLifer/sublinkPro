package socks5

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"sublink/node/protocol"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

const (
	defaultTUICCongestion   = "bbr"
	defaultTUICUDPRelayMode = "native"
)

type tuicInboundHandler struct{}

func init() {
	registerInboundProtocol(&tuicInboundHandler{})
}

func (h *tuicInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolTUIC,
		Label:             "TUIC v5",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportUDP},
		DefaultPort:       9443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      true,
		SupportsUDP:       true,
		UDPMode:           UDPModeNative,
		Badge:             "quicUdp",
	}
}

func (h *tuicInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportUDP}
}

func (h *tuicInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeNative
}

func (h *tuicInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	tlsOpts, err := normalizeInboundTLSOptions("TUIC", input, existing, tlsModeSelfSigned, false)
	if err != nil {
		return input, err
	}
	cc := strings.ToLower(strings.TrimSpace(input.CongestionControl))
	if cc == "" {
		if existing != nil && strings.TrimSpace(existing.CongestionControl) != "" {
			cc = strings.ToLower(strings.TrimSpace(existing.CongestionControl))
		} else {
			cc = defaultTUICCongestion
		}
	}
	switch cc {
	case "bbr", "cubic", "new_reno":
	default:
		return input, errors.New("TUIC congestion control must be bbr, cubic, or new_reno")
	}

	udpMode := strings.ToLower(strings.TrimSpace(input.UDPRelayMode))
	if udpMode == "" {
		if existing != nil && strings.TrimSpace(existing.UDPRelayMode) != "" {
			udpMode = strings.ToLower(strings.TrimSpace(existing.UDPRelayMode))
		} else {
			udpMode = defaultTUICUDPRelayMode
		}
	}
	if udpMode != "native" && udpMode != "quic" {
		return input, errors.New("TUIC UDP relay mode must be native or quic")
	}

	alpn := normalizeStringList(input.ALPN, strings.TrimSpace, strings.ToLower)
	if len(alpn) == 0 {
		if existing != nil && len(existing.ALPN) > 0 {
			alpn = append([]string{}, existing.ALPN...)
		} else {
			alpn = []string{"h3"}
		}
	}

	allowInsecure := tlsOpts.AllowInsecure
	// Standard tuic:// URIs do not carry pinSHA256, so self_signed mode always requires allowInsecure=true.
	if tlsOpts.Mode == tlsModeSelfSigned {
		allowInsecure = true
	}
	return ListenerProtocolOptions{
		TLSMode:           tlsOpts.Mode,
		TLSCertificate:    tlsOpts.Certificate,
		TLSPrivateKey:     tlsOpts.PrivateKey,
		TLSSNI:            tlsOpts.SNI,
		CertFingerprint:   tlsOpts.Fingerprint,
		AllowInsecure:     &allowInsecure,
		CongestionControl: cc,
		UDPRelayMode:      udpMode,
		ALPN:              alpn,
	}, nil
}

func (h *tuicInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt TUIC TLS private key: %w", err)
	}
	return opts, nil
}

func (h *tuicInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt TUIC TLS private key: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (h *tuicInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := effectiveAllowInsecure(opts)
	cc := opts.CongestionControl
	if cc == "" {
		cc = defaultTUICCongestion
	}
	udpMode := opts.UDPRelayMode
	if udpMode == "" {
		udpMode = defaultTUICUDPRelayMode
	}
	alpn := append([]string{}, opts.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return ListenerProtocolOptions{
		TLSMode:           opts.TLSMode,
		TLSSNI:            opts.TLSSNI,
		CertFingerprint:   opts.CertFingerprint,
		AllowInsecure:     &allowInsecure,
		CongestionControl: cc,
		UDPRelayMode:      udpMode,
		ALPN:              alpn,
		HasTLSKey:         opts.TLSPrivateKey != "",
	}
}

func (h *tuicInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) (map[string]string, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("TUIC listener %q requires at least one enabled gateway account", spec.ID)
	}
	// Per mihomo/listener/tuic/server.go, Users maps UUID -> Password and authenticates by UUID.
	users := make(map[string]string, len(eligible))
	for _, acc := range eligible {
		uid := strings.ToLower(strings.TrimSpace(acc.UUID))
		if uid == "" || acc.Password == "" {
			continue
		}
		if _, dup := users[uid]; dup {
			return nil, fmt.Errorf("duplicate TUIC UUID on listener %q for account %q", spec.ID, acc.ID)
		}
		users[uid] = acc.Password
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("TUIC listener %q has no accounts with valid UUID and password", spec.ID)
	}
	return users, nil
}

func (h *tuicInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := h.buildUsers(spec, accounts)
	return err
}

func (h *tuicInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := h.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	cc := opts.CongestionControl
	if cc == "" {
		cc = defaultTUICCongestion
	}
	alpn := append([]string{}, opts.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return inbound.NewTuic(&inbound.TuicOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users:                users,
		Certificate:          opts.TLSCertificate,
		PrivateKey:           opts.TLSPrivateKey,
		CongestionController: cc,
		ALPN:                 alpn,
	})
}

func (h *tuicInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if strings.TrimSpace(account.UUID) == "" {
		return "", errors.New("account UUID is empty")
	}
	if account.Password == "" {
		return "", errors.New("account password is empty")
	}
	sni := strings.TrimSpace(opts.TLSSNI)
	if sni == "" {
		sni = publicHost
	}
	insecure := 0
	if opts.TLSMode == tlsModeSelfSigned || effectiveAllowInsecure(opts) {
		insecure = 1
	}
	cc := opts.CongestionControl
	if cc == "" {
		cc = defaultTUICCongestion
	}
	udpMode := opts.UDPRelayMode
	if udpMode == "" {
		udpMode = defaultTUICUDPRelayMode
	}
	alpn := append([]string{}, opts.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return protocol.EncodeTuicURL(protocol.Tuic{
		Name:               nodeName,
		Host:               publicHost,
		Port:               publicPort,
		Uuid:               account.UUID,
		Password:           account.Password,
		Version:            5,
		Congestion_control: cc,
		Alpn:               alpn,
		Sni:                sni,
		Udp_relay_mode:     udpMode,
		Tls:                true,
		Insecure:           insecure,
	}), nil
}
