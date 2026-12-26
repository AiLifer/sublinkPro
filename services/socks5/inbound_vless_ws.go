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

const defaultVLESSWSPath = "/ws"

type vlessWSInboundHandler struct{}

func init() {
	registerInboundProtocol(&vlessWSInboundHandler{})
}

func (v *vlessWSInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolVLESSWS,
		Label:             "VLESS TLS",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP},
		DefaultPort:       2053,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      true,
		SupportsUDP:       true,
		UDPMode:           UDPModeTunnel,
		Badge:             "cdnReady",
	}
}

func (v *vlessWSInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportTCP}
}

func (v *vlessWSInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeTunnel
}

func (v *vlessWSInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	tlsOpts, err := normalizeInboundTLSOptions("VLESS TLS", input, existing, tlsModeSelfSigned, false)
	if err != nil {
		return input, err
	}
	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		if existing != nil && strings.TrimSpace(existing.Transport) != "" {
			transport = strings.ToLower(strings.TrimSpace(existing.Transport))
		} else {
			transport = "ws"
		}
	}
	if transport != "ws" && transport != "tcp" {
		return input, errors.New("VLESS TLS transport must be ws or tcp")
	}

	var wsOpts normalizedWSOptions
	vlessFlow := ""
	if transport == "ws" {
		wsOpts, err = normalizeWSOptions(input, existing, defaultVLESSWSPath)
		if err != nil {
			return input, err
		}
	} else {
		vlessFlow = strings.TrimSpace(input.VLESSFlow)
		if vlessFlow == "" && existing != nil && strings.EqualFold(existing.Transport, "tcp") {
			vlessFlow = strings.TrimSpace(existing.VLESSFlow)
		}
		switch vlessFlow {
		case "":
			vlessFlow = defaultVLESSFlow
		case defaultVLESSFlow, "none":
		default:
			return input, fmt.Errorf("unsupported VLESS TLS flow %q", vlessFlow)
		}
	}

	fp := strings.ToLower(strings.TrimSpace(input.RealityFingerprint))
	if fp == "" {
		if existing != nil && strings.TrimSpace(existing.RealityFingerprint) != "" {
			fp = strings.ToLower(strings.TrimSpace(existing.RealityFingerprint))
		} else {
			fp = defaultRealityFingerprint
		}
	}
	allowInsecure := tlsOpts.AllowInsecure
	return ListenerProtocolOptions{
		TLSMode:            tlsOpts.Mode,
		TLSCertificate:     tlsOpts.Certificate,
		TLSPrivateKey:      tlsOpts.PrivateKey,
		TLSSNI:             tlsOpts.SNI,
		CertFingerprint:    tlsOpts.Fingerprint,
		DisableCertPin:     tlsOpts.DisableCertPin,
		AllowInsecure:      &allowInsecure,
		Transport:          transport,
		WSPath:             wsOpts.Path,
		WSHost:             wsOpts.Host,
		WSMaxEarlyData:     wsOpts.MaxEarlyData,
		WSEarlyDataHeader:  wsOpts.EarlyDataHeader,
		VLESSFlow:          vlessFlow,
		RealityFingerprint: fp,
	}, nil
}

func (v *vlessWSInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt VLESS WS+TLS private key: %w", err)
	}
	return opts, nil
}

func (v *vlessWSInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt VLESS WS+TLS private key: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (v *vlessWSInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := effectiveAllowInsecure(opts)
	transport := opts.Transport
	if transport == "" {
		transport = "ws"
	}
	return ListenerProtocolOptions{
		TLSMode:            opts.TLSMode,
		TLSSNI:             opts.TLSSNI,
		CertFingerprint:    opts.CertFingerprint,
		DisableCertPin:     opts.DisableCertPin,
		AllowInsecure:      &allowInsecure,
		Transport:          transport,
		WSPath:             opts.WSPath,
		WSHost:             opts.WSHost,
		WSMaxEarlyData:     opts.WSMaxEarlyData,
		WSEarlyDataHeader:  opts.WSEarlyDataHeader,
		VLESSFlow:          opts.VLESSFlow,
		RealityFingerprint: opts.RealityFingerprint,
		HasTLSKey:          opts.TLSPrivateKey != "",
	}
}

func (v *vlessWSInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) ([]inbound.VlessUser, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("VLESS TLS listener %q requires at least one enabled gateway account", spec.ID)
	}
	flow := ""
	if strings.EqualFold(spec.ProtocolOptions.Transport, "tcp") {
		flow = effectiveVLESSFlow(spec.ProtocolOptions.VLESSFlow)
	}
	users := make([]inbound.VlessUser, 0, len(eligible))
	seenUUIDs := make(map[string]struct{}, len(eligible))
	for _, acc := range eligible {
		uid := strings.TrimSpace(acc.UUID)
		if uid == "" {
			continue
		}
		key := strings.ToLower(uid)
		if _, dup := seenUUIDs[key]; dup {
			return nil, fmt.Errorf("duplicate VLESS UUID on listener %q for account %q", spec.ID, acc.ID)
		}
		seenUUIDs[key] = struct{}{}
		users = append(users, inbound.VlessUser{
			Username: acc.ID,
			UUID:     uid,
			Flow:     flow,
		})
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("VLESS TLS listener %q has no accounts with valid UUIDs", spec.ID)
	}
	return users, nil
}

func (v *vlessWSInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := v.buildUsers(spec, accounts)
	return err
}

func (v *vlessWSInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := v.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	wsPath := ""
	if !strings.EqualFold(opts.Transport, "tcp") {
		wsPath = strings.TrimSpace(opts.WSPath)
		if wsPath == "" {
			wsPath = defaultVLESSWSPath
		}
	}
	return inbound.NewVless(&inbound.VlessOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users:       users,
		WsPath:      wsPath,
		Certificate: opts.TLSCertificate,
		PrivateKey:  opts.TLSPrivateKey,
	})
}

func (v *vlessWSInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if strings.TrimSpace(account.UUID) == "" {
		return "", errors.New("account UUID is empty")
	}
	sni := strings.TrimSpace(opts.TLSSNI)
	if sni == "" {
		sni = publicHost
	}
	fp := strings.TrimSpace(opts.RealityFingerprint)
	if fp == "" {
		fp = defaultRealityFingerprint
	}
	insecure := 0
	if effectiveAllowInsecure(opts) {
		insecure = 1
	}
	query := protocol.VLESSQuery{
		Security:      "tls",
		Encryption:    "none",
		Sni:           sni,
		Fp:            fp,
		Fingerprint:   exportedCertFingerprint(opts),
		AllowInsecure: insecure,
	}
	if strings.EqualFold(opts.Transport, "tcp") {
		query.Type = "tcp"
		query.Flow = effectiveVLESSFlow(opts.VLESSFlow)
	} else {
		query.Type = "ws"
		wsPath := strings.TrimSpace(opts.WSPath)
		if wsPath == "" {
			wsPath = defaultVLESSWSPath
		}
		wsHost := strings.TrimSpace(opts.WSHost)
		if wsHost == "" {
			wsHost = sni
		}
		query.Path = wsPath
		query.Host = wsHost
		if opts.WSMaxEarlyData > 0 {
			query.MaxEarlyData = opts.WSMaxEarlyData
			header := strings.TrimSpace(opts.WSEarlyDataHeader)
			if header == "" {
				header = defaultWSEarlyDataHeader
			}
			query.EarlyDataHeader = header
		}
	}
	return protocol.EncodeVLESSURL(protocol.VLESS{
		Name:   nodeName,
		Uuid:   account.UUID,
		Server: publicHost,
		Port:   publicPort,
		Query:  query,
	}), nil
}
