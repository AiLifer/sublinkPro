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

const defaultTrojanWSPath = "/trojan"

type trojanInboundHandler struct{}

func init() {
	registerInboundProtocol(&trojanInboundHandler{})
}

func (t *trojanInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolTrojan,
		Label:             "Trojan",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP},
		DefaultPort:       2443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      true,
		SupportsUDP:       true,
		UDPMode:           UDPModeTunnel,
		Badge:             "tlsCompat",
	}
}

func (t *trojanInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportTCP}
}

func (t *trojanInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeTunnel
}

func (t *trojanInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	tlsOpts, err := normalizeInboundTLSOptions("Trojan", input, existing, tlsModeSelfSigned, false)
	if err != nil {
		return input, err
	}
	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		if existing != nil && strings.TrimSpace(existing.Transport) != "" {
			transport = strings.ToLower(strings.TrimSpace(existing.Transport))
		} else {
			transport = "tcp"
		}
	}
	if transport != "tcp" && transport != "ws" {
		return input, errors.New("Trojan transport must be tcp or ws")
	}
	var wsOpts normalizedWSOptions
	if transport == "ws" {
		wsOpts, err = normalizeWSOptions(input, existing, defaultTrojanWSPath)
		if err != nil {
			return input, err
		}
	}
	allowInsecure := tlsOpts.AllowInsecure
	return ListenerProtocolOptions{
		TLSMode:           tlsOpts.Mode,
		TLSCertificate:    tlsOpts.Certificate,
		TLSPrivateKey:     tlsOpts.PrivateKey,
		TLSSNI:            tlsOpts.SNI,
		CertFingerprint:   tlsOpts.Fingerprint,
		DisableCertPin:    tlsOpts.DisableCertPin,
		AllowInsecure:     &allowInsecure,
		Transport:         transport,
		WSPath:            wsOpts.Path,
		WSHost:            wsOpts.Host,
		WSMaxEarlyData:    wsOpts.MaxEarlyData,
		WSEarlyDataHeader: wsOpts.EarlyDataHeader,
	}, nil
}

func (t *trojanInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt Trojan TLS private key: %w", err)
	}
	return opts, nil
}

func (t *trojanInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt Trojan TLS private key: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (t *trojanInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := effectiveAllowInsecure(opts)
	transport := opts.Transport
	if transport == "" {
		transport = "tcp"
	}
	return ListenerProtocolOptions{
		TLSMode:           opts.TLSMode,
		TLSSNI:            opts.TLSSNI,
		CertFingerprint:   opts.CertFingerprint,
		DisableCertPin:    opts.DisableCertPin,
		AllowInsecure:     &allowInsecure,
		Transport:         transport,
		WSPath:            opts.WSPath,
		WSHost:            opts.WSHost,
		WSMaxEarlyData:    opts.WSMaxEarlyData,
		WSEarlyDataHeader: opts.WSEarlyDataHeader,
		HasTLSKey:         opts.TLSPrivateKey != "",
	}
}

func (t *trojanInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) ([]inbound.TrojanUser, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("Trojan listener %q requires at least one enabled gateway account", spec.ID)
	}
	users := make([]inbound.TrojanUser, 0, len(eligible))
	seenPasswords := make(map[string]string, len(eligible))
	for _, acc := range eligible {
		pass := acc.Password
		if pass == "" {
			continue
		}
		if prev, dup := seenPasswords[pass]; dup {
			return nil, fmt.Errorf("Trojan listener %q has duplicate password between accounts %q and %q", spec.ID, prev, acc.ID)
		}
		seenPasswords[pass] = acc.ID
		users = append(users, inbound.TrojanUser{
			Username: acc.ID,
			Password: pass,
		})
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("Trojan listener %q has no accounts with valid passwords", spec.ID)
	}
	return users, nil
}

func (t *trojanInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := t.buildUsers(spec, accounts)
	return err
}

func (t *trojanInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := t.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	wsPath := ""
	if opts.Transport == "ws" {
		wsPath = strings.TrimSpace(opts.WSPath)
		if wsPath == "" {
			wsPath = defaultTrojanWSPath
		}
	}
	return inbound.NewTrojan(&inbound.TrojanOption{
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

func (t *trojanInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if account.Password == "" {
		return "", errors.New("account password is empty")
	}
	sni := strings.TrimSpace(opts.TLSSNI)
	if sni == "" {
		sni = publicHost
	}
	insecure := 0
	if effectiveAllowInsecure(opts) {
		insecure = 1
	}
	query := protocol.TrojanQuery{
		Security:      "tls",
		Sni:           sni,
		AllowInsecure: insecure,
		Fingerprint:   exportedCertFingerprint(opts),
	}
	if opts.Transport == "ws" {
		query.Type = "ws"
		query.Path = opts.WSPath
		if query.Path == "" {
			query.Path = defaultTrojanWSPath
		}
		if strings.TrimSpace(opts.WSHost) != "" {
			query.Host = strings.TrimSpace(opts.WSHost)
		} else {
			query.Host = sni
		}
		if opts.WSMaxEarlyData > 0 {
			query.MaxEarlyData = opts.WSMaxEarlyData
			header := strings.TrimSpace(opts.WSEarlyDataHeader)
			if header == "" {
				header = defaultWSEarlyDataHeader
			}
			query.EarlyDataHeader = header
		}
	}
	return protocol.EncodeTrojanURL(protocol.Trojan{
		Name:     nodeName,
		Password: account.Password,
		Hostname: publicHost,
		Port:     publicPort,
		Query:    query,
	}), nil
}
