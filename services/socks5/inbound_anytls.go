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

type anytlsInboundHandler struct{}

func init() {
	registerInboundProtocol(&anytlsInboundHandler{})
}

func (a *anytlsInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolAnyTLS,
		Label:             "AnyTLS",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP},
		DefaultPort:       7443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      true,
		SupportsUDP:       true,
		UDPMode:           UDPModeTunnel,
		Badge:             "antiDetect",
	}
}

func (a *anytlsInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportTCP}
}

func (a *anytlsInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeTunnel
}

func (a *anytlsInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	tlsOpts, err := normalizeInboundTLSOptions("AnyTLS", input, existing, tlsModeSelfSigned, false)
	if err != nil {
		return input, err
	}
	padding := strings.TrimSpace(input.PaddingScheme)
	allowInsecure := tlsOpts.AllowInsecure
	return ListenerProtocolOptions{
		TLSMode:         tlsOpts.Mode,
		TLSCertificate:  tlsOpts.Certificate,
		TLSPrivateKey:   tlsOpts.PrivateKey,
		TLSSNI:          tlsOpts.SNI,
		CertFingerprint: tlsOpts.Fingerprint,
		DisableCertPin:  tlsOpts.DisableCertPin,
		AllowInsecure:   &allowInsecure,
		PaddingScheme:   padding,
	}, nil
}

func (a *anytlsInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt AnyTLS TLS private key: %w", err)
	}
	return opts, nil
}

func (a *anytlsInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt AnyTLS TLS private key: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (a *anytlsInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := effectiveAllowInsecure(opts)
	return ListenerProtocolOptions{
		TLSMode:         opts.TLSMode,
		TLSSNI:          opts.TLSSNI,
		CertFingerprint: opts.CertFingerprint,
		DisableCertPin:  opts.DisableCertPin,
		AllowInsecure:   &allowInsecure,
		PaddingScheme:   opts.PaddingScheme,
		HasTLSKey:       opts.TLSPrivateKey != "",
	}
}

func (a *anytlsInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) (map[string]string, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("AnyTLS listener %q requires at least one enabled gateway account", spec.ID)
	}
	users := make(map[string]string, len(eligible))
	seenPasswords := make(map[string]string, len(eligible))
	for _, acc := range eligible {
		pass := acc.Password
		if pass == "" {
			continue
		}
		if prev, dup := seenPasswords[pass]; dup {
			return nil, fmt.Errorf("AnyTLS listener %q has duplicate password between accounts %q and %q", spec.ID, prev, acc.ID)
		}
		seenPasswords[pass] = acc.ID
		users[acc.ID] = pass
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("AnyTLS listener %q has no accounts with valid passwords", spec.ID)
	}
	return users, nil
}

func (a *anytlsInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := a.buildUsers(spec, accounts)
	return err
}

func (a *anytlsInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := a.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	return inbound.NewAnyTLS(&inbound.AnyTLSOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users:         users,
		Certificate:   opts.TLSCertificate,
		PrivateKey:    opts.TLSPrivateKey,
		PaddingScheme: opts.PaddingScheme,
	})
}

func (a *anytlsInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if account.Password == "" {
		return "", errors.New("account password is empty")
	}
	sni := strings.TrimSpace(opts.TLSSNI)
	if sni == "" {
		sni = publicHost
	}
	return protocol.EncodeAnyTLSURL(protocol.AnyTLS{
		Name:           nodeName,
		Server:         publicHost,
		Port:           publicPort,
		Password:       account.Password,
		SkipCertVerify: effectiveAllowInsecure(opts),
		SNI:            sni,
		Fingerprint:    exportedCertFingerprint(opts),
		UDP:            true,
	}), nil
}
