package socks5

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"sublink/node/protocol"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

const (
	tlsModeSelfSigned = "self_signed"
	tlsModeCustomPEM  = "custom_pem"
	defaultHY2SNI     = "bing.com"
)

type hysteria2InboundHandler struct{}

func init() {
	registerInboundProtocol(&hysteria2InboundHandler{})
}

func (h *hysteria2InboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolHysteria2,
		Label:             "Hysteria2",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportUDP},
		DefaultPort:       8443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      true,
		Badge:             "udpFast",
	}
}

func (h *hysteria2InboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportUDP}
}

func (h *hysteria2InboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	mode := strings.ToLower(strings.TrimSpace(input.TLSMode))
	if mode == "" {
		if existing != nil && existing.TLSMode != "" {
			mode = existing.TLSMode
		} else {
			mode = tlsModeSelfSigned
		}
	}
	if mode != tlsModeSelfSigned && mode != tlsModeCustomPEM {
		return input, errors.New("Hysteria2 TLS mode must be self_signed or custom_pem")
	}

	sni := strings.TrimSpace(input.TLSSNI)
	if sni == "" {
		if existing != nil && strings.TrimSpace(existing.TLSSNI) != "" {
			sni = strings.TrimSpace(existing.TLSSNI)
		} else {
			sni = defaultHY2SNI
		}
	}

	certPEM := strings.TrimSpace(input.TLSCertificate)
	keyPEM := strings.TrimSpace(input.TLSPrivateKey)
	if certPEM == "" && keyPEM == "" && existing != nil && existing.TLSMode == mode {
		certPEM = strings.TrimSpace(existing.TLSCertificate)
		keyPEM = strings.TrimSpace(existing.TLSPrivateKey)
	}
	if certPEM == "" && keyPEM == "" {
		if mode == tlsModeCustomPEM {
			return input, errors.New("Hysteria2 custom PEM mode requires both certificate and private key")
		}
		var err error
		certPEM, keyPEM, _, err = GenerateSelfSignedCert(sni)
		if err != nil {
			return input, err
		}
	} else {
		if certPEM == "" || keyPEM == "" {
			return input, errors.New("Hysteria2 requires both TLS certificate PEM and private key PEM")
		}
		if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
			return input, fmt.Errorf("invalid Hysteria2 TLS certificate/key pair: %w", err)
		}
	}
	fp, err := ComputeCertSHA256Fingerprint(certPEM)
	if err != nil {
		return input, err
	}

	allowInsecure := mode == tlsModeSelfSigned
	if input.AllowInsecure != nil {
		allowInsecure = *input.AllowInsecure
	} else if existing != nil && existing.AllowInsecure != nil && mode == existing.TLSMode {
		allowInsecure = *existing.AllowInsecure
	}

	obfs := strings.ToLower(strings.TrimSpace(input.Obfs))
	obfsPass := strings.TrimSpace(input.ObfsPassword)
	if input.ClearObfsPass {
		obfs = ""
		obfsPass = ""
	} else if obfs != "" {
		if obfs != "salamander" {
			return input, errors.New("Hysteria2 obfs must be empty or salamander")
		}
		if obfsPass == "" && existing != nil {
			obfsPass = strings.TrimSpace(existing.ObfsPassword)
		}
		if obfsPass == "" {
			var genErr error
			obfsPass, genErr = GenerateStrongPassword(20)
			if genErr != nil {
				return input, genErr
			}
		}
	} else {
		obfsPass = ""
	}

	if input.UpMbps < 0 || input.UpMbps > 100000 || input.DownMbps < 0 || input.DownMbps > 100000 {
		return input, errors.New("Hysteria2 bandwidth limits must be between 0 and 100000 Mbps")
	}

	return ListenerProtocolOptions{
		TLSMode:         mode,
		TLSCertificate:  certPEM,
		TLSPrivateKey:   keyPEM,
		TLSSNI:          sni,
		CertFingerprint: fp,
		AllowInsecure:   &allowInsecure,
		Obfs:            obfs,
		ObfsPassword:    obfsPass,
		UpMbps:          input.UpMbps,
		DownMbps:        input.DownMbps,
		Masquerade:      strings.TrimSpace(input.Masquerade),
	}, nil
}

func (h *hysteria2InboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt hysteria2 TLS private key: %w", err)
	}
	if opts.ObfsPassword, err = encryptOptionalSecret(opts.ObfsPassword); err != nil {
		return opts, fmt.Errorf("encrypt hysteria2 obfs password: %w", err)
	}
	return opts, nil
}

func (h *hysteria2InboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt hysteria2 TLS private key: %w", err)
	}
	if opts.ObfsPassword, err = decryptOptionalSecret(opts.ObfsPassword); err != nil {
		return opts, fmt.Errorf("decrypt hysteria2 obfs password: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (h *hysteria2InboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := opts.TLSMode == tlsModeSelfSigned
	if opts.AllowInsecure != nil {
		allowInsecure = *opts.AllowInsecure
	}
	return ListenerProtocolOptions{
		TLSMode:         opts.TLSMode,
		TLSSNI:          opts.TLSSNI,
		CertFingerprint: opts.CertFingerprint,
		AllowInsecure:   &allowInsecure,
		Obfs:            opts.Obfs,
		UpMbps:          opts.UpMbps,
		DownMbps:        opts.DownMbps,
		Masquerade:      opts.Masquerade,
		HasTLSKey:       opts.TLSPrivateKey != "",
		HasObfsPassword: opts.ObfsPassword != "",
	}
}

func (h *hysteria2InboundHandler) buildUsers(spec ListenerSpec, accounts []Account) (map[string]string, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("Hysteria2 listener %q requires at least one enabled gateway account", spec.ID)
	}
	users := make(map[string]string, len(eligible))
	seenPasswords := make(map[string]string, len(eligible))
	for _, acc := range eligible {
		pass := acc.Password
		if pass == "" {
			continue
		}
		if prev, dup := seenPasswords[pass]; dup {
			return nil, fmt.Errorf("Hysteria2 listener %q has duplicate password between accounts %q and %q", spec.ID, prev, acc.ID)
		}
		seenPasswords[pass] = acc.ID
		users[acc.ID] = pass
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("Hysteria2 listener %q has no accounts with valid passwords", spec.ID)
	}
	return users, nil
}

func (h *hysteria2InboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := h.buildUsers(spec, accounts)
	return err
}

func (h *hysteria2InboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := h.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	opt := &inbound.Hysteria2Option{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users:        users,
		Certificate:  opts.TLSCertificate,
		PrivateKey:   opts.TLSPrivateKey,
		Obfs:         opts.Obfs,
		ObfsPassword: opts.ObfsPassword,
		Masquerade:   opts.Masquerade,
	}
	if opts.UpMbps > 0 {
		opt.Up = strconv.Itoa(opts.UpMbps)
	}
	if opts.DownMbps > 0 {
		opt.Down = strconv.Itoa(opts.DownMbps)
	}
	return inbound.NewHysteria2(opt)
}

func (h *hysteria2InboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if account.Password == "" {
		return "", errors.New("account password is empty")
	}
	insecure := 0
	if opts.AllowInsecure != nil && *opts.AllowInsecure {
		insecure = 1
	} else if opts.AllowInsecure == nil && opts.TLSMode == tlsModeSelfSigned {
		insecure = 1
	}
	sni := strings.TrimSpace(opts.TLSSNI)
	if sni == "" {
		sni = publicHost
	}
	hy2 := protocol.HY2{
		Name:         nodeName,
		Host:         publicHost,
		Port:         publicPort,
		Password:     account.Password,
		Sni:          sni,
		Insecure:     insecure,
		Fingerprint:  opts.CertFingerprint,
		Obfs:         opts.Obfs,
		ObfsPassword: opts.ObfsPassword,
		UpMbps:       opts.UpMbps,
		DownMbps:     opts.DownMbps,
	}
	return protocol.EncodeHY2URL(hy2), nil
}
