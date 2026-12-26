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

const defaultVMessWSPath = "/vmess"

type vmessInboundHandler struct{}

func init() {
	registerInboundProtocol(&vmessInboundHandler{})
}

func (v *vmessInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolVMess,
		Label:             "VMess",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP},
		DefaultPort:       3443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      false,
		SupportsUDP:       true,
		UDPMode:           UDPModeTunnel,
		Badge:             "wsCompat",
	}
}

func (v *vmessInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportTCP}
}

func (v *vmessInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeTunnel
}

func (v *vmessInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	// VMess URIs cannot express self-signed allowInsecure or certificate pins, so only
	// none (VMess AEAD without outer TLS) and custom_pem (CA-issued TLS) are allowed.
	if strings.EqualFold(strings.TrimSpace(input.TLSMode), tlsModeSelfSigned) {
		return input, errors.New("VMess does not support self_signed TLS mode; use none or custom_pem")
	}
	tlsOpts, err := normalizeInboundTLSOptions("VMess", input, existing, tlsModeNone, true)
	if err != nil {
		return input, err
	}
	if tlsOpts.Mode == tlsModeSelfSigned {
		return input, errors.New("VMess does not support self_signed TLS mode; use none or custom_pem")
	}
	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		if existing != nil && strings.TrimSpace(existing.Transport) != "" {
			transport = strings.ToLower(strings.TrimSpace(existing.Transport))
		} else {
			transport = "ws"
		}
	}
	if transport != "tcp" && transport != "ws" {
		return input, errors.New("VMess transport must be tcp or ws")
	}
	var wsOpts normalizedWSOptions
	if transport == "ws" {
		wsOpts, err = normalizeWSOptions(input, existing, defaultVMessWSPath)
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
		AllowInsecure:     &allowInsecure,
		Transport:         transport,
		WSPath:            wsOpts.Path,
		WSHost:            wsOpts.Host,
		WSMaxEarlyData:    wsOpts.MaxEarlyData,
		WSEarlyDataHeader: wsOpts.EarlyDataHeader,
	}, nil
}

func (v *vmessInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = encryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("encrypt VMess TLS private key: %w", err)
	}
	return opts, nil
}

func (v *vmessInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	var err error
	if opts.TLSPrivateKey, err = decryptOptionalSecret(opts.TLSPrivateKey); err != nil {
		return opts, fmt.Errorf("decrypt VMess TLS private key: %w", err)
	}
	if opts.CertFingerprint == "" && opts.TLSCertificate != "" {
		opts.CertFingerprint, _ = ComputeCertSHA256Fingerprint(opts.TLSCertificate)
	}
	return opts, nil
}

func (v *vmessInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	allowInsecure := effectiveAllowInsecure(opts)
	transport := opts.Transport
	if transport == "" {
		transport = "ws"
	}
	tlsMode := opts.TLSMode
	if tlsMode == "" {
		tlsMode = tlsModeNone
	}
	return ListenerProtocolOptions{
		TLSMode:           tlsMode,
		TLSSNI:            opts.TLSSNI,
		CertFingerprint:   opts.CertFingerprint,
		AllowInsecure:     &allowInsecure,
		Transport:         transport,
		WSPath:            opts.WSPath,
		WSHost:            opts.WSHost,
		WSMaxEarlyData:    opts.WSMaxEarlyData,
		WSEarlyDataHeader: opts.WSEarlyDataHeader,
		HasTLSKey:         opts.TLSPrivateKey != "",
	}
}

func (v *vmessInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) ([]inbound.VmessUser, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("VMess listener %q requires at least one enabled gateway account", spec.ID)
	}
	users := make([]inbound.VmessUser, 0, len(eligible))
	seenUUIDs := make(map[string]struct{}, len(eligible))
	for _, acc := range eligible {
		uid := strings.TrimSpace(acc.UUID)
		if uid == "" {
			continue
		}
		key := strings.ToLower(uid)
		if _, dup := seenUUIDs[key]; dup {
			return nil, fmt.Errorf("duplicate VMess UUID on listener %q for account %q", spec.ID, acc.ID)
		}
		seenUUIDs[key] = struct{}{}
		users = append(users, inbound.VmessUser{
			Username: acc.ID,
			UUID:     uid,
			AlterID:  0,
		})
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("VMess listener %q has no accounts with valid UUIDs", spec.ID)
	}
	return users, nil
}

func (v *vmessInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := v.buildUsers(spec, accounts)
	return err
}

func (v *vmessInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := v.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	opt := &inbound.VmessOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users: users,
	}
	if opts.Transport == "ws" {
		wsPath := strings.TrimSpace(opts.WSPath)
		if wsPath == "" {
			wsPath = defaultVMessWSPath
		}
		opt.WsPath = wsPath
	}
	if opts.TLSMode != tlsModeNone && opts.TLSMode != "" {
		opt.Certificate = opts.TLSCertificate
		opt.PrivateKey = opts.TLSPrivateKey
	}
	return inbound.NewVmess(opt)
}

func (v *vmessInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if strings.TrimSpace(account.UUID) == "" {
		return "", errors.New("account UUID is empty")
	}
	netType := opts.Transport
	if netType == "" {
		netType = "ws"
	}
	vm := protocol.Vmess{
		V:    "2",
		Ps:   nodeName,
		Add:  publicHost,
		Port: publicPort,
		Id:   account.UUID,
		Aid:  0,
		Scy:  "auto",
		Net:  netType,
		Type: "none",
	}
	if netType == "ws" {
		vm.Path = opts.WSPath
		if vm.Path == "" {
			vm.Path = defaultVMessWSPath
		}
		if opts.WSMaxEarlyData > 0 {
			vm.Path = fmt.Sprintf("%s?ed=%d", vm.Path, opts.WSMaxEarlyData)
		}
		if strings.TrimSpace(opts.WSHost) != "" {
			vm.Host = strings.TrimSpace(opts.WSHost)
		} else if opts.TLSMode != tlsModeNone && opts.TLSMode != "" && strings.TrimSpace(opts.TLSSNI) != "" {
			vm.Host = strings.TrimSpace(opts.TLSSNI)
		} else {
			vm.Host = publicHost
		}
	}
	if opts.TLSMode != tlsModeNone && opts.TLSMode != "" {
		vm.Tls = "tls"
		if strings.TrimSpace(opts.TLSSNI) != "" {
			vm.Sni = strings.TrimSpace(opts.TLSSNI)
		} else {
			vm.Sni = publicHost
		}
	}
	return protocol.EncodeVmessURL(vm), nil
}
