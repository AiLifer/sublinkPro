package socks5

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"sublink/node/protocol"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

const (
	defaultRealityDest        = "www.microsoft.com:443"
	defaultRealityFingerprint = "chrome"
	defaultVLESSFlow          = "xtls-rprx-vision"
)

type vlessInboundHandler struct{}

func init() {
	registerInboundProtocol(&vlessInboundHandler{})
}

func (v *vlessInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolVLESS,
		Label:             "VLESS Reality",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP},
		DefaultPort:       1443,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      false,
		SupportsUDP:       true,
		UDPMode:           UDPModeTunnel,
		Badge:             "certFree",
	}
}

func (v *vlessInboundHandler) Transports(_ ListenerProtocolOptions) []TransportProtocol {
	return []TransportProtocol{TransportTCP}
}

func (v *vlessInboundHandler) SupportsUDP(_ ListenerProtocolOptions) (bool, string) {
	return true, UDPModeTunnel
}

func (v *vlessInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	out := ListenerProtocolOptions{
		RealityDest:        strings.TrimSpace(input.RealityDest),
		RealityServerNames: normalizeStringList(input.RealityServerNames, strings.ToLower, strings.ToLower),
		RealityPrivateKey:  strings.TrimSpace(input.RealityPrivateKey),
		RealityShortIDs:    normalizeStringList(input.RealityShortIDs, strings.ToLower, strings.ToLower),
		RealityFingerprint: strings.ToLower(strings.TrimSpace(input.RealityFingerprint)),
		VLESSFlow:          strings.TrimSpace(input.VLESSFlow),
	}

	if out.RealityPrivateKey == "" && existing != nil {
		out.RealityPrivateKey = strings.TrimSpace(existing.RealityPrivateKey)
	}
	if out.RealityPrivateKey == "" {
		priv, pub, err := GenerateRealityKeyPair()
		if err != nil {
			return out, err
		}
		out.RealityPrivateKey = priv
		out.RealityPublicKey = pub
	} else {
		pub, err := DeriveRealityPublicKey(out.RealityPrivateKey)
		if err != nil {
			return out, err
		}
		out.RealityPublicKey = pub
	}

	if out.RealityDest == "" {
		out.RealityDest = defaultRealityDest
	}
	destHost, destPort, err := net.SplitHostPort(out.RealityDest)
	if err != nil || strings.TrimSpace(destHost) == "" {
		return out, errors.New("VLESS Reality dest must be in host:port format, e.g. www.microsoft.com:443")
	}
	if portNum, convErr := strconv.Atoi(destPort); convErr != nil || portNum < 1 || portNum > 65535 {
		return out, errors.New("VLESS Reality dest port must be between 1 and 65535")
	}

	if len(out.RealityServerNames) == 0 {
		out.RealityServerNames = []string{strings.ToLower(destHost)}
	}
	if len(out.RealityShortIDs) == 0 {
		sid, genErr := GenerateShortID()
		if genErr != nil {
			return out, genErr
		}
		out.RealityShortIDs = []string{sid}
	}
	for _, sid := range out.RealityShortIDs {
		if len(sid) == 0 || len(sid) > 16 || len(sid)%2 != 0 {
			return out, fmt.Errorf("invalid Reality short ID %q: must be 2-16 even-length hex characters", sid)
		}
		if _, err := hex.DecodeString(sid); err != nil {
			return out, fmt.Errorf("invalid Reality short ID %q: must be hex", sid)
		}
	}
	if out.RealityFingerprint == "" {
		out.RealityFingerprint = defaultRealityFingerprint
	}
	switch out.VLESSFlow {
	case "":
		out.VLESSFlow = defaultVLESSFlow
	case defaultVLESSFlow, "none":
	default:
		return out, fmt.Errorf("unsupported VLESS flow %q", out.VLESSFlow)
	}
	return out, nil
}

func effectiveVLESSFlow(flow string) string {
	trimmed := strings.TrimSpace(flow)
	if trimmed == "none" {
		return ""
	}
	return trimmed
}

func (v *vlessInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	enc, err := encryptOptionalSecret(opts.RealityPrivateKey)
	if err != nil {
		return opts, fmt.Errorf("encrypt reality private key: %w", err)
	}
	opts.RealityPrivateKey = enc
	return opts, nil
}

func (v *vlessInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	dec, err := decryptOptionalSecret(opts.RealityPrivateKey)
	if err != nil {
		return opts, fmt.Errorf("decrypt reality private key: %w", err)
	}
	opts.RealityPrivateKey = dec
	if opts.RealityPrivateKey != "" && opts.RealityPublicKey == "" {
		if pub, pubErr := DeriveRealityPublicKey(opts.RealityPrivateKey); pubErr == nil {
			opts.RealityPublicKey = pub
		}
	}
	return opts, nil
}

func (v *vlessInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	pub := opts.RealityPublicKey
	if pub == "" && opts.RealityPrivateKey != "" {
		pub, _ = DeriveRealityPublicKey(opts.RealityPrivateKey)
	}
	return ListenerProtocolOptions{
		RealityDest:        opts.RealityDest,
		RealityServerNames: append([]string{}, opts.RealityServerNames...),
		RealityPublicKey:   pub,
		RealityShortIDs:    append([]string{}, opts.RealityShortIDs...),
		RealityFingerprint: opts.RealityFingerprint,
		VLESSFlow:          opts.VLESSFlow,
		HasRealityKey:      opts.RealityPrivateKey != "",
	}
}

func (v *vlessInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) ([]inbound.VlessUser, error) {
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("VLESS listener %q requires at least one enabled gateway account", spec.ID)
	}
	flow := effectiveVLESSFlow(spec.ProtocolOptions.VLESSFlow)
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
		return nil, fmt.Errorf("VLESS listener %q has no accounts with valid UUIDs", spec.ID)
	}
	return users, nil
}

func (v *vlessInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := v.buildUsers(spec, accounts)
	return err
}

func (v *vlessInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := v.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	return inbound.NewVless(&inbound.VlessOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Users: users,
		RealityConfig: inbound.RealityConfig{
			Dest:        opts.RealityDest,
			PrivateKey:  opts.RealityPrivateKey,
			ShortID:     append([]string{}, opts.RealityShortIDs...),
			ServerNames: append([]string{}, opts.RealityServerNames...),
		},
	})
}

func (v *vlessInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	if strings.TrimSpace(account.UUID) == "" {
		return "", errors.New("account UUID is empty")
	}
	pubKey := opts.RealityPublicKey
	if pubKey == "" && opts.RealityPrivateKey != "" {
		var err error
		pubKey, err = DeriveRealityPublicKey(opts.RealityPrivateKey)
		if err != nil {
			return "", err
		}
	}
	if pubKey == "" {
		return "", errors.New("VLESS Reality public key is missing")
	}
	sni := ""
	if len(opts.RealityServerNames) > 0 {
		sni = opts.RealityServerNames[0]
	}
	sid := ""
	if len(opts.RealityShortIDs) > 0 {
		sid = opts.RealityShortIDs[0]
	}
	fp := opts.RealityFingerprint
	if fp == "" {
		fp = defaultRealityFingerprint
	}
	link := protocol.EncodeVLESSURL(protocol.VLESS{
		Name:   nodeName,
		Uuid:   account.UUID,
		Server: publicHost,
		Port:   publicPort,
		Query: protocol.VLESSQuery{
			Security:   "reality",
			Encryption: "none",
			Type:       "tcp",
			Flow:       effectiveVLESSFlow(opts.VLESSFlow),
			Sni:        sni,
			Fp:         fp,
			Pbk:        pubKey,
			Sid:        sid,
		},
	})
	return link, nil
}
