package socks5

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"sublink/node/protocol"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

const defaultShadowsocksCipher = "2022-blake3-aes-128-gcm"

var ss2022KeyBytesByCipher = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
}

var ssAEADCiphers = map[string]struct{}{
	"aes-128-gcm":            {},
	"aes-256-gcm":            {},
	"chacha20-ietf-poly1305": {},
}

type shadowsocksInboundHandler struct{}

func init() {
	registerInboundProtocol(&shadowsocksInboundHandler{})
}

func (s *shadowsocksInboundHandler) Meta() InboundProtocolMeta {
	return InboundProtocolMeta{
		Name:              ProtocolShadowsocks,
		Label:             "Shadowsocks",
		Category:          "encrypted",
		Transports:        []TransportProtocol{TransportTCP, TransportUDP},
		DefaultPort:       8388,
		SupportsMultiUser: true,
		SupportsExport:    true,
		RequiresCert:      false,
		SupportsUDP:       true,
		UDPMode:           UDPModeNative,
		Badge:             "ss2022",
	}
}

func (s *shadowsocksInboundHandler) Transports(opts ListenerProtocolOptions) []TransportProtocol {
	if opts.UDPEnabled != nil && !*opts.UDPEnabled {
		return []TransportProtocol{TransportTCP}
	}
	return []TransportProtocol{TransportTCP, TransportUDP}
}

func (s *shadowsocksInboundHandler) SupportsUDP(opts ListenerProtocolOptions) (bool, string) {
	if opts.UDPEnabled != nil && !*opts.UDPEnabled {
		return false, UDPModeNone
	}
	return true, UDPModeNative
}

func isSS2022Cipher(cipher string) (int, bool) {
	n, ok := ss2022KeyBytesByCipher[strings.ToLower(strings.TrimSpace(cipher))]
	return n, ok
}

func isSSAEADCipher(cipher string) bool {
	_, ok := ssAEADCiphers[strings.ToLower(strings.TrimSpace(cipher))]
	return ok
}

func canonicalizeBase64Key(encoded string, expectedBytes int) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != expectedBytes {
		return "", fmt.Errorf("SS-2022 key must decode to exactly %d bytes", expectedBytes)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func validateBase64KeyLength(encoded string, expectedBytes int) error {
	_, err := canonicalizeBase64Key(encoded, expectedBytes)
	return err
}

func (s *shadowsocksInboundHandler) NormalizeOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	cipher := strings.ToLower(strings.TrimSpace(input.Cipher))
	if cipher == "" {
		cipher = defaultShadowsocksCipher
	}
	keyBytes, is2022 := isSS2022Cipher(cipher)
	if !is2022 && !isSSAEADCipher(cipher) {
		return input, fmt.Errorf("unsupported Shadowsocks multi-user cipher %q (supported: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, aes-256-gcm, aes-128-gcm, chacha20-ietf-poly1305)", cipher)
	}

	udp := true
	if input.UDPEnabled != nil {
		udp = *input.UDPEnabled
	} else if existing != nil && existing.UDPEnabled != nil {
		udp = *existing.UDPEnabled
	}

	out := ListenerProtocolOptions{
		Cipher:     cipher,
		UDPEnabled: &udp,
	}

	if is2022 {
		serverPass := strings.TrimSpace(input.ServerPassword)
		if serverPass == "" && existing != nil && strings.EqualFold(existing.Cipher, cipher) {
			serverPass = strings.TrimSpace(existing.ServerPassword)
		}
		if serverPass == "" {
			var err error
			serverPass, err = GenerateSS2022Key(keyBytes)
			if err != nil {
				return out, err
			}
		} else {
			canonical, err := canonicalizeBase64Key(serverPass, keyBytes)
			if err != nil {
				return out, fmt.Errorf("invalid Shadowsocks server PSK for %s: %w", cipher, err)
			}
			serverPass = canonical
		}
		out.ServerPassword = serverPass
	}
	return out, nil
}

func (s *shadowsocksInboundHandler) EncryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	enc, err := encryptOptionalSecret(opts.ServerPassword)
	if err != nil {
		return opts, fmt.Errorf("encrypt shadowsocks server password: %w", err)
	}
	opts.ServerPassword = enc
	return opts, nil
}

func (s *shadowsocksInboundHandler) DecryptSecrets(opts ListenerProtocolOptions) (ListenerProtocolOptions, error) {
	dec, err := decryptOptionalSecret(opts.ServerPassword)
	if err != nil {
		return opts, fmt.Errorf("decrypt shadowsocks server password: %w", err)
	}
	opts.ServerPassword = dec
	return opts, nil
}

func (s *shadowsocksInboundHandler) SanitizePublic(opts ListenerProtocolOptions) ListenerProtocolOptions {
	udp := true
	if opts.UDPEnabled != nil {
		udp = *opts.UDPEnabled
	}
	return ListenerProtocolOptions{
		Cipher:        opts.Cipher,
		UDPEnabled:    &udp,
		HasServerPass: opts.ServerPassword != "",
	}
}

func accountSSUserKey(cipher string, account Account) (string, error) {
	keyBytes, is2022 := isSS2022Cipher(cipher)
	if is2022 {
		key := account.SS2022Key128
		if keyBytes == 32 {
			key = account.SS2022Key256
		}
		canonical, err := canonicalizeBase64Key(key, keyBytes)
		if err != nil {
			return "", fmt.Errorf("account %q is missing a valid %d-byte SS-2022 key: %w", account.ID, keyBytes, err)
		}
		return canonical, nil
	}
	if strings.TrimSpace(account.Password) == "" {
		return "", fmt.Errorf("account %q password is empty", account.ID)
	}
	return account.Password, nil
}

func (s *shadowsocksInboundHandler) buildUsers(spec ListenerSpec, accounts []Account) (map[string]string, error) {
	opts := spec.ProtocolOptions
	eligible := resolveListenerAccounts(spec, accounts)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("Shadowsocks listener %q requires at least one enabled gateway account", spec.ID)
	}
	users := make(map[string]string, len(eligible))
	seenSecrets := make(map[string]string, len(eligible))
	for _, acc := range eligible {
		secret, err := accountSSUserKey(opts.Cipher, acc)
		if err != nil {
			return nil, err
		}
		if prev, dup := seenSecrets[secret]; dup {
			return nil, fmt.Errorf("Shadowsocks listener %q has duplicate user key between accounts %q and %q", spec.ID, prev, acc.ID)
		}
		seenSecrets[secret] = acc.ID
		users[acc.ID] = secret
	}
	return users, nil
}

func (s *shadowsocksInboundHandler) ValidateAccounts(spec ListenerSpec, accounts []Account) error {
	_, err := s.buildUsers(spec, accounts)
	return err
}

func (s *shadowsocksInboundHandler) BuildListener(spec ListenerSpec, accounts []Account) (constant.InboundListener, error) {
	opts := spec.ProtocolOptions
	users, err := s.buildUsers(spec, accounts)
	if err != nil {
		return nil, err
	}
	_, is2022 := isSS2022Cipher(opts.Cipher)
	udp := true
	if opts.UDPEnabled != nil {
		udp = *opts.UDPEnabled
	}
	// Per mihomo/listener/sing_shadowsocks: AEAD multi-user requires empty top-level Password;
	// SS-2022 multi-user requires top-level Password to hold the Server PSK.
	serverPass := ""
	if is2022 {
		serverPass = opts.ServerPassword
		if serverPass == "" {
			return nil, fmt.Errorf("Shadowsocks 2022 listener %q is missing server PSK", spec.ID)
		}
	}
	return inbound.NewShadowSocks(&inbound.ShadowSocksOption{
		BaseOption: inbound.BaseOption{
			NameStr: spec.ID,
			Listen:  spec.ListenAddress,
			Port:    strconv.Itoa(spec.Port),
		},
		Cipher:   opts.Cipher,
		Password: serverPass,
		Users:    users,
		UDP:      udp,
	})
}

func (s *shadowsocksInboundHandler) MaterializeLink(spec ListenerSpec, account Account, publicHost string, publicPort int, nodeName string) (string, error) {
	opts := spec.ProtocolOptions
	userSecret, err := accountSSUserKey(opts.Cipher, account)
	if err != nil {
		return "", err
	}
	clientPassword := userSecret
	if _, is2022 := isSS2022Cipher(opts.Cipher); is2022 {
		if opts.ServerPassword == "" {
			return "", errors.New("Shadowsocks 2022 server PSK is missing")
		}
		clientPassword = opts.ServerPassword + ":" + userSecret
	}
	return protocol.EncodeSSURL(protocol.Ss{
		Name:   nodeName,
		Server: publicHost,
		Port:   publicPort,
		Param: protocol.Param{
			Cipher:   opts.Cipher,
			Password: clientPassword,
		},
	}), nil
}
