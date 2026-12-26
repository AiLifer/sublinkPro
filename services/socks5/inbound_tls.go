package socks5

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const (
	tlsModeNone       = "none"
	tlsModeSelfSigned = "self_signed"
	tlsModeCustomPEM  = "custom_pem"
	defaultTLSSNI     = "bing.com"
)

type normalizedTLSResult struct {
	Mode           string
	Certificate    string
	PrivateKey     string
	SNI            string
	Fingerprint    string
	DisableCertPin bool
	AllowInsecure  bool
}

// normalizeInboundTLSOptions validates and normalizes TLS certificate/SNI options shared by
// TLS-backed encrypted inbounds (Hysteria2, VLESS WS+TLS, Trojan, VMess, TUIC, AnyTLS).
// When allowNone is true, tlsMode="none" disables outer TLS (e.g. VMess AEAD behind a reverse proxy).
func normalizeInboundTLSOptions(protocolLabel string, input ListenerProtocolOptions, existing *ListenerProtocolOptions, defaultMode string, allowNone bool) (normalizedTLSResult, error) {
	mode := strings.ToLower(strings.TrimSpace(input.TLSMode))
	if mode == "" {
		if existing != nil && strings.TrimSpace(existing.TLSMode) != "" {
			mode = strings.ToLower(strings.TrimSpace(existing.TLSMode))
		} else {
			mode = defaultMode
		}
	}
	switch mode {
	case tlsModeSelfSigned, tlsModeCustomPEM:
	case tlsModeNone:
		if !allowNone {
			return normalizedTLSResult{}, fmt.Errorf("%s TLS mode must be self_signed or custom_pem", protocolLabel)
		}
		return normalizedTLSResult{
			Mode:          tlsModeNone,
			SNI:           "",
			AllowInsecure: false,
		}, nil
	default:
		if allowNone {
			return normalizedTLSResult{}, fmt.Errorf("%s TLS mode must be none, self_signed, or custom_pem", protocolLabel)
		}
		return normalizedTLSResult{}, fmt.Errorf("%s TLS mode must be self_signed or custom_pem", protocolLabel)
	}

	sni := strings.TrimSpace(input.TLSSNI)
	if sni == "" {
		if existing != nil && strings.EqualFold(strings.TrimSpace(existing.TLSMode), mode) && strings.TrimSpace(existing.TLSSNI) != "" {
			sni = strings.TrimSpace(existing.TLSSNI)
		} else if mode == tlsModeSelfSigned {
			sni = defaultTLSSNI
		}
	}

	certPEM := strings.TrimSpace(input.TLSCertificate)
	keyPEM := strings.TrimSpace(input.TLSPrivateKey)
	if certPEM == "" && keyPEM == "" && existing != nil && strings.EqualFold(strings.TrimSpace(existing.TLSMode), mode) {
		sniUnchanged := strings.EqualFold(strings.TrimSpace(existing.TLSSNI), sni)
		if mode != tlsModeSelfSigned || sniUnchanged || certMatchesSNI(existing.TLSCertificate, sni) {
			certPEM = strings.TrimSpace(existing.TLSCertificate)
			keyPEM = strings.TrimSpace(existing.TLSPrivateKey)
		}
	}
	if certPEM == "" && keyPEM == "" {
		if mode == tlsModeCustomPEM {
			return normalizedTLSResult{}, fmt.Errorf("%s custom PEM mode requires both certificate and private key", protocolLabel)
		}
		var err error
		certPEM, keyPEM, _, err = GenerateSelfSignedCert(sni)
		if err != nil {
			return normalizedTLSResult{}, err
		}
	} else {
		if certPEM == "" || keyPEM == "" {
			return normalizedTLSResult{}, fmt.Errorf("%s requires both TLS certificate PEM and private key PEM", protocolLabel)
		}
		if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
			return normalizedTLSResult{}, fmt.Errorf("invalid %s TLS certificate/key pair: %w", protocolLabel, err)
		}
	}

	fp, err := ComputeCertSHA256Fingerprint(certPEM)
	if err != nil {
		return normalizedTLSResult{}, err
	}

	allowInsecure := mode == tlsModeSelfSigned
	if input.AllowInsecure != nil {
		allowInsecure = *input.AllowInsecure
	} else if existing != nil && existing.AllowInsecure != nil && strings.EqualFold(strings.TrimSpace(existing.TLSMode), mode) {
		allowInsecure = *existing.AllowInsecure
	}

	return normalizedTLSResult{
		Mode:           mode,
		Certificate:    certPEM,
		PrivateKey:     keyPEM,
		SNI:            sni,
		Fingerprint:    fp,
		DisableCertPin: mode == tlsModeSelfSigned && input.DisableCertPin,
		AllowInsecure:  allowInsecure,
	}, nil
}

const (
	defaultWSEarlyDataHeader = "Sec-WebSocket-Protocol"
	maxWSMaxEarlyData        = 65535
)

type normalizedWSOptions struct {
	Path            string
	Host            string
	MaxEarlyData    int
	EarlyDataHeader string
}

func normalizeWSOptions(input ListenerProtocolOptions, existing *ListenerProtocolOptions, fallbackPath string) (normalizedWSOptions, error) {
	wsPathRaw := strings.TrimSpace(input.WSPath)
	if wsPathRaw == "" && existing != nil {
		wsPathRaw = existing.WSPath
	}
	maxED := input.WSMaxEarlyData
	// If the caller pasted a path with ?ed=2048, split the clean server path and extract ed.
	if parsed, err := url.Parse(wsPathRaw); err == nil && parsed.RawQuery != "" {
		if edStr := strings.TrimSpace(parsed.Query().Get("ed")); edStr != "" {
			edVal, convErr := strconv.Atoi(edStr)
			if convErr != nil || edVal < 0 || edVal > maxWSMaxEarlyData {
				return normalizedWSOptions{}, fmt.Errorf("WebSocket early data (ed) must be between 0 and %d", maxWSMaxEarlyData)
			}
			if maxED == 0 {
				maxED = edVal
			}
			wsPathRaw = parsed.Path
		}
	}
	wsPath, err := normalizeWSPath(wsPathRaw, fallbackPath)
	if err != nil {
		return normalizedWSOptions{}, err
	}
	if strings.ContainsAny(wsPath, "?#") {
		return normalizedWSOptions{}, errors.New("WebSocket path must not contain query parameters or fragments; use wsMaxEarlyData for early data")
	}
	if maxED < 0 || maxED > maxWSMaxEarlyData {
		return normalizedWSOptions{}, fmt.Errorf("WebSocket max early data must be between 0 and %d", maxWSMaxEarlyData)
	}
	header := ""
	if maxED > 0 {
		header = strings.TrimSpace(input.WSEarlyDataHeader)
		if header == "" {
			header = defaultWSEarlyDataHeader
		}
		if strings.ContainsAny(header, " \t\r\n:") || len(header) > 128 {
			return normalizedWSOptions{}, errors.New("WebSocket early data header name must be a valid HTTP header token")
		}
	}
	return normalizedWSOptions{
		Path:            wsPath,
		Host:            strings.TrimSpace(input.WSHost),
		MaxEarlyData:    maxED,
		EarlyDataHeader: header,
	}, nil
}

func normalizeWSPath(raw, fallback string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		p = fallback
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.ContainsAny(p, " \t\r\n") || len(p) > 255 {
		return "", errors.New("WebSocket path must be a valid URL path up to 255 characters without whitespace")
	}
	return p, nil
}

func effectiveAllowInsecure(opts ListenerProtocolOptions) bool {
	if opts.TLSMode == tlsModeNone {
		return false
	}
	if opts.AllowInsecure != nil {
		return *opts.AllowInsecure
	}
	return opts.TLSMode == tlsModeSelfSigned
}

func exportedCertFingerprint(opts ListenerProtocolOptions) string {
	if opts.TLSMode == tlsModeSelfSigned && !opts.DisableCertPin {
		return opts.CertFingerprint
	}
	return ""
}

func certMatchesSNI(certPEM, sni string) bool {
	sni = strings.TrimSpace(sni)
	if strings.TrimSpace(certPEM) == "" || sni == "" {
		return false
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return cert.VerifyHostname(sni) == nil
}
