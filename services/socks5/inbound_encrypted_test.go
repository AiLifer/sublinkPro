package socks5

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"sublink/models"
	"sublink/services/mihomo"

	"github.com/metacubex/mihomo/constant"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func reserveFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startEchoTCPServer(t *testing.T) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start echo tcp server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func TestCryptoGenerators(t *testing.T) {
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatalf("GenerateRealityKeyPair: %v", err)
	}
	derived, err := DeriveRealityPublicKey(priv)
	if err != nil {
		t.Fatalf("DeriveRealityPublicKey: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived public key mismatch: got %q want %q", derived, pub)
	}

	certPEM, keyPEM, fp, err := GenerateSelfSignedCert("relay.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	if !strings.Contains(certPEM, "BEGIN CERTIFICATE") || !strings.Contains(keyPEM, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("unexpected PEM format")
	}
	computed, err := ComputeCertSHA256Fingerprint(certPEM)
	if err != nil || computed != fp || len(fp) != 64 {
		t.Fatalf("unexpected cert fingerprint: computed=%q fp=%q err=%v", computed, fp, err)
	}
}

func setupEncryptedTestDB(t *testing.T) {
	t.Helper()
	setupSocks5SettingsDB(t)
	t.Cleanup(func() {
		_ = models.SetSetting(settingAccounts, "")
		_ = models.SetSetting(settingListeners, "")
		_ = models.SetSetting(settingRoutingProfiles, "")
		_ = models.SetSetting(settingPublicHost, "")
	})
}

func TestEncryptedListenersPortSharingAndDockerMappings(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		PublicHost:    "vps.example.com",
		RequireAuth:   false,
	}

	// VLESS (TCP 443) and Hysteria2 (UDP 443) must be allowed to share port 443!
	vlessSpec, err := CreateListener(base, ListenerSpec{
		ID:            "vless_main",
		Protocol:      ProtocolVLESS,
		Enabled:       true,
		ListenAddress: "0.0.0.0",
		Port:          1443,
		PublicPort:    443,
	})
	if err != nil {
		t.Fatalf("create vless listener: %v", err)
	}
	if vlessSpec.ProtocolOptions.RealityPrivateKey != "" {
		t.Fatalf("sanitized listener leaked RealityPrivateKey")
	}
	if !vlessSpec.ProtocolOptions.HasRealityKey || vlessSpec.ProtocolOptions.RealityPublicKey == "" {
		t.Fatalf("expected Reality public key and HasRealityKey=true")
	}

	hy2Spec, err := CreateListener(base, ListenerSpec{
		ID:            "hy2_main",
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "0.0.0.0",
		Port:          1443, // Same port as VLESS, but UDP vs TCP!
		PublicPort:    443,
	})
	if err != nil {
		t.Fatalf("create hy2 listener sharing UDP/TCP port: %v", err)
	}
	if hy2Spec.ProtocolOptions.TLSPrivateKey != "" {
		t.Fatalf("sanitized listener leaked TLSPrivateKey")
	}
	if !hy2Spec.ProtocolOptions.HasTLSKey || hy2Spec.ProtocolOptions.CertFingerprint == "" {
		t.Fatalf("expected HY2 fingerprint and HasTLSKey=true")
	}

	// Duplicate TCP on 1443 must be rejected.
	_, err = CreateListener(base, ListenerSpec{
		ID:            "ss_conflict",
		Protocol:      ProtocolShadowsocks,
		Enabled:       true,
		ListenAddress: "0.0.0.0",
		Port:          1443,
	})
	if err == nil {
		t.Fatalf("expected TCP port conflict error for Shadowsocks on port 1443")
	}

	// Shadowsocks on 8388 produces both TCP and UDP Docker port mappings.
	if _, err := CreateListener(base, ListenerSpec{
		ID:            "ss_main",
		Protocol:      ProtocolShadowsocks,
		Enabled:       true,
		ListenAddress: "0.0.0.0",
		Port:          8388,
	}); err != nil {
		t.Fatalf("create ss listener: %v", err)
	}

	listeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	mappings := BuildDockerPortMappings(base, listeners)
	entries := make(map[string]bool, len(mappings))
	for _, m := range mappings {
		entries[m.ComposeEntry] = true
	}
	for _, want := range []string{"443:1443/tcp", "443:1443/udp", "8388:8388/tcp", "8388:8388/udp"} {
		if !entries[want] {
			t.Fatalf("expected docker mapping %q in %v", want, entries)
		}
	}
}

func TestFilterSelfLoopNodes(t *testing.T) {
	nodes := []models.Node{
		{ID: 1, Name: "self", LinkAddress: "vps.example.com:1443"},
		{ID: 2, Name: "jp-ok", LinkAddress: "jp.example.net:443"},
		{ID: 3, Name: "us-ok", LinkHost: "us.example.net", LinkPort: "8443"},
	}
	filtered := filterSelfLoopNodes(nodes, []string{"vps.example.com:1443"})
	if len(filtered) != 2 {
		t.Fatalf("expected 2 non-self nodes, got %d", len(filtered))
	}
	for _, n := range filtered {
		if n.ID == 1 {
			t.Fatalf("self node should have been filtered out")
		}
	}
}

func TestEncryptedMultiUserEndToEndRouting_SS2022AndHysteria2(t *testing.T) {
	setupEncryptedTestDB(t)

	jpNode := models.Node{ID: 101, Name: "JP-Landing", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@jp.invalid:443#JP-Landing", LinkCountry: "JP", Group: "jp"}
	usNode := models.Node{ID: 102, Name: "US-Landing", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@us.invalid:443#US-Landing", LinkCountry: "US", Group: "us"}
	oldListNodes := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) {
		if cfg.Selection == "specific" {
			if cfg.NodeID == jpNode.ID {
				return []models.Node{jpNode}, nil
			}
			if cfg.NodeID == usNode.ID {
				return []models.Node{usNode}, nil
			}
		}
		return []models.Node{jpNode, usNode}, nil
	}
	defer func() { listCandidateNodesFunc = oldListNodes }()

	base := Config{
		Enabled:            true,
		ListenAddress:      "127.0.0.1",
		Port:               reserveFreeTCPPort(t),
		PublicHost:         "127.0.0.1",
		RequireAuth:        false,
		DialTimeoutSeconds: 5,
		MaxAttempts:        1,
		Selection:          "specific",
		NodeID:             jpNode.ID,
	}
	base, err := SaveConfig(base)
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID:        "jp",
		Name:      "日本出口",
		Enabled:   true,
		Selection: "specific",
		NodeID:    jpNode.ID,
	}); err != nil {
		t.Fatalf("create jp profile: %v", err)
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID:        "us",
		Name:      "美国出口",
		Enabled:   true,
		Selection: "specific",
		NodeID:    usNode.ID,
	}); err != nil {
		t.Fatalf("create us profile: %v", err)
	}

	if _, err := CreateAccount(base, Account{
		ID:          "acct_jp",
		Username:    "user_jp",
		DisplayName: "日本住宅",
		ProfileID:   "jp",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("create jp account: %v", err)
	}
	if _, err := CreateAccount(base, Account{
		ID:          "acct_us",
		Username:    "user_us",
		DisplayName: "美国解锁",
		ProfileID:   "us",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("create us account: %v", err)
	}

	ssPort := reserveFreeTCPPort(t)
	hy2Port := reserveFreeUDPPort(t)
	vlessPort := reserveFreeTCPPort(t)

	// Replace default legacy listener with our 3 encrypted listeners.
	savedListeners, err := SaveListeners(base, []ListenerSpec{
		{
			ID:            "ss2022_relay",
			Protocol:      ProtocolShadowsocks,
			Enabled:       true,
			ListenAddress: "127.0.0.1",
			Port:          ssPort,
			ProtocolOptions: ListenerProtocolOptions{
				Cipher: "2022-blake3-aes-128-gcm",
			},
		},
		{
			ID:            "hy2_relay",
			Protocol:      ProtocolHysteria2,
			Enabled:       true,
			ListenAddress: "127.0.0.1",
			Port:          hy2Port,
			ProtocolOptions: ListenerProtocolOptions{
				TLSMode: tlsModeSelfSigned,
				TLSSNI:  "relay.local",
			},
		},
		{
			ID:            "vless_relay",
			Protocol:      ProtocolVLESS,
			Enabled:       true,
			ListenAddress: "127.0.0.1",
			Port:          vlessPort,
		},
	})
	if err != nil {
		t.Fatalf("SaveListeners: %v", err)
	}
	if len(savedListeners) != 3 {
		t.Fatalf("expected 3 listeners, got %d", len(savedListeners))
	}

	echoHost, echoPort := startEchoTCPServer(t)

	var dialMu sync.Mutex
	dialedByNode := make([]int, 0)
	mgr := &Manager{}
	restoreDial := mgr.SetDialFuncForTest(func(ctx context.Context, node models.Node, host string, port uint16) (net.Conn, error) {
		dialMu.Lock()
		dialedByNode = append(dialedByNode, node.ID)
		dialMu.Unlock()
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	})
	defer restoreDial()
	defer mgr.Stop()

	if err := mgr.ApplyListeners(base, savedListeners); err != nil {
		t.Fatalf("ApplyListeners: %v", err)
	}

	// Verify VLESS Reality materialized links look right.
	vlessNodes, err := MaterializeGatewayListenerLinks(base, "vless_relay", "{{account}} · {{protocol}}")
	if err != nil || len(vlessNodes) != 2 {
		t.Fatalf("materialize vless nodes: len=%d err=%v", len(vlessNodes), err)
	}
	for _, n := range vlessNodes {
		u, parseErr := url.Parse(n.Link)
		if parseErr != nil || u.Scheme != "vless" || u.Query().Get("security") != "reality" || u.Query().Get("pbk") == "" {
			t.Fatalf("unexpected VLESS Reality link: %s (err=%v)", n.Link, parseErr)
		}
	}

	// Helper to dial through a materialized link using real mihomo client adapter.
	dialAndVerify := func(link string, expectedNodeID int, payload string) {
		t.Helper()
		dialMu.Lock()
		dialedByNode = dialedByNode[:0]
		dialMu.Unlock()

		adapter, err := mihomo.GetMihomoAdapter(link)
		if err != nil {
			t.Fatalf("GetMihomoAdapter(%s): %v", link, err)
		}
		defer func() { _ = adapter.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := adapter.DialContext(ctx, &constant.Metadata{
			NetWork: constant.TCP,
			Host:    echoHost,
			DstPort: echoPort,
		})
		if err != nil {
			t.Fatalf("DialContext via %s: %v", link, err)
		}
		defer func() { _ = conn.Close() }()

		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("read echo reply: %v", err)
		}
		if string(reply) != payload {
			t.Fatalf("echo mismatch: got %q want %q", string(reply), payload)
		}

		dialMu.Lock()
		got := append([]int(nil), dialedByNode...)
		dialMu.Unlock()
		if len(got) == 0 || got[0] != expectedNodeID {
			t.Fatalf("expected route to node %d, got %v", expectedNodeID, got)
		}
	}

	// 1. Test Shadowsocks 2022 multi-user routing isolation on the SAME port!
	ssNodes, err := MaterializeGatewayListenerLinks(base, "ss2022_relay", "{{account}} · {{protocol}}")
	if err != nil || len(ssNodes) != 2 {
		t.Fatalf("materialize ss2022 nodes: len=%d err=%v", len(ssNodes), err)
	}
	for _, n := range ssNodes {
		wantID := jpNode.ID
		if n.AccountID == "acct_us" {
			wantID = usNode.ID
		}
		dialAndVerify(n.Link, wantID, "hello-ss2022-"+n.AccountID)
	}

	// 2. Test Hysteria2 multi-user routing isolation on the SAME UDP port!
	hy2Nodes, err := MaterializeGatewayListenerLinks(base, "hy2_relay", "{{account}} · {{protocol}}")
	if err != nil || len(hy2Nodes) != 2 {
		t.Fatalf("materialize hy2 nodes: len=%d err=%v", len(hy2Nodes), err)
	}
	for _, n := range hy2Nodes {
		wantID := jpNode.ID
		if n.AccountID == "acct_us" {
			wantID = usNode.ID
		}
		dialAndVerify(n.Link, wantID, "hello-hy2-"+n.AccountID)
	}

	// 3. Test subscription expansion (3 listeners × 2 accounts = 6 nodes).
	allExpanded, err := MaterializeSubscriptionNodes(base, nil, nil, "{{account}} · {{protocol}}")
	if err != nil {
		t.Fatalf("MaterializeSubscriptionNodes: %v", err)
	}
	if len(allExpanded) != 6 {
		t.Fatalf("expected 6 expanded nodes (3 listeners × 2 accounts), got %d", len(allExpanded))
	}
}
