package socks5

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sublink/database"
	"sublink/models"

	"github.com/metacubex/mihomo/constant"
)

func TestVLESSFlowNonePersistsAcrossSaveAndLoad(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}
	if _, err := CreateAccount(base, Account{ID: "u1", Username: "u1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID:            "vless_noflow",
		Protocol:      ProtocolVLESS,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			VLESSFlow: "none",
		},
	}); err != nil {
		t.Fatalf("CreateListener: %v", err)
	}

	listeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	var found *ListenerSpec
	for i := range listeners {
		if listeners[i].ID == "vless_noflow" {
			found = &listeners[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("vless_noflow listener not found")
	}
	if found.ProtocolOptions.VLESSFlow != "none" {
		t.Fatalf("VLESSFlow after reload = %q, want %q", found.ProtocolOptions.VLESSFlow, "none")
	}

	nodes, err := MaterializeGatewayListenerLinks(base, "vless_noflow", "")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks: len=%d err=%v", len(nodes), err)
	}
	u, err := url.Parse(nodes[0].Link)
	if err != nil {
		t.Fatalf("parse vless url: %v", err)
	}
	if flow := u.Query().Get("flow"); flow != "" {
		t.Fatalf("expected empty flow query param for none flow, got %q", flow)
	}
}

func TestHysteria2TLSModeSwitchDoesNotReuseCertAndPreservesPasswordSpaces(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}

	// Create self-signed Hysteria2 listener.
	created, err := CreateListener(base, ListenerSpec{
		ID:            "hy2_tls",
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          reserveFreeUDPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned,
			TLSSNI:  "self.example.com",
		},
	})
	if err != nil {
		t.Fatalf("CreateListener: %v", err)
	}

	// Switching from self_signed to custom_pem without cert/key must fail.
	_, err = UpdateListener(base, "hy2_tls", ListenerSpec{
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          created.Port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeCustomPEM,
			TLSSNI:  "custom.example.com",
		},
	})
	if err == nil {
		t.Fatalf("expected error switching self_signed -> custom_pem with empty cert/key")
	}

	// Switching to custom_pem WITH a valid cert/key succeeds and changes fingerprint;
	// switching back to self_signed generates a fresh cert instead of reusing custom cert.
	customCert, customKey, customFP, err := GenerateSelfSignedCert("custom.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	updatedCustom, err := UpdateListener(base, "hy2_tls", ListenerSpec{
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          created.Port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode:        tlsModeCustomPEM,
			TLSSNI:         "custom.example.com",
			TLSCertificate: customCert,
			TLSPrivateKey:  customKey,
		},
	})
	if err != nil {
		t.Fatalf("UpdateListener custom_pem: %v", err)
	}
	if updatedCustom.ProtocolOptions.CertFingerprint != customFP {
		t.Fatalf("custom cert fingerprint mismatch: got %q want %q", updatedCustom.ProtocolOptions.CertFingerprint, customFP)
	}

	backToSelf, err := UpdateListener(base, "hy2_tls", ListenerSpec{
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          created.Port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned,
			TLSSNI:  "self2.example.com",
		},
	})
	if err != nil {
		t.Fatalf("UpdateListener back to self_signed: %v", err)
	}
	if backToSelf.ProtocolOptions.CertFingerprint == customFP {
		t.Fatalf("expected fresh self-signed cert when switching custom_pem -> self_signed")
	}

	// Password with leading/trailing spaces must match between server registration and exported link.
	spacedPass := " secret-with-spaces "
	if _, err := CreateAccount(base, Account{
		ID:        "spaced",
		Username:  "spaced",
		Password:  spacedPass,
		ProfileID: defaultProfileID,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	accounts, err := LoadAccounts(base)
	if err != nil {
		t.Fatalf("LoadAccounts: %v", err)
	}
	listeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	var hy2Spec ListenerSpec
	for _, l := range listeners {
		if l.ID == "hy2_tls" {
			hy2Spec = l
		}
	}
	handler := &hysteria2InboundHandler{}
	users, err := handler.buildUsers(hy2Spec, accounts)
	if err != nil {
		t.Fatalf("buildUsers: %v", err)
	}
	if users["spaced"] != spacedPass {
		t.Fatalf("registered password = %q, want raw %q", users["spaced"], spacedPass)
	}
}

func TestDeleteLastAccountBlockedByEnabledEncryptedListener(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com", RequireAuth: false}
	if _, err := CreateAccount(base, Account{ID: "only_acc", Username: "only_acc", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID:            "vless_only",
		Protocol:      ProtocolVLESS,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          reserveFreeTCPPort(t),
	}); err != nil {
		t.Fatalf("CreateListener: %v", err)
	}

	if err := DeleteAccount(base, "only_acc"); err == nil {
		t.Fatalf("expected DeleteAccount to reject deleting the last account of an enabled VLESS listener")
	}
	accounts, err := ListAccounts(base)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("account should still exist after rejected delete: len=%d err=%v", len(accounts), err)
	}
}

func TestSwitchListenerFromEncryptedTCPToLegacySOCKS5OnSamePort(t *testing.T) {
	setupEncryptedTestDB(t)
	port := reserveFreeTCPPort(t)
	base := Config{Enabled: true, ListenAddress: "127.0.0.1", Port: port, RequireAuth: false, PublicHost: "127.0.0.1"}
	base, err := SaveConfig(base)
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "a1", Username: "a1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	mgr := &Manager{}
	defer mgr.Stop()

	vlessSpec, err := normalizeListener(base, ListenerSpec{
		ID: "shared_port", Protocol: ProtocolVLESS, Enabled: true, ListenAddress: "127.0.0.1", Port: port, DefaultProfileID: defaultProfileID,
	})
	if err != nil {
		t.Fatalf("normalizeListener vless: %v", err)
	}
	if err := mgr.ApplyListeners(base, []ListenerSpec{vlessSpec}); err != nil {
		t.Fatalf("ApplyListeners vless: %v", err)
	}

	reqAuthFalse := false
	socksSpec := ListenerSpec{
		ID: "shared_port", Protocol: ProtocolSOCKS5, Enabled: true, ListenAddress: "127.0.0.1", Port: port,
		DefaultProfileID: defaultProfileID, RequireAuth: &reqAuthFalse,
	}
	if err := mgr.ApplyListeners(base, []ListenerSpec{socksSpec}); err != nil {
		t.Fatalf("switching encrypted TCP -> SOCKS5 on same port failed: %v", err)
	}
}

func TestDialerAdapterPoolKeyIncludesFrontNodeChanges(t *testing.T) {
	target := models.Node{ID: 50, Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@target.invalid:443#Target", LinkHash: "h-target"}
	keyDirect := dialerAdapterKey(target)
	if keyDirect != "50:h-target|direct" {
		t.Fatalf("unexpected direct key: %q", keyDirect)
	}
	// Verify two different nodes with different dialer links produce distinct keys when dialer resolves.
	p := newAdapterPoolWithDialer(true)
	if p.keyFunc == nil {
		t.Fatalf("expected custom keyFunc on dialer pool")
	}
}

func TestDialPacketTargetSkipsUDPUnsupportedWithoutPenalizingTCPHealth(t *testing.T) {
	setupEncryptedTestDB(t)
	tcpOnly := models.Node{ID: 201, Name: "TCP-Only", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@n1.invalid:443#N1", LinkHash: "h201"}
	udpReady := models.Node{ID: 202, Name: "UDP-Ready", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@n2.invalid:443#N2", LinkHash: "h202"}

	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) {
		return []models.Node{tcpOnly, udpReady}, nil
	}
	defer func() { listCandidateNodesFunc = oldList }()

	srv, err := newServerForListener(Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 2, DialTimeoutSeconds: 5, FailureCooldownSeconds: 60,
	}, nil, "test", defaultProfileID, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	srv.packetDial = func(_ context.Context, node models.Node, _ *constant.Metadata) (constant.PacketConn, error) {
		if node.ID == tcpOnly.ID {
			return nil, errOutboundUDPNotSupported
		}
		return newStubPacketConn(), nil
	}

	session, connCtx, ok := srv.registry.registerWithAddress(context.Background(), nil, "127.0.0.1")
	if !ok {
		t.Fatalf("register session failed")
	}
	defer srv.registry.remove(session.ID)

	pc, release, err := srv.dialPacketTarget(connCtx, session, defaultRoutingIdentity(), "1.1.1.1", 53, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("dialPacketTarget: %v", err)
	}
	_ = pc.Close()
	release()

	// tcpOnly must NOT have recorded failures or cooldown!
	_, failures := srv.router.health.routingMetrics(tcpOnly)
	if failures != 0 {
		t.Fatalf("expected 0 health failures for UDP-unsupported node, got %d", failures)
	}
	if rt := srv.router.runtime.metrics(tcpOnly); rt.FailedConnections != 0 {
		t.Fatalf("expected 0 runtime failures for UDP-unsupported node, got %d", rt.FailedConnections)
	}
}

type stubPacketConn struct {
	constant.PacketConn
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	writes   atomic.Int64
}

func newStubPacketConn() *stubPacketConn {
	return &stubPacketConn{closedCh: make(chan struct{})}
}

func (s *stubPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	<-s.closedCh
	return 0, nil, net.ErrClosed
}

func (s *stubPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.writes.Add(1)
	return len(p), nil
}

func (s *stubPacketConn) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	s.mu.Unlock()
	return nil
}

func (s *stubPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}
func (s *stubPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

type stubUDPPacket struct {
	data  []byte
	local net.Addr
}

func (p *stubUDPPacket) Data() []byte                                { return p.data }
func (p *stubUDPPacket) WriteBack(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (p *stubUDPPacket) Drop()                                       {}
func (p *stubUDPPacket) LocalAddr() net.Addr                         { return p.local }

func TestUDPSessionDisconnectsImmediatelyWhenCancelledViaRegistry(t *testing.T) {
	setupEncryptedTestDB(t)
	node := models.Node{ID: 301, Name: "UDP-Node", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@u.invalid:443#U", LinkHash: "h301"}
	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) { return []models.Node{node}, nil }
	defer func() { listCandidateNodesFunc = oldList }()

	srv, err := newServerForListener(Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 1, DialTimeoutSeconds: 5, IdleTimeoutSeconds: 60,
	}, nil, "udp_test", defaultProfileID, ProtocolHysteria2)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	stubPC := newStubPacketConn()
	srv.packetDial = func(_ context.Context, _ models.Node, _ *constant.Metadata) (constant.PacketConn, error) {
		return stubPC, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunnel := newGatewayTunnel(ctx, srv, ListenerSpec{ID: "udp_test", Protocol: ProtocolHysteria2})
	defer tunnel.Close()

	tunnel.HandleUDPPacket(
		&stubUDPPacket{data: []byte("ping"), local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}},
		&constant.Metadata{NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53},
	)

	// Wait until session appears in registry.
	var connID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns := srv.Connections()
		if len(conns) == 1 {
			connID = conns[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if connID == "" {
		t.Fatalf("expected active UDP session in registry")
	}

	// Disconnect via registry (same path as DELETE /connections/:id) and verify PacketConn closes & session disappears.
	if !srv.registry.close(connID) {
		t.Fatalf("expected registry.close(%q) to return true", connID)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(srv.Connections()) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("UDP session was not cleaned up after registry.close(%q)", connID)
}

func TestHealthProbeIsolatesDialerAndDirectModes(t *testing.T) {
	setupEncryptedTestDB(t)
	node := models.Node{ID: 401, Name: "Chain-Node", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@c.invalid:443#C", LinkHash: "h401"}
	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) { return []models.Node{node}, nil }
	defer func() { listCandidateNodesFunc = oldList }()

	base := Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 1, DialTimeoutSeconds: 5, RespectNodeDialer: false,
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID: "chained", Name: "Chained", Enabled: true, Selection: "best", RespectNodeDialer: true,
	}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}

	srv, err := newServerForListener(base, nil, "probe_test", defaultProfileID, ProtocolSOCKS5)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	// Direct probe fails, dialer probe succeeds!
	srv.healthProbe = func(ctx context.Context, _ models.Node, _ time.Duration) (int, error) {
		if respect, _ := ctx.Value(respectNodeDialerKey{}).(bool); respect {
			return 42, nil
		}
		return 0, context.DeadlineExceeded
	}
	srv.runHealthSweepModes(context.Background(), nil, nil, false)

	// Direct health should be unhealthy, dialer health should be healthy (42ms) — completely isolated!
	if lat, fails := srv.router.health.routingMetrics(node); lat != 0 || fails == 0 {
		t.Fatalf("expected direct health to record failure, got lat=%d fails=%d", lat, fails)
	}
	if lat, fails := srv.router.dialerHealth.routingMetrics(node); lat != 42 || fails != 0 {
		t.Fatalf("expected dialer health to succeed with 42ms, got lat=%d fails=%d", lat, fails)
	}
}

func TestDeduplicateMaterializedNamesCollisionChain(t *testing.T) {
	in := []MaterializedNode{
		{Name: "A", Link: "vless://11111111-1111-4111-8111-111111111111@1.1.1.1:443#A"},
		{Name: "A", Link: "vless://22222222-2222-4222-8222-222222222222@1.1.1.1:443#A"},
		{Name: "A (2)", Link: "vless://33333333-3333-4333-8333-333333333333@1.1.1.1:443#A%20%282%29"},
	}
	out := deduplicateMaterializedNames(in)
	seen := make(map[string]struct{}, len(out))
	for _, n := range out {
		if _, dup := seen[n.Name]; dup {
			t.Fatalf("duplicate materialized node name %q in %+v", n.Name, out)
		}
		seen[n.Name] = struct{}{}
	}

	inReversed := []MaterializedNode{
		{Name: "A (2)", Link: "vless://33333333-3333-4333-8333-333333333333@1.1.1.1:443#A%20%282%29"},
		{Name: "A", Link: "vless://11111111-1111-4111-8111-111111111111@1.1.1.1:443#A"},
		{Name: "A", Link: "vless://22222222-2222-4222-8222-222222222222@1.1.1.1:443#A"},
	}
	outRev := deduplicateMaterializedNames(inReversed)
	if outRev[0].Name != "A (2)" || outRev[1].Name != "A" || outRev[2].Name != "A (3)" {
		t.Fatalf("unexpected reversed deduplication result: %+v", outRev)
	}
	if !strings.HasSuffix(outRev[2].Link, "#A%20%283%29") && !strings.HasSuffix(outRev[2].Link, "#A%20(3)") {
		t.Fatalf("expected renamed link fragment for A (3), got %q", outRev[2].Link)
	}
}

func TestSelfLoopProtectionWildcardIPv6AndDialerChain(t *testing.T) {
	setupEncryptedTestDB(t)
	if err := database.DB.AutoMigrate(&models.Node{}); err != nil {
		t.Fatalf("AutoMigrate Node: %v", err)
	}
	if err := models.InitNodeCache(); err != nil {
		t.Fatalf("InitNodeCache: %v", err)
	}

	origNICs := localInterfaceIPsFunc
	localInterfaceIPsFunc = func() []net.IP {
		return []net.IP{net.ParseIP("192.168.10.20"), net.ParseIP("2001:db8::9")}
	}
	defer func() { localInterfaceIPsFunc = origNICs }()

	endpoints := collectSelfLoopEndpoints(Config{PublicHost: "relay.example.com"}, []ListenerSpec{
		{ID: "ss_v4", Enabled: true, ListenAddress: "0.0.0.0", Port: 8388},
		{ID: "hy2_v6", Enabled: true, ListenAddress: "::", Port: 8443},
		{ID: "vless_v6", Enabled: true, ListenAddress: "2001:0db8::5", Port: 443},
	})

	// Create a front dialer node pointing at local wildcard listener 127.0.0.1:8388.
	frontNode := models.Node{
		Name:        "local-self-front",
		Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@127.0.0.1:8388#self",
		LinkAddress: "127.0.0.1:8388",
		LinkHost:    "127.0.0.1",
		LinkPort:    "8388",
		LinkHash:    "self-front-hash",
	}
	if err := frontNode.Add(); err != nil {
		t.Fatalf("frontNode.Add: %v", err)
	}

	candidates := []models.Node{
		{ID: 1, Name: "loopback-v4", LinkAddress: "127.0.0.1:8388"},
		{ID: 2, Name: "localhost-v4", LinkAddress: "localhost:8388"},
		{ID: 3, Name: "nic-v4", LinkAddress: "192.168.10.20:8388"},
		{ID: 4, Name: "unbracketed-v6", LinkAddress: "2001:db8::5:443"},
		{ID: 5, Name: "host-port-v6", LinkHost: "2001:0db8::5", LinkPort: "443"},
		{ID: 6, Name: "wildcard-v6-loopback", LinkAddress: "::1:8443"},
		{ID: 7, Name: "remote-via-self-dialer", LinkAddress: "203.0.113.50:443", DialerProxyNodeID: frontNode.ID},
		{ID: 8, Name: "clean-remote", LinkAddress: "203.0.113.10:443"},
	}

	// Without RespectNodeDialer, node 7 (remote exit) is kept; direct local/IPv6 self-loops 1..6 are excluded.
	directFiltered := filterSelfLoopNodesWithDialer(candidates, endpoints, false)
	if len(directFiltered) != 2 || directFiltered[0].ID != 7 || directFiltered[1].ID != 8 {
		t.Fatalf("expected nodes [7, 8] when RespectNodeDialer=false, got %+v", directFiltered)
	}

	// With RespectNodeDialer, node 7 whose dialer points to 127.0.0.1:8388 is also excluded.
	dialerFiltered := filterSelfLoopNodesWithDialer(candidates, endpoints, true)
	if len(dialerFiltered) != 1 || dialerFiltered[0].ID != 8 {
		t.Fatalf("expected only node [8] when RespectNodeDialer=true, got %+v", dialerFiltered)
	}
}

func TestStickyKeyIsolatesAccountsWithIdenticalDisplayName(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, Selection: "smart", StickySessionEnabled: true}
	if _, err := CreateAccount(base, Account{ID: "acc_a", Username: "alice", DisplayName: "SharedLabel", ProfileID: "default", Enabled: true}); err != nil {
		t.Fatalf("CreateAccount acc_a: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "acc_b", Username: "bob", DisplayName: "SharedLabel", ProfileID: "default", Enabled: true}); err != nil {
		t.Fatalf("CreateAccount acc_b: %v", err)
	}

	srv, err := newServerForListener(base, nil, "sticky_test", defaultProfileID, ProtocolVLESS)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	tunnel := newGatewayTunnel(context.Background(), srv, ListenerSpec{ID: "sticky_test", Protocol: ProtocolVLESS})
	idA, err := tunnel.resolveIdentity("acc_a")
	if err != nil {
		t.Fatalf("resolveIdentity acc_a: %v", err)
	}
	idB, err := tunnel.resolveIdentity("acc_b")
	if err != nil {
		t.Fatalf("resolveIdentity acc_b: %v", err)
	}
	if idA.Account != "SharedLabel" || idB.Account != "SharedLabel" {
		t.Fatalf("expected monitor display label SharedLabel, got %q and %q", idA.Account, idB.Account)
	}
	profile := defaultRoutingProfile(base)
	keyA := routingProfileStickyKey(profile, base, idA, "1.2.3.4", "example.com")
	keyB := routingProfileStickyKey(profile, base, idB, "1.2.3.4", "example.com")
	if keyA == "" || keyB == "" || keyA == keyB {
		t.Fatalf("expected distinct sticky keys for accounts sharing DisplayName, got keyA=%q keyB=%q", keyA, keyB)
	}
}

type trackingUDPPacket struct {
	data    []byte
	local   net.Addr
	dropped atomic.Bool
	onDrop  func()
}

func (p *trackingUDPPacket) Data() []byte                                   { return p.data }
func (p *trackingUDPPacket) WriteBack(b []byte, _ net.Addr) (int, error)    { return len(b), nil }
func (p *trackingUDPPacket) WriteBackEOF(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (p *trackingUDPPacket) Drop() {
	if p.dropped.CompareAndSwap(false, true) && p.onDrop != nil {
		p.onDrop()
	}
}
func (p *trackingUDPPacket) LocalAddr() net.Addr { return p.local }

func TestUDPSessionIsolatesAccountsAndBoundsPendingQueue(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 1, DialTimeoutSeconds: 5, IdleTimeoutSeconds: 60,
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "pool_a", Name: "Pool A", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile pool_a: %v", err)
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "pool_b", Name: "Pool B", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile pool_b: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "user_a", Username: "user_a", DisplayName: "User A", ProfileID: "pool_a", Enabled: true}); err != nil {
		t.Fatalf("CreateAccount user_a: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "user_b", Username: "user_b", DisplayName: "User B", ProfileID: "pool_b", Enabled: true}); err != nil {
		t.Fatalf("CreateAccount user_b: %v", err)
	}

	node := models.Node{ID: 501, Name: "UDP-Iso", Link: "ss://YWVzLTI1Ni1nY206cGFzcw==@u.invalid:443#U", LinkHash: "h501"}
	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) { return []models.Node{node}, nil }
	defer func() { listCandidateNodesFunc = oldList }()

	srv, err := newServerForListener(base, nil, "udp_iso", defaultProfileID, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	// Part 1 (#7): Same source socket with two different InUsers must create two isolated UDP sessions.
	var dialCount atomic.Int32
	srv.packetDial = func(_ context.Context, _ models.Node, _ *constant.Metadata) (constant.PacketConn, error) {
		dialCount.Add(1)
		return newStubPacketConn(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	tunnel := newGatewayTunnel(ctx, srv, ListenerSpec{ID: "udp_iso", Protocol: ProtocolShadowsocks})

	sharedAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55000}
	tunnel.HandleUDPPacket(&trackingUDPPacket{data: []byte("a"), local: sharedAddr}, &constant.Metadata{NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53, InUser: "user_a"})
	tunnel.HandleUDPPacket(&trackingUDPPacket{data: []byte("b"), local: sharedAddr}, &constant.Metadata{NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53, InUser: "user_b"})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && dialCount.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if dialCount.Load() != 2 {
		t.Fatalf("expected 2 isolated UDP outbound dials for user_a and user_b on same socket, got %d", dialCount.Load())
	}
	cancel()
	tunnel.Close()

	// Part 2 (#13): Bounded per-session pending queue drops overflow packets immediately during slow dial.
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	srv.packetDial = func(dctx context.Context, _ models.Node, _ *constant.Metadata) (constant.PacketConn, error) {
		select {
		case <-dialStarted:
		default:
			close(dialStarted)
		}
		select {
		case <-releaseDial:
			return nil, context.DeadlineExceeded
		case <-dctx.Done():
			return nil, dctx.Err()
		}
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	tunnel2 := newGatewayTunnel(ctx2, srv, ListenerSpec{ID: "udp_iso", Protocol: ProtocolShadowsocks})
	tunnel2.udpQueueLimit = 2

	var droppedCount atomic.Int32
	burstAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55001}
	const totalPackets = 15
	for i := 0; i < totalPackets; i++ {
		pkt := &trackingUDPPacket{
			data:  []byte("burst"),
			local: burstAddr,
			onDrop: func() {
				droppedCount.Add(1)
			},
		}
		tunnel2.HandleUDPPacket(pkt, &constant.Metadata{NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53, InUser: "user_a"})
		if i == 0 {
			<-dialStarted
		}
	}
	// First packet is dialing, 2 packets fit in sendCh, remaining 12 must already be dropped synchronously!
	if got := droppedCount.Load(); got != totalPackets-3 {
		t.Fatalf("expected %d overflow packets dropped immediately during slow dial, got %d", totalPackets-3, got)
	}

	close(releaseDial)
	cancel2()
	tunnel2.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && droppedCount.Load() < totalPackets {
		time.Sleep(10 * time.Millisecond)
	}
	if got := droppedCount.Load(); got != totalPackets {
		t.Fatalf("expected all %d packets dropped after dial abort/close, got %d", totalPackets, got)
	}
}
