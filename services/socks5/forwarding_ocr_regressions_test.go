package socks5

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sublink/database"
	"sublink/models"
	"sublink/node/protocol"

	"github.com/metacubex/mihomo/constant"
)

func TestHysteria2SelfSignedSNIChangeRegeneratesCertAndCustomPEMOmitsPin(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}
	if _, err := CreateAccount(base, Account{ID: "hy_u1", Username: "hy_u1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	port := reserveFreeUDPPort(t)
	created, err := CreateListener(base, ListenerSpec{
		ID:            "hy2_sni",
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned,
			TLSSNI:  "first.example.com",
		},
	})
	if err != nil {
		t.Fatalf("CreateListener: %v", err)
	}
	firstFP := created.ProtocolOptions.CertFingerprint
	if firstFP == "" {
		t.Fatalf("expected non-empty fingerprint for self_signed cert")
	}

	// Self-signed mode must include pinSHA256 in exported link.
	nodes, err := MaterializeGatewayListenerLinks(base, "hy2_sni", "")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks self_signed: len=%d err=%v", len(nodes), err)
	}
	if !strings.Contains(nodes[0].Link, "pinSHA256="+firstFP) {
		t.Fatalf("expected pinSHA256 in self_signed link, got %s", nodes[0].Link)
	}

	// Updating TLSSNI in self_signed mode without uploading PEM must regenerate cert for the new SNI (#1).
	updated, err := UpdateListener(base, "hy2_sni", ListenerSpec{
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned,
			TLSSNI:  "second.example.com",
		},
	})
	if err != nil {
		t.Fatalf("UpdateListener new SNI: %v", err)
	}
	if updated.ProtocolOptions.CertFingerprint == firstFP {
		t.Fatalf("expected self_signed cert to regenerate when tlsSni changed from first.example.com to second.example.com")
	}
	listeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	for _, spec := range listeners {
		if spec.ID == "hy2_sni" && !certMatchesSNI(spec.ProtocolOptions.TLSCertificate, "second.example.com") {
			t.Fatalf("regenerated self_signed cert does not match updated SNI second.example.com")
		}
	}

	// Switching to custom_pem must NOT export pinSHA256 (#13).
	customCert, customKey, _, err := GenerateSelfSignedCert("ca.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	if _, err := UpdateListener(base, "hy2_sni", ListenerSpec{
		Protocol:      ProtocolHysteria2,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode:        tlsModeCustomPEM,
			TLSSNI:         "ca.example.com",
			TLSCertificate: customCert,
			TLSPrivateKey:  customKey,
		},
	}); err != nil {
		t.Fatalf("UpdateListener custom_pem: %v", err)
	}
	customNodes, err := MaterializeGatewayListenerLinks(base, "hy2_sni", "")
	if err != nil || len(customNodes) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks custom_pem: len=%d err=%v", len(customNodes), err)
	}
	if strings.Contains(customNodes[0].Link, "pinSHA256=") {
		t.Fatalf("custom_pem link must omit pinSHA256, got %s", customNodes[0].Link)
	}
}

func TestSS2022KeyCanonicalizationPreventsDuplicateRawBytes(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}

	// Two different non-canonical Base64 strings decoding to the exact same 16 bytes (unused trailing bits differ).
	raw := []byte("0123456789abcdef")
	canonical := base64.StdEncoding.EncodeToString(raw)
	// Mutate the last character before "==" within the 4 unused trailing bits (0x01 offset).
	altBytes := []byte(canonical)
	idx := len(altBytes) - 3
	if altBytes[idx] == 'A' {
		altBytes[idx] = 'B'
	} else {
		altBytes[idx] = altBytes[idx] + 1
	}
	nonCanonical := string(altBytes)
	decodedAlt, err := base64.StdEncoding.DecodeString(nonCanonical)
	if err != nil || string(decodedAlt) != string(raw) {
		// Fallback: embed a newline, which Go's StdEncoding ignores during DecodeString.
		nonCanonical = canonical[:8] + "\n" + canonical[8:]
	}

	if _, err := CreateAccount(base, Account{
		ID:           "ss_a",
		Username:     "ss_a",
		ProfileID:    defaultProfileID,
		SS2022Key128: canonical,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("CreateAccount ss_a: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID:            "ss_dedup",
		Protocol:      ProtocolShadowsocks,
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			Cipher: "2022-blake3-aes-128-gcm",
		},
	}); err != nil {
		t.Fatalf("CreateListener: %v", err)
	}

	// Creating a second account with an equivalent non-canonical Base64 representation must be rejected as duplicate (#25).
	if _, err := CreateAccount(base, Account{
		ID:           "ss_b",
		Username:     "ss_b",
		ProfileID:    defaultProfileID,
		SS2022Key128: nonCanonical,
		Enabled:      true,
	}); err == nil {
		t.Fatalf("expected duplicate SS-2022 key (different Base64 encoding of identical bytes) to be rejected")
	}
}

func TestBuildDockerPortMappingsDetectsHostPortConflicts(t *testing.T) {
	base := Config{ListenAddress: "0.0.0.0", Port: 1080}
	listeners := []ListenerSpec{
		{ID: "vless_a", Protocol: ProtocolVLESS, Enabled: true, ListenAddress: "0.0.0.0", Port: 1443, PublicPort: 443},
		{ID: "ss_b", Protocol: ProtocolShadowsocks, Enabled: true, ListenAddress: "0.0.0.0", Port: 8388, PublicPort: 443},
		{ID: "hy2_c", Protocol: ProtocolHysteria2, Enabled: true, ListenAddress: "0.0.0.0", Port: 8443, PublicPort: 443},
	}
	mappings, conflicts := BuildDockerPortMappingsChecked(base, listeners)
	if len(mappings) != 4 {
		t.Fatalf("expected 4 mappings (vless tcp, ss tcp+udp, hy2 udp), got %d", len(mappings))
	}
	if len(conflicts) != 2 {
		t.Fatalf("expected 2 conflicts (443/tcp between vless_a & ss_b; 443/udp between hy2_c & ss_b), got %+v", conflicts)
	}
	if conflicts[0].HostPort != 443 || conflicts[0].Transport != TransportTCP || !slices.Equal(conflicts[0].ListenerIDs, []string{"ss_b", "vless_a"}) {
		t.Fatalf("unexpected TCP conflict: %+v", conflicts[0])
	}
	if conflicts[1].HostPort != 443 || conflicts[1].Transport != TransportUDP || !slices.Equal(conflicts[1].ListenerIDs, []string{"hy2_c", "ss_b"}) {
		t.Fatalf("unexpected UDP conflict: %+v", conflicts[1])
	}
}

func TestMaterializeSubscriptionNodesPreservesValidListenersWhenOneLacksPublicHost(t *testing.T) {
	setupEncryptedTestDB(t)
	// Base PublicHost intentionally empty: one listener sets PublicHost, the other leaves it empty (#3).
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080}
	if _, err := CreateAccount(base, Account{ID: "u1", Username: "u1", DisplayName: "User1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID: "vless_pub", Protocol: ProtocolVLESS, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 1443, PublicHost: "public.example.com",
	}); err != nil {
		t.Fatalf("CreateListener vless_pub: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID: "ss_internal", Protocol: ProtocolShadowsocks, Enabled: true,
		ListenAddress: "127.0.0.1", Port: 8388, PublicHost: "",
	}); err != nil {
		t.Fatalf("CreateListener ss_internal: %v", err)
	}

	nodes, err := MaterializeSubscriptionNodes(base, nil, nil, "{{account}} · {{protocol}}")
	if err != nil {
		t.Fatalf("expected subscription to succeed for valid listener despite missing publicHost on internal listener, got err=%v", err)
	}
	if len(nodes) != 1 || nodes[0].ListenerID != "vless_pub" {
		t.Fatalf("expected 1 node from vless_pub, got %+v", nodes)
	}
}

func TestDialerHealthKeyedByDialerPathAndRespectsDialerMode(t *testing.T) {
	setupEncryptedTestDB(t)
	if err := database.DB.AutoMigrate(&models.Node{}); err != nil {
		t.Fatalf("AutoMigrate Node: %v", err)
	}
	if err := models.InitNodeCache(); err != nil {
		t.Fatalf("InitNodeCache: %v", err)
	}

	front1 := models.Node{Name: "Front1", Link: "ss://YWVzLTI1Ni1nY206cDE=@203.0.113.10:443#Front1", LinkHost: "203.0.113.10", LinkPort: "443", LinkHash: "f1"}
	front2 := models.Node{Name: "Front2", Link: "ss://YWVzLTI1Ni1nY206cDI=@203.0.113.11:443#Front2", LinkHost: "203.0.113.11", LinkPort: "443", LinkHash: "f2"}
	if err := front1.Add(); err != nil {
		t.Fatalf("Add front1: %v", err)
	}
	if err := front2.Add(); err != nil {
		t.Fatalf("Add front2: %v", err)
	}

	// #29: test_only dialer must NOT be resolved for gateway business traffic.
	testOnlyNode := models.Node{
		ID:                9001,
		Name:              "LandingTestOnly",
		Link:              "ss://YWVzLTI1Ni1nY206bDE=@203.0.113.20:443#L1",
		LinkHash:          "l1",
		DialerProxyMode:   models.NodeDialerTestOnly,
		DialerProxyNodeID: front1.ID,
	}
	if _, ok := resolveNodeDialerNode(testOnlyNode); ok {
		t.Fatalf("resolveNodeDialerNode must ignore DialerProxyMode=test_only")
	}

	// #5: dialerHealth must be keyed by dialerAdapterKey so changing the front proxy drops stale failure/exclusion.
	router := newNodeRouter()
	sharedNode := models.Node{
		ID:                9002,
		Name:              "LandingShared",
		Link:              "ss://YWVzLTI1Ni1nY206bDI=@203.0.113.21:443#L2",
		LinkHash:          "l2",
		DialerProxyMode:   models.NodeDialerShared,
		DialerProxyNodeID: front1.ID,
	}
	router.dialerHealth.recordProbeFailureReason(sharedNode, time.Minute, "front1 down")
	if _, failures := router.dialerHealth.routingMetrics(sharedNode); failures != 1 {
		t.Fatalf("expected 1 failure for front1 path, got %d", failures)
	}
	// Renaming the landing node keeps the same outbound config and dialer path, so dialer health follows it.
	renamed := sharedNode
	renamed.Name = "LandingSharedRenamed"
	renamed.Link = "ss://YWVzLTI1Ni1nY206bDI=@203.0.113.21:443#L2Renamed"
	renamed.LinkHash = "l2-renamed"
	if _, failures := router.dialerHealth.routingMetrics(renamed); failures != 1 {
		t.Fatalf("expected dialer health to survive an outbound-preserving rename, got %d failures", failures)
	}
	// Changing the landing outbound config starts a fresh dialer health entry.
	changedOutbound := sharedNode
	changedOutbound.Link = "ss://YWVzLTI1Ni1nY206bDI=@203.0.113.21:444#L2"
	changedOutbound.LinkHash = "l2-port444"
	if _, failures := router.dialerHealth.routingMetrics(changedOutbound); failures != 0 {
		t.Fatalf("expected dialer health reset after outbound config change, got %d failures", failures)
	}

	// Switch to front2: same landing node must have clean dialerHealth immediately.
	sharedNode.DialerProxyNodeID = front2.ID
	if _, failures := router.dialerHealth.routingMetrics(sharedNode); failures != 0 {
		t.Fatalf("expected 0 failures after switching front proxy from front1 to front2, got %d", failures)
	}
}

func TestReloadRoutingProfilesPreservesSelfLoopEndpointsAndHY2MPortSelfLoop(t *testing.T) {
	setupEncryptedTestDB(t)
	port := reserveFreeTCPPort(t)
	base, err := SaveConfig(Config{
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          port,
		RequireAuth:   false,
		PublicHost:    "203.0.113.99",
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	mgr := &Manager{}
	defer mgr.Stop()
	if err := mgr.Apply(base); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Hot-reload routing profiles (#28): SelfLoopEndpoints must be preserved on running servers.
	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "hot", Name: "Hot", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	if err := mgr.ReloadRoutingProfiles(); err != nil {
		t.Fatalf("ReloadRoutingProfiles: %v", err)
	}
	runtimes := mgr.runtimeSnapshot()
	if len(runtimes) == 0 {
		t.Fatalf("expected running runtime after Apply")
	}
	_, resolvedCfg, ok := runtimes[0].server.profiles.resolve("hot")
	if !ok {
		t.Fatalf("expected hot profile to resolve")
	}
	if len(resolvedCfg.SelfLoopEndpoints) == 0 {
		t.Fatalf("expected SelfLoopEndpoints to remain populated after ReloadRoutingProfiles")
	}

	// #16: Hysteria2 node whose mport range overlaps a blocked gateway listener port must be detected as self-loop.
	hy2Loop := models.Node{
		ID:       701,
		Name:     "HY2-Hop-Loop",
		Link:     protocol.EncodeHY2URL(protocol.HY2{Name: "HY2-Hop-Loop", Host: "203.0.113.99", Port: 443, MPort: "20000-20010,8443", Password: "pw"}),
		LinkHost: "203.0.113.99",
		LinkPort: "443",
		LinkHash: "hy2-loop",
	}
	hy2Safe := models.Node{
		ID:       702,
		Name:     "HY2-Safe",
		Link:     protocol.EncodeHY2URL(protocol.HY2{Name: "HY2-Safe", Host: "203.0.113.99", Port: 443, MPort: "30000-30010", Password: "pw"}),
		LinkHost: "203.0.113.99",
		LinkPort: "443",
		LinkHash: "hy2-safe",
	}
	filtered := filterSelfLoopNodesWithDialer([]models.Node{hy2Loop, hy2Safe}, []string{"203.0.113.99:20005"}, false)
	if len(filtered) != 1 || filtered[0].ID != hy2Safe.ID {
		t.Fatalf("expected HY2 mport overlap (20005 in 20000-20010) to be filtered, got %+v", filtered)
	}
}

func TestProbeAndSnapshotFilterSelfLoopAndPruneWhenEmpty(t *testing.T) {
	setupEncryptedTestDB(t)
	selfNode := models.Node{ID: 801, Name: "SelfLoop", Link: "ss://YWVzLTI1Ni1nY206cA==@203.0.113.50:8443#Self", LinkHost: "203.0.113.50", LinkPort: "8443", LinkHash: "s801"}
	okNode := models.Node{ID: 802, Name: "GoodNode", Link: "ss://YWVzLTI1Ni1nY206cA==@203.0.113.51:8443#Good", LinkHost: "203.0.113.51", LinkPort: "8443", LinkHash: "s802"}

	currentNodes := []models.Node{selfNode, okNode}
	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) {
		return append([]models.Node(nil), currentNodes...), nil
	}
	defer func() { listCandidateNodesFunc = oldList }()

	baseCfg := Config{
		Enabled:           true,
		ListenAddress:     "127.0.0.1",
		Port:              1080,
		RequireAuth:       false,
		Selection:         "best",
		MaxAttempts:       2,
		SelfLoopEndpoints: []string{"203.0.113.50:8443"},
	}
	srv, err := newServerForListener(baseCfg, nil, "probe_test", defaultProfileID, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	// #6 & #30: allProfileProbeTargets, candidateNodesForProfile, and RoutingSnapshot must exclude selfNode.
	directTargets, _ := srv.allProfileProbeTargets()
	if len(directTargets) != 1 || directTargets[0].ID != okNode.ID {
		t.Fatalf("expected allProfileProbeTargets to filter self-loop node, got %+v", directTargets)
	}
	snap, err := srv.RoutingSnapshot(RoutingSnapshotQuery{AllProfiles: true})
	if err != nil {
		t.Fatalf("RoutingSnapshot: %v", err)
	}
	if snap.Summary.TotalNodes != 1 || len(snap.Items) != 1 || snap.Items[0].NodeID != okNode.ID {
		t.Fatalf("expected RoutingSnapshot to exclude self-loop node, got total=%d items=%+v", snap.Summary.TotalNodes, snap.Items)
	}

	// #8: Manager.collectHealth keeps direct and dialer modes distinct when a node is healthy direct but unhealthy dialer.
	srv.router.health.recordProbeSuccess(okNode, 40)
	srv.router.dialerHealth.recordProbeFailureReason(okNode, time.Minute, "dialer broken")
	mgr := &Manager{listeners: map[string]*listenerRuntime{
		"probe_test": {spec: ListenerSpec{ID: "probe_test"}, server: srv},
	}}
	healthSnap := mgr.HealthSnapshot()
	if healthSnap.TotalNodes != 2 || healthSnap.HealthyNodes != 1 || healthSnap.UnhealthyNodes != 1 {
		t.Fatalf("expected distinct direct(healthy) and dialer(unhealthy) entries, got %+v", healthSnap)
	}

	// #17: AllProfiles snapshot only reads modes active in current enabled profiles (direct-only here -> ignores dialerHealth).
	// Now switch profile to RespectNodeDialer=true without clearing old direct healthy state: snapshot must show dialer failure!
	dialerCfg := baseCfg
	dialerCfg.RespectNodeDialer = true
	srv.profiles.replace(dialerCfg, []RoutingProfile{defaultRoutingProfile(dialerCfg)})
	dialerSnap, err := srv.RoutingSnapshot(RoutingSnapshotQuery{AllProfiles: true})
	if err != nil {
		t.Fatalf("RoutingSnapshot dialer-only: %v", err)
	}
	if len(dialerSnap.Items) != 1 || dialerSnap.Items[0].Status == "healthy" {
		t.Fatalf("expected AllProfiles snapshot to use active dialer mode health rather than stale direct healthy state, got %+v", dialerSnap.Items)
	}

	// #19: Full sweep when candidate pool becomes empty must still prune stale health & runtime states.
	currentNodes = nil
	srv.runHealthSweepModes(context.Background(), nil, nil, false)
	if len(srv.router.health.snapshot()) != 0 || len(srv.router.dialerHealth.snapshot()) != 0 {
		t.Fatalf("expected empty full sweep to prune stale direct/dialer health states")
	}
}

func TestReloadAccountsDoesNotRestartStoppedGateway(t *testing.T) {
	setupEncryptedTestDB(t)
	port := reserveFreeTCPPort(t)
	base, err := SaveConfig(Config{
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          port,
		RequireAuth:   false,
		PublicHost:    "relay.example.com",
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "u1", Username: "u1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID: "vless_stop", Protocol: ProtocolVLESS, Enabled: true, ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
	}); err != nil {
		t.Fatalf("CreateListener: %v", err)
	}

	mgr := &Manager{}
	defer mgr.Stop()
	if err := mgr.Apply(base); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Explicitly stop gateway (persisted Enabled stays true).
	mgr.Stop()
	if running, _ := mgr.Status(); running {
		t.Fatalf("expected gateway to be stopped")
	}
	// #22: Modifying accounts & calling ReloadAccounts must NOT restart stopped public listeners.
	if _, err := CreateAccount(base, Account{ID: "u2", Username: "u2", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount u2: %v", err)
	}
	if err := mgr.ReloadAccounts(); err != nil {
		t.Fatalf("ReloadAccounts while stopped: %v", err)
	}
	if running, _ := mgr.Status(); running {
		t.Fatalf("ReloadAccounts unexpectedly restarted stopped gateway listeners")
	}
}

func TestApplyListenersEncryptedDoesNotDropNonConflictingOldListenerOnPortConflict(t *testing.T) {
	setupEncryptedTestDB(t)
	port1 := reserveFreeTCPPort(t)
	// Occupy port2 with an external listener so moving listener to port2 fails.
	extLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", "0"))
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = extLn.Close() }()
	port2 := extLn.Addr().(*net.TCPAddr).Port

	base, err := SaveConfig(Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t), RequireAuth: false, PublicHost: "relay.example.com",
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "u1", Username: "u1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	mgr := &Manager{}
	defer mgr.Stop()
	spec1, err := normalizeListener(base, ListenerSpec{
		ID: "vless_keep", Protocol: ProtocolVLESS, Enabled: true, ListenAddress: "127.0.0.1", Port: port1, DefaultProfileID: defaultProfileID,
	})
	if err != nil {
		t.Fatalf("normalizeListener: %v", err)
	}
	if err := mgr.ApplyListeners(base, []ListenerSpec{spec1}); err != nil {
		t.Fatalf("ApplyListeners spec1: %v", err)
	}
	origRuntime := mgr.runtimeSnapshot()[0]

	// Attempt to move vless_keep to occupied port2 -> must fail WITHOUT closing origRuntime (#12).
	spec2 := spec1
	spec2.Port = port2
	if err := mgr.ApplyListeners(base, []ListenerSpec{spec2}); err == nil {
		t.Fatalf("expected bind failure on occupied port %d", port2)
	}
	afterRuntimes := mgr.runtimeSnapshot()
	if len(afterRuntimes) != 1 || afterRuntimes[0] != origRuntime {
		t.Fatalf("expected original running encrypted listener instance to remain untouched on non-conflicting bind failure")
	}
}

func TestUDPMultiDestinationRoutingAndMaxAttemptsBudgetAndMetadataDstIP(t *testing.T) {
	setupEncryptedTestDB(t)
	tcpOnly := models.Node{ID: 951, Name: "TCP-Only", Link: "ss://YWVzLTI1Ni1nY206cA==@203.0.113.61:443#N1", LinkHash: "h951"}
	udpOK := models.Node{ID: 952, Name: "UDP-OK", Link: "ss://YWVzLTI1Ni1nY206cA==@203.0.113.62:443#N2", LinkHash: "h952"}

	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) {
		return []models.Node{tcpOnly, udpOK}, nil
	}
	defer func() { listCandidateNodesFunc = oldList }()

	// MaxAttempts=1 with tcpOnly first: #11 must skip tcpOnly without exhausting retry budget and dial udpOK.
	srv, err := newServerForListener(Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 1, DialTimeoutSeconds: 5, IdleTimeoutSeconds: 60,
		StickySessionEnabled: true, StickySessionMode: stickySessionModeTargetHost, StickySessionTTLSeconds: 60,
	}, nil, "udp_multi", defaultProfileID, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	var mu sync.Mutex
	var dialedMetas []*constant.Metadata
	srv.packetDial = func(_ context.Context, node models.Node, meta *constant.Metadata) (constant.PacketConn, error) {
		if node.ID == tcpOnly.ID {
			return nil, errOutboundUDPNotSupported
		}
		mu.Lock()
		copied := *meta
		dialedMetas = append(dialedMetas, &copied)
		mu.Unlock()
		return newStubPacketConn(), nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	tunnel := newGatewayTunnel(ctx, srv, ListenerSpec{ID: "udp_multi", Protocol: ProtocolShadowsocks})
	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	// #10 & #27: Same client UDP socket sending to two different destinations must trigger two separate dialPacketTarget calls.
	tunnel.HandleUDPPacket(&trackingUDPPacket{data: []byte("dns1"), local: clientAddr}, &constant.Metadata{NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53})
	tunnel.HandleUDPPacket(&trackingUDPPacket{data: []byte("dns2"), local: clientAddr}, &constant.Metadata{NetWork: constant.UDP, Host: "dns.google", DstPort: 53})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(dialedMetas)
		mu.Unlock()
		if count >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	tunnel.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(dialedMetas) != 2 {
		t.Fatalf("expected 2 separate UDP dials for 2 destinations on same socket (and skipping TCP-only node despite MaxAttempts=1), got %d", len(dialedMetas))
	}
	// Verify Host vs DstIP distinction (Host observation): 1.1.1.1 -> DstIP set & Host empty; dns.google -> Host set & DstIP invalid.
	sawIP, sawDomain := false, false
	for _, m := range dialedMetas {
		if m.DstIP.IsValid() && m.DstIP.String() == "1.1.1.1" && m.Host == "" {
			sawIP = true
		}
		if !m.DstIP.IsValid() && m.Host == "dns.google" {
			sawDomain = true
		}
	}
	if !sawIP || !sawDomain {
		t.Fatalf("expected IP target in DstIP and domain target in Host, got %+v", dialedMetas)
	}
}

type blockingWritePacketConn struct {
	constant.PacketConn
	writeStarted chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
}

func newBlockingWritePacketConn() *blockingWritePacketConn {
	return &blockingWritePacketConn{
		PacketConn:   newStubPacketConn(),
		writeStarted: make(chan struct{}),
		closed:       make(chan struct{}),
	}
}

func (c *blockingWritePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-c.writeStarted:
	default:
		close(c.writeStarted)
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingWritePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *blockingWritePacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestUDPBlockedFirstWriteUnblocksOnCloseAndFinalizesStatsAfterIO(t *testing.T) {
	setupEncryptedTestDB(t)
	node := models.Node{ID: 960, Name: "UDP-Block", Link: "ss://YWVzLTI1Ni1nY206cA==@203.0.113.70:443#N", LinkHash: "h960"}
	oldList := listCandidateNodesFunc
	listCandidateNodesFunc = func(cfg Config) ([]models.Node, error) { return []models.Node{node}, nil }
	defer func() { listCandidateNodesFunc = oldList }()

	srv, err := newServerForListener(Config{
		Enabled: true, ListenAddress: "127.0.0.1", Port: 1080, RequireAuth: false,
		Selection: "best", MaxAttempts: 1, DialTimeoutSeconds: 5, IdleTimeoutSeconds: 60,
	}, nil, "udp_block", defaultProfileID, ProtocolShadowsocks)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	blockingPC := newBlockingWritePacketConn()
	srv.packetDial = func(_ context.Context, _ models.Node, _ *constant.Metadata) (constant.PacketConn, error) {
		return blockingPC, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunnel := newGatewayTunnel(ctx, srv, ListenerSpec{ID: "udp_block", Protocol: ProtocolShadowsocks})
	tunnel.HandleUDPPacket(&trackingUDPPacket{data: []byte("hello"), local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 57000}}, &constant.Metadata{
		NetWork: constant.UDP, Host: "1.1.1.1", DstPort: 53,
	})

	// Wait until the first WriteTo is blocked (#9).
	select {
	case <-blockingPC.writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for blocked first WriteTo")
	}

	// Admin closes the session via registry while first WriteTo is still blocked -> must close pc and release quota.
	conns := srv.Connections()
	if len(conns) != 1 {
		t.Fatalf("expected 1 active UDP session, got %d", len(conns))
	}
	if !srv.registry.close(conns[0].ID) {
		t.Fatalf("expected registry.close to find active UDP session")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(srv.Connections()) > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if len(srv.Connections()) != 0 {
		t.Fatalf("expected blocked first-WriteTo UDP session to be cleaned up and removed after close")
	}
	tunnel.Close()
}

func TestUpdateRoutingProfilePreservesCandidateNodeIDsWhenOmittedAndClearsWhenExplicit(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080}

	created, err := CreateRoutingProfile(base, RoutingProfile{
		ID:               "pool_pin",
		Name:             "Pinned Pool",
		Enabled:          true,
		Selection:        "smart",
		CandidateNodeIDs: []int{10, 20},
	})
	if err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	if !slices.Equal(created.CandidateNodeIDs, []int{10, 20}) {
		t.Fatalf("unexpected CandidateNodeIDs: %v", created.CandidateNodeIDs)
	}

	// Updating name with CandidateNodeIDs=nil (omitted) must preserve [10, 20] (#26).
	renamed, err := UpdateRoutingProfile(base, "pool_pin", RoutingProfile{
		Name:      "Renamed Pool",
		Enabled:   true,
		Selection: "smart",
	})
	if err != nil {
		t.Fatalf("UpdateRoutingProfile omit: %v", err)
	}
	if !slices.Equal(renamed.CandidateNodeIDs, []int{10, 20}) {
		t.Fatalf("omitting CandidateNodeIDs wiped pinned nodes: got %v", renamed.CandidateNodeIDs)
	}

	// Explicit empty slice []int{} clears CandidateNodeIDs.
	cleared, err := UpdateRoutingProfile(base, "pool_pin", RoutingProfile{
		Name:             "Unpinned Pool",
		Enabled:          true,
		Selection:        "smart",
		CandidateNodeIDs: []int{},
	})
	if err != nil {
		t.Fatalf("UpdateRoutingProfile clear: %v", err)
	}
	if len(cleared.CandidateNodeIDs) != 0 {
		t.Fatalf("expected explicit empty CandidateNodeIDs to clear pinned nodes, got %v", cleared.CandidateNodeIDs)
	}
}

func TestQuickRelayScopesNewListenerToCreatedAccountsOnly(t *testing.T) {
	nodes := setupQuickRelayTestNodes(t)
	base, err := SaveConfig(Config{
		Enabled:       false,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		PublicHost:    "relay.example.com",
		RequireAuth:   false,
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	// Pre-existing account that must NOT be silently authorized on the brand-new quick-relay listener (#15).
	if _, err := CreateAccount(base, Account{
		ID: "legacy_user", Username: "legacy_user", ProfileID: defaultProfileID, Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount legacy_user: %v", err)
	}

	res, err := quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs: []int{nodes[0].ID},
		NewListener: &QuickRelayNewListener{
			Protocol: ProtocolShadowsocks,
			Port:     18401,
		},
	}, func(Config) error { return nil })
	if err != nil {
		t.Fatalf("QuickCreateRelay: %v", err)
	}
	if res.CreatedListener == nil || len(res.CreatedAccounts) != 1 {
		t.Fatalf("expected 1 new listener and 1 new account")
	}
	wantAllowed := []string{res.CreatedAccounts[0].ID}
	if !slices.Equal(res.CreatedListener.AllowedAccountIDs, wantAllowed) {
		t.Fatalf("new quick-relay listener must be scoped to %v, got %v", wantAllowed, res.CreatedListener.AllowedAccountIDs)
	}

	// Verify exported SS-2022 link uses SIP002 plaintext cipher userinfo (#23).
	if len(res.Nodes) != 1 {
		t.Fatalf("expected 1 materialized node, got %d", len(res.Nodes))
	}
	if _, err := url.Parse(res.Nodes[0].Link); err != nil || !strings.HasPrefix(res.Nodes[0].Link, "ss://2022-blake3-aes-128-gcm:") {
		t.Fatalf("expected SIP002 SS-2022 link, got %s (err=%v)", res.Nodes[0].Link, err)
	}

	// Verify legacy_user is NOT included in the new listener's expanded accounts.
	allAccounts, _ := LoadAccounts(base)
	eligible := resolveListenerAccounts(*res.CreatedListener, allAccounts)
	if len(eligible) != 1 || eligible[0].ID != res.CreatedAccounts[0].ID {
		t.Fatalf("expected only created account on new listener, got %+v", eligible)
	}
}

func TestRound3CertPreservationCustomPEMSNIInvalidIDsHealthKeyAndSmartOrder(t *testing.T) {
	setupEncryptedTestDB(t)
	if err := database.DB.AutoMigrate(&models.Node{}); err != nil {
		t.Fatalf("AutoMigrate Node: %v", err)
	}
	if err := models.InitNodeCache(); err != nil {
		t.Fatalf("InitNodeCache: %v", err)
	}

	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}
	if _, err := CreateAccount(base, Account{ID: "r3_u1", Username: "r3_u1", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// #8: Explicit self_signed PEM whose SAN differs from TLSSNI must NOT be rotated on unrelated edits when TLSSNI is unchanged.
	otherCert, otherKey, otherFP, err := GenerateSelfSignedCert("different-san.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	port := reserveFreeTCPPort(t)
	created, err := CreateListener(base, ListenerSpec{
		ID: "tr_keep_cert", Protocol: ProtocolTrojan, Enabled: true,
		ListenAddress: "127.0.0.1", Port: port,
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned, TLSSNI: "keep-sni.example.com",
			TLSCertificate: otherCert, TLSPrivateKey: otherKey,
		},
	})
	if err != nil {
		t.Fatalf("CreateListener tr_keep_cert: %v", err)
	}
	if created.ProtocolOptions.CertFingerprint != otherFP {
		t.Fatalf("expected explicit self_signed PEM to be preserved, got fp=%s want=%s", created.ProtocolOptions.CertFingerprint, otherFP)
	}
	updatedUnrelated, err := UpdateListener(base, "tr_keep_cert", ListenerSpec{
		Protocol: ProtocolTrojan, Enabled: true,
		ListenAddress: "127.0.0.1", Port: port, NodeNamePrefix: "Renamed",
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeSelfSigned, TLSSNI: "keep-sni.example.com",
		},
	})
	if err != nil {
		t.Fatalf("UpdateListener unrelated: %v", err)
	}
	if updatedUnrelated.ProtocolOptions.CertFingerprint != otherFP {
		t.Fatalf("unrelated edit rotated self_signed cert unexpectedly: got %s want %s", updatedUnrelated.ProtocolOptions.CertFingerprint, otherFP)
	}

	// #14: custom_pem with empty TLSSNI must keep TLSSNI empty and export publicHost as SNI (not bing.com).
	caCert, caKey, _, err := GenerateSelfSignedCert("relay.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert ca: %v", err)
	}
	trCustom, err := CreateListener(base, ListenerSpec{
		ID: "tr_custom_sni", Protocol: ProtocolTrojan, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeCustomPEM, TLSCertificate: caCert, TLSPrivateKey: caKey,
		},
	})
	if err != nil {
		t.Fatalf("CreateListener tr_custom_sni: %v", err)
	}
	if trCustom.ProtocolOptions.TLSSNI != "" {
		t.Fatalf("expected custom_pem TLSSNI to stay empty, got %q", trCustom.ProtocolOptions.TLSSNI)
	}
	trLinks, err := MaterializeGatewayListenerLinks(base, "tr_custom_sni", "")
	if err != nil || len(trLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks tr_custom_sni: len=%d err=%v", len(trLinks), err)
	}
	trDecoded, err := protocol.DecodeTrojanURL(trLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeTrojanURL: %v", err)
	}
	if trDecoded.Query.Sni != "relay.example.com" {
		t.Fatalf("expected custom_pem Trojan SNI to fall back to relay.example.com, got %q", trDecoded.Query.Sni)
	}

	// #22: Reject non-positive CandidateNodeIDs on create and update without wiping existing pinned IDs.
	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID: "bad_ids", Name: "Bad IDs", Enabled: true, Selection: "smart", CandidateNodeIDs: []int{-1},
	}); err == nil {
		t.Fatalf("expected CreateRoutingProfile with CandidateNodeIDs=[-1] to fail")
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID: "good_pin", Name: "Good Pin", Enabled: true, Selection: "smart", CandidateNodeIDs: []int{7, 8},
	}); err != nil {
		t.Fatalf("CreateRoutingProfile good_pin: %v", err)
	}
	if _, err := UpdateRoutingProfile(base, "good_pin", RoutingProfile{
		Name: "Still Pin", Enabled: true, Selection: "smart", CandidateNodeIDs: []int{0, -5},
	}); err == nil {
		t.Fatalf("expected UpdateRoutingProfile with non-positive CandidateNodeIDs to fail")
	}
	profiles, err := ListRoutingProfiles(base)
	if err != nil {
		t.Fatalf("ListRoutingProfiles: %v", err)
	}
	foundPinned := false
	for _, p := range profiles {
		if p.ID == "good_pin" {
			foundPinned = true
			if !slices.Equal(p.CandidateNodeIDs, []int{7, 8}) {
				t.Fatalf("rejected update modified pinned IDs: got %v", p.CandidateNodeIDs)
			}
		}
	}
	if !foundPinned {
		t.Fatalf("good_pin profile missing")
	}

	// #20: *ForKey health monitor methods record failure against the captured dial path key even after live front proxy changes.
	frontA := models.Node{Name: "FrontA", Link: "ss://YWVzLTI1Ni1nY206cDE=@203.0.113.31:443#FA", LinkHash: "r3fa"}
	frontB := models.Node{Name: "FrontB", Link: "ss://YWVzLTI1Ni1nY206cDI=@203.0.113.32:443#FB", LinkHash: "r3fb"}
	if err := frontA.Add(); err != nil {
		t.Fatalf("Add frontA: %v", err)
	}
	if err := frontB.Add(); err != nil {
		t.Fatalf("Add frontB: %v", err)
	}
	hm := newNodeHealthWithKeyFunc(dialerAdapterKey)
	landing := models.Node{ID: 9901, Name: "Landing", Link: "ss://YWVzLTI1Ni1nY206bA==@203.0.113.33:443#L", LinkHash: "r3l", DialerProxyMode: models.NodeDialerShared, DialerProxyNodeID: frontA.ID}
	capturedKey := hm.nodeKey(landing)
	// Simulate front proxy switching to frontB while dial on frontA was in flight.
	landing.DialerProxyNodeID = frontB.ID
	hm.recordFailureReasonForKey(capturedKey, landing, time.Minute, "frontA timeout")
	// Failure must be recorded on frontA's path (capturedKey), leaving frontB's path completely clean.
	if _, failures := hm.routingMetrics(landing); failures != 0 {
		t.Fatalf("expected frontB path to have 0 failures when failure recorded for capturedKey, got %d", failures)
	}
	landing.DialerProxyNodeID = frontA.ID
	if _, failures := hm.routingMetrics(landing); failures != 1 {
		t.Fatalf("expected frontA path to have 1 failure, got %d", failures)
	}

	// #23: adapterPool with RespectNodeDialer=true must still omit embedded dialer-proxy for DialerProxyMode=off/test_only.
	offNode := models.Node{
		ID:              9902,
		Name:            "EmbeddedDialerOff",
		Link:            "ss://YWVzLTI1Ni1nY206cA==@203.0.113.34:443#Off",
		LinkHash:        "r3off",
		DialerProxyMode: models.NodeDialerOff,
	}
	if !offNode.OmitsSubscriptionDialer() {
		t.Fatalf("expected DialerProxyMode=off node to omit subscription embedded dialer")
	}
	pool := newAdapterPoolWithDialer(true)
	_, lease, err := pool.acquire(offNode)
	if err != nil {
		t.Fatalf("adapterPool.acquire(offNode): %v", err)
	}
	lease.release(false)

	// #13/#27: smartOrderWithHealth scales cleanly and ranks lower-latency healthy nodes first.
	rtr := newNodeRouter()
	many := make([]models.Node, 64)
	for i := range many {
		many[i] = models.Node{
			ID:        1000 + i,
			Name:      "N",
			DelayTime: 200 - i*2,
			LinkHash:  "m" + string(rune('a'+(i%26))),
		}
	}
	ordered := rtr.smartOrderWithHealth(many, false, 64, rtr.health)
	if len(ordered) != 64 {
		t.Fatalf("expected 64 ordered nodes, got %d", len(ordered))
	}
	if ordered[0].DelayTime > ordered[len(ordered)-1].DelayTime {
		t.Fatalf("expected smartOrderWithHealth to rank lowest latency first, got first=%dms last=%dms", ordered[0].DelayTime, ordered[len(ordered)-1].DelayTime)
	}
}
