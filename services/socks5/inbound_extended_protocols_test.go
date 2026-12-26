package socks5

import (
	"net/url"
	"strings"
	"testing"

	"sublink/node/protocol"
)

func TestExtendedInboundProtocolsLifecycleAndLinkMaterialization(t *testing.T) {
	setupEncryptedTestDB(t)
	base, err := SaveConfig(Config{
		Enabled:       true,
		ListenAddress: "127.0.0.1",
		Port:          reserveFreeTCPPort(t),
		RequireAuth:   false,
		PublicHost:    "relay.example.com",
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{
		ID: "jp", Name: "日本出口", Enabled: true, Selection: "smart",
	}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	acc, err := CreateAccount(base, Account{
		ID: "u_ext", Username: "u_ext", DisplayName: "日本专线", ProfileID: "jp", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	_ = acc

	specs := []ListenerSpec{
		{
			ID: "vless_ws_1", Protocol: ProtocolVLESSWS, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
			ProtocolOptions: ListenerProtocolOptions{Transport: "ws", WSPath: "/custom-ws", WSHost: "cdn.example.com", TLSSNI: "ws.example.com"},
		},
		{
			ID: "vless_tls_tcp_1", Protocol: ProtocolVLESSWS, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
			ProtocolOptions: ListenerProtocolOptions{Transport: "tcp", TLSSNI: "tls.example.com", VLESSFlow: defaultVLESSFlow},
		},
		{
			ID: "trojan_1", Protocol: ProtocolTrojan, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
			ProtocolOptions: ListenerProtocolOptions{Transport: "ws", WSPath: "/tr-ws", TLSSNI: "tr.example.com"},
		},
		{
			ID: "vmess_1", Protocol: ProtocolVMess, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
			ProtocolOptions: ListenerProtocolOptions{Transport: "ws", WSPath: "/vm-ws", TLSMode: tlsModeNone},
		},
		{
			ID: "tuic_1", Protocol: ProtocolTUIC, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeUDPPort(t),
			ProtocolOptions: ListenerProtocolOptions{TLSSNI: "tuic.example.com", CongestionControl: "bbr", UDPRelayMode: "native", ALPN: []string{"h3"}},
		},
		{
			ID: "anytls_1", Protocol: ProtocolAnyTLS, Enabled: true,
			ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
			ProtocolOptions: ListenerProtocolOptions{TLSSNI: "any.example.com"},
		},
	}

	for _, spec := range specs {
		if _, err := CreateListener(base, spec); err != nil {
			t.Fatalf("CreateListener %s: %v", spec.ID, err)
		}
	}

	// Start all 5 new mihomo encrypted listeners live on loopback ports and verify running state + UDP metadata.
	mgr := &Manager{}
	defer mgr.Stop()
	loadedListeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	encryptedOnly := make([]ListenerSpec, 0, len(specs))
	for _, spec := range loadedListeners {
		if IsMihomoInboundProtocol(spec.Protocol) {
			encryptedOnly = append(encryptedOnly, spec)
		}
	}
	if err := mgr.ApplyListeners(base, encryptedOnly); err != nil {
		t.Fatalf("ApplyListeners for all 5 new protocols failed: %v", err)
	}

	statuses := mgr.ListenerStatuses()
	statusByID := make(map[string]ListenerStatus, len(statuses))
	for _, st := range statuses {
		statusByID[st.ID] = st
	}
	wantUDPMode := map[string]string{
		"vless_ws_1":      UDPModeTunnel,
		"vless_tls_tcp_1": UDPModeTunnel,
		"trojan_1":        UDPModeTunnel,
		"vmess_1":         UDPModeTunnel,
		"tuic_1":          UDPModeNative,
		"anytls_1":        UDPModeTunnel,
	}
	for id, wantMode := range wantUDPMode {
		st, ok := statusByID[id]
		if !ok || !st.Running {
			t.Fatalf("listener %s not running: %+v", id, st)
		}
		if !st.SupportsUDP || st.UDPMode != wantMode {
			t.Fatalf("listener %s UDP capability = (%v, %q), want (true, %q)", id, st.SupportsUDP, st.UDPMode, wantMode)
		}
	}

	// Verify each listener materializes a valid, round-trip-decodable URI.
	nodes, err := MaterializeSubscriptionNodes(base, nil, nil, "{{account}} · {{protocol}}")
	if err != nil {
		t.Fatalf("MaterializeSubscriptionNodes: %v", err)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected 6 materialized nodes, got %d", len(nodes))
	}
	byListener := make(map[string]MaterializedNode, len(nodes))
	for _, n := range nodes {
		byListener[n.ListenerID] = n
	}

	// VLESS WS+TLS
	vlessDecoded, err := protocol.DecodeVLESSURL(byListener["vless_ws_1"].Link)
	if err != nil {
		t.Fatalf("DecodeVLESSURL vless_ws_1: %v (%s)", err, byListener["vless_ws_1"].Link)
	}
	if vlessDecoded.Query.Type != "ws" || vlessDecoded.Query.Security != "tls" || vlessDecoded.Query.Path != "/custom-ws" || vlessDecoded.Query.Host != "cdn.example.com" {
		t.Fatalf("unexpected VLESS WS+TLS decoded query: %+v", vlessDecoded.Query)
	}

	// VLESS TCP+TLS (with xtls-rprx-vision flow)
	vlessTCPDecoded, err := protocol.DecodeVLESSURL(byListener["vless_tls_tcp_1"].Link)
	if err != nil {
		t.Fatalf("DecodeVLESSURL vless_tls_tcp_1: %v (%s)", err, byListener["vless_tls_tcp_1"].Link)
	}
	if vlessTCPDecoded.Query.Type != "tcp" || vlessTCPDecoded.Query.Security != "tls" || vlessTCPDecoded.Query.Flow != defaultVLESSFlow || vlessTCPDecoded.Query.Path != "" || vlessTCPDecoded.Query.Sni != "tls.example.com" {
		t.Fatalf("unexpected VLESS TCP+TLS decoded query: %+v", vlessTCPDecoded.Query)
	}

	// Trojan WS+TLS
	trojanDecoded, err := protocol.DecodeTrojanURL(byListener["trojan_1"].Link)
	if err != nil {
		t.Fatalf("DecodeTrojanURL trojan_1: %v (%s)", err, byListener["trojan_1"].Link)
	}
	if trojanDecoded.Query.Type != "ws" || trojanDecoded.Query.Path != "/tr-ws" || trojanDecoded.Query.Sni != "tr.example.com" {
		t.Fatalf("unexpected Trojan decoded query: %+v", trojanDecoded.Query)
	}

	// VMess WS (AEAD no outer TLS)
	vmessDecoded, err := protocol.DecodeVMESSURL(byListener["vmess_1"].Link)
	if err != nil {
		t.Fatalf("DecodeVMESSURL vmess_1: %v (%s)", err, byListener["vmess_1"].Link)
	}
	if vmessDecoded.Net != "ws" || vmessDecoded.Path != "/vm-ws" || vmessDecoded.Tls != "" {
		t.Fatalf("unexpected VMess decoded fields: %+v", vmessDecoded)
	}

	// TUIC v5
	tuicDecoded, err := protocol.DecodeTuicURL(byListener["tuic_1"].Link)
	if err != nil {
		t.Fatalf("DecodeTuicURL tuic_1: %v (%s)", err, byListener["tuic_1"].Link)
	}
	if tuicDecoded.Version != 5 || tuicDecoded.Congestion_control != "bbr" || tuicDecoded.Sni != "tuic.example.com" || tuicDecoded.Udp_relay_mode != "native" {
		t.Fatalf("unexpected TUIC decoded fields: %+v", tuicDecoded)
	}

	// AnyTLS
	anyDecoded, err := protocol.DecodeAnyTLSURL(byListener["anytls_1"].Link)
	if err != nil {
		t.Fatalf("DecodeAnyTLSURL anytls_1: %v (%s)", err, byListener["anytls_1"].Link)
	}
	if anyDecoded.SNI != "any.example.com" || !anyDecoded.UDP || !anyDecoded.SkipCertVerify || anyDecoded.Fingerprint == "" {
		t.Fatalf("unexpected AnyTLS decoded fields: %+v", anyDecoded)
	}
}

func TestTUICUUIDIdentityResolutionAndUDPMetadataRegistry(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}
	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "tuic_pool", Name: "TUIC Pool", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile: %v", err)
	}
	if _, err := CreateAccount(base, Account{ID: "tuic_acc", Username: "tuic_user", DisplayName: "TUIC用户", ProfileID: "tuic_pool", Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	accounts, err := LoadAccounts(base)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("LoadAccounts: len=%d err=%v", len(accounts), err)
	}

	srv, err := newServerForListener(base, nil, "tuic_srv", defaultProfileID, ProtocolTUIC)
	if err != nil {
		t.Fatalf("newServerForListener: %v", err)
	}
	defer srv.Close()

	tunnel := newGatewayTunnel(t.Context(), srv, ListenerSpec{ID: "tuic_srv", Protocol: ProtocolTUIC})
	// TUIC v5 sets metadata.InUser to the authenticated account UUID (upper/lower case insensitive).
	identity, err := tunnel.resolveIdentity(strings.ToUpper(accounts[0].UUID))
	if err != nil {
		t.Fatalf("resolveIdentity by UUID failed: %v", err)
	}
	if identity.ProfileID != "tuic_pool" || identity.AccountKey != "id:tuic_acc" || identity.Account != "TUIC用户" {
		t.Fatalf("unexpected TUIC identity resolved by UUID: %+v", identity)
	}

	// Verify ListInboundProtocols reports all 11 protocols with accurate UDP capability metadata.
	protos := ListInboundProtocols()
	byName := make(map[string]InboundProtocolMeta, len(protos))
	for _, p := range protos {
		byName[p.Name] = p
	}
	expected := map[string]struct {
		supportsUDP bool
		udpMode     string
	}{
		ProtocolVLESS:       {true, UDPModeTunnel},
		ProtocolVLESSWS:     {true, UDPModeTunnel},
		ProtocolShadowsocks: {true, UDPModeNative},
		ProtocolHysteria2:   {true, UDPModeNative},
		ProtocolTrojan:      {true, UDPModeTunnel},
		ProtocolVMess:       {true, UDPModeTunnel},
		ProtocolTUIC:        {true, UDPModeNative},
		ProtocolAnyTLS:      {true, UDPModeTunnel},
		ProtocolMixed:       {false, UDPModeNone},
		ProtocolSOCKS5:      {false, UDPModeNone},
		ProtocolHTTP:        {false, UDPModeNone},
	}
	for name, want := range expected {
		meta, ok := byName[name]
		if !ok {
			t.Fatalf("protocol %q missing from ListInboundProtocols()", name)
		}
		if meta.SupportsUDP != want.supportsUDP || meta.UDPMode != want.udpMode {
			t.Fatalf("protocol %q UDP metadata = (%v, %q), want (%v, %q)", name, meta.SupportsUDP, meta.UDPMode, want.supportsUDP, want.udpMode)
		}
	}

	// Shadowsocks with udpEnabled=false must report SupportsUDP=false, UDPMode=none.
	udpOff := false
	ssNoUDP := ListenerSpec{Protocol: ProtocolShadowsocks, ProtocolOptions: ListenerProtocolOptions{UDPEnabled: &udpOff}}
	if ok, mode := listenerUDPCapability(ssNoUDP); ok || mode != UDPModeNone {
		t.Fatalf("shadowsocks with udpEnabled=false reported (%v, %q), want (false, none)", ok, mode)
	}
}

func TestQuickRelayWithNewProtocols(t *testing.T) {
	nodes := setupQuickRelayTestNodes(t)
	if _, err := SaveConfig(Config{
		Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com", RequireAuth: false,
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	cases := []struct {
		proto      string
		port       int
		wantScheme string
		wantDocker string
	}{
		{ProtocolVLESSWS, 12053, "vless://", "/tcp"},
		{ProtocolTrojan, 12443, "trojan://", "/tcp"},
		{ProtocolVMess, 13443, "vmess://", "/tcp"},
		{ProtocolTUIC, 19443, "tuic://", "/udp"},
		{ProtocolAnyTLS, 17443, "anytls://", "/tcp"},
	}

	for _, tc := range cases {
		res, err := quickCreateRelayWithApply(QuickRelayRequest{
			NodeIDs: []int{nodes[0].ID},
			NewListener: &QuickRelayNewListener{
				Protocol: tc.proto,
				Port:     tc.port,
			},
		}, func(Config) error { return nil })
		if err != nil {
			t.Fatalf("QuickCreateRelay(%s) failed: %v", tc.proto, err)
		}
		if len(res.Nodes) != 1 || !strings.HasPrefix(res.Nodes[0].Link, tc.wantScheme) {
			t.Fatalf("QuickCreateRelay(%s) unexpected node link: %+v", tc.proto, res.Nodes)
		}
		if _, err := url.Parse(res.Nodes[0].Link); err != nil {
			t.Fatalf("QuickCreateRelay(%s) produced unparseable URL %q: %v", tc.proto, res.Nodes[0].Link, err)
		}
		if !strings.Contains(res.ComposeSnippet, tc.wantDocker) {
			t.Fatalf("QuickCreateRelay(%s) expected %s in ComposeSnippet, got %q", tc.proto, tc.wantDocker, res.ComposeSnippet)
		}
	}
}

func TestVMessDisablesSelfSignedAndTUICLocksAllowInsecureAndStrictIdentityNamespaces(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "relay.example.com"}

	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "pool_a", Name: "Pool A", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile pool_a: %v", err)
	}
	if _, err := CreateRoutingProfile(base, RoutingProfile{ID: "pool_b", Name: "Pool B", Enabled: true, Selection: "best"}); err != nil {
		t.Fatalf("CreateRoutingProfile pool_b: %v", err)
	}

	// #24: VMess must reject self_signed TLS mode.
	if _, err := CreateListener(base, ListenerSpec{
		ID: "vmess_bad", Protocol: ProtocolVMess, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{TLSMode: tlsModeSelfSigned},
	}); err == nil {
		t.Fatalf("expected VMess with self_signed TLS to be rejected")
	}

	// #16 & #24: VMess with tlsMode=none clears stale TLSSNI and exports publicHost as WS Host (never bing.com).
	vmNone, err := CreateListener(base, ListenerSpec{
		ID: "vmess_none", Protocol: ProtocolVMess, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{TLSMode: tlsModeNone, TLSSNI: "bing.com", Transport: "ws"},
	})
	if err != nil {
		t.Fatalf("CreateListener vmess_none: %v", err)
	}
	if vmNone.ProtocolOptions.TLSSNI != "" {
		t.Fatalf("expected tlsMode=none to clear TLSSNI, got %q", vmNone.ProtocolOptions.TLSSNI)
	}

	// #14: VMess with custom_pem and empty TLSSNI must keep TLSSNI empty and export publicHost as SNI (not bing.com).
	certPEM, keyPEM, _, err := GenerateSelfSignedCert("relay.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	vmCustom, err := CreateListener(base, ListenerSpec{
		ID: "vmess_pem", Protocol: ProtocolVMess, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode: tlsModeCustomPEM, TLSCertificate: certPEM, TLSPrivateKey: keyPEM, Transport: "ws",
		},
	})
	if err != nil {
		t.Fatalf("CreateListener vmess_pem: %v", err)
	}
	if vmCustom.ProtocolOptions.TLSSNI != "" {
		t.Fatalf("expected custom_pem with blank SNI to stay blank, got %q", vmCustom.ProtocolOptions.TLSSNI)
	}

	// #15: TUIC self_signed must lock allowInsecure=true even when caller passes false.
	falseVal := false
	tuicSpec, err := CreateListener(base, ListenerSpec{
		ID: "tuic_lock", Protocol: ProtocolTUIC, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeUDPPort(t),
		ProtocolOptions: ListenerProtocolOptions{TLSMode: tlsModeSelfSigned, AllowInsecure: &falseVal},
	})
	if err != nil {
		t.Fatalf("CreateListener tuic_lock: %v", err)
	}
	if tuicSpec.ProtocolOptions.AllowInsecure == nil || !*tuicSpec.ProtocolOptions.AllowInsecure {
		t.Fatalf("expected TUIC self_signed to force allowInsecure=true, got %+v", tuicSpec.ProtocolOptions.AllowInsecure)
	}

	// #25 & #26: Account B whose Username equals Account A's UUID must never hijack TUIC UUID resolution or non-TUIC ID resolution.
	if _, err := CreateAccount(base, Account{
		ID: "acc_a", Username: "user_a", DisplayName: "User A", ProfileID: "pool_a", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount acc_a: %v", err)
	}
	loadedAccs, err := LoadAccounts(base)
	if err != nil || len(loadedAccs) != 1 {
		t.Fatalf("LoadAccounts: len=%d err=%v", len(loadedAccs), err)
	}
	accA := loadedAccs[0]
	if _, err := CreateAccount(base, Account{
		ID: "acc_b", Username: accA.UUID, DisplayName: "Hijack B", ProfileID: "pool_b", Enabled: false,
	}); err != nil {
		t.Fatalf("CreateAccount acc_b: %v", err)
	}

	// Verify exported links for vmess_none, vmess_pem, and tuic_lock.
	vmNoneLinks, err := MaterializeGatewayListenerLinks(base, "vmess_none", "")
	if err != nil || len(vmNoneLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks vmess_none: len=%d err=%v", len(vmNoneLinks), err)
	}
	vmNoneDecoded, err := protocol.DecodeVMESSURL(vmNoneLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeVMESSURL vmess_none: %v", err)
	}
	if vmNoneDecoded.Host != "relay.example.com" || vmNoneDecoded.Tls != "" {
		t.Fatalf("expected vmess_none Host=relay.example.com & Tls='', got %+v", vmNoneDecoded)
	}

	vmPemLinks, err := MaterializeGatewayListenerLinks(base, "vmess_pem", "")
	if err != nil || len(vmPemLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks vmess_pem: len=%d err=%v", len(vmPemLinks), err)
	}
	vmPemDecoded, err := protocol.DecodeVMESSURL(vmPemLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeVMESSURL vmess_pem: %v", err)
	}
	if vmPemDecoded.Sni != "relay.example.com" || vmPemDecoded.Tls != "tls" {
		t.Fatalf("expected vmess_pem Sni=relay.example.com & Tls=tls, got %+v", vmPemDecoded)
	}

	tuicLinks, err := MaterializeGatewayListenerLinks(base, "tuic_lock", "")
	if err != nil || len(tuicLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks tuic_lock: len=%d err=%v", len(tuicLinks), err)
	}
	tuicDecoded, err := protocol.DecodeTuicURL(tuicLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeTuicURL tuic_lock: %v", err)
	}
	if tuicDecoded.Insecure != 1 {
		t.Fatalf("expected TUIC self_signed exported link to have allow_insecure=1, got %+v (%s)", tuicDecoded, tuicLinks[0].Link)
	}

	// Verify strict protocol-scoped identity resolution in gatewayTunnel.
	srv, err := newServerForListener(base, nil, "tuic_lock", defaultProfileID, ProtocolTUIC)
	if err != nil {
		t.Fatalf("newServerForListener tuic: %v", err)
	}
	defer srv.Close()

	tuicTunnel := newGatewayTunnel(t.Context(), srv, ListenerSpec{ID: "tuic_lock", Protocol: ProtocolTUIC})
	idTUIC, err := tuicTunnel.resolveIdentity(accA.UUID)
	if err != nil {
		t.Fatalf("TUIC resolveIdentity(accA.UUID) failed (hijacked by acc_b?): %v", err)
	}
	if idTUIC.AccountKey != "id:acc_a" || idTUIC.ProfileID != "pool_a" {
		t.Fatalf("expected TUIC identity to resolve strictly to acc_a/pool_a, got %+v", idTUIC)
	}
	if _, err := tuicTunnel.resolveIdentity("acc_a"); err == nil {
		t.Fatalf("expected TUIC resolveIdentity to reject non-UUID account ID")
	}

	trojanTunnel := newGatewayTunnel(t.Context(), srv, ListenerSpec{ID: "tr_1", Protocol: ProtocolTrojan})
	idTrojan, err := trojanTunnel.resolveIdentity("acc_a")
	if err != nil || idTrojan.AccountKey != "id:acc_a" {
		t.Fatalf("expected Trojan resolveIdentity(acc_a) to match by ID, got %+v err=%v", idTrojan, err)
	}
	if _, err := trojanTunnel.resolveIdentity(accA.UUID); err == nil {
		t.Fatalf("expected Trojan resolveIdentity to reject UUID/username fallback")
	}
}

func TestWebSocketEarlyDataNormalizationAndExport(t *testing.T) {
	setupEncryptedTestDB(t)
	base := Config{Enabled: false, ListenAddress: "127.0.0.1", Port: 1080, PublicHost: "cf.example.com"}
	if _, err := CreateAccount(base, Account{
		ID: "ws_u1", Username: "ws_u1", DisplayName: "CF节点", ProfileID: defaultProfileID, Enabled: true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// 1. Explicit wsMaxEarlyData=2048 on VLESS WS+TLS exports ed=2048 & eh=Sec-WebSocket-Protocol while keeping server wsPath clean.
	vlessSpec, err := CreateListener(base, ListenerSpec{
		ID: "vless_cf", Protocol: ProtocolVLESSWS, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t), PublicPort: 2053,
		ProtocolOptions: ListenerProtocolOptions{
			Transport:      "ws",
			WSPath:         "/v1",
			WSHost:         "arm1.example.com",
			TLSSNI:         "arm1.example.com",
			WSMaxEarlyData: 2048,
		},
	})
	if err != nil {
		t.Fatalf("CreateListener vless_cf: %v", err)
	}
	if vlessSpec.ProtocolOptions.WSPath != "/v1" || vlessSpec.ProtocolOptions.WSMaxEarlyData != 2048 || vlessSpec.ProtocolOptions.WSEarlyDataHeader != defaultWSEarlyDataHeader {
		t.Fatalf("unexpected normalized VLESS WS early-data opts: %+v", vlessSpec.ProtocolOptions)
	}
	vlessLinks, err := MaterializeGatewayListenerLinks(base, "vless_cf", "")
	if err != nil || len(vlessLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks vless_cf: len=%d err=%v", len(vlessLinks), err)
	}
	decodedVLESS, err := protocol.DecodeVLESSURL(vlessLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeVLESSURL: %v (%s)", err, vlessLinks[0].Link)
	}
	if decodedVLESS.Query.Path != "/v1" || decodedVLESS.Query.MaxEarlyData != 2048 || decodedVLESS.Query.EarlyDataHeader != defaultWSEarlyDataHeader {
		t.Fatalf("unexpected exported VLESS WS early-data query: %+v (%s)", decodedVLESS.Query, vlessLinks[0].Link)
	}

	// 2. Pasting /tr?ed=2048 into Trojan WSPath auto-splits clean path + WSMaxEarlyData=2048.
	trojanSpec, err := CreateListener(base, ListenerSpec{
		ID: "trojan_cf", Protocol: ProtocolTrojan, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			Transport: "ws",
			WSPath:    "/tr?ed=2048",
			TLSSNI:    "tr.example.com",
		},
	})
	if err != nil {
		t.Fatalf("CreateListener trojan_cf: %v", err)
	}
	if trojanSpec.ProtocolOptions.WSPath != "/tr" || trojanSpec.ProtocolOptions.WSMaxEarlyData != 2048 {
		t.Fatalf("expected /tr?ed=2048 to normalize to path=/tr & maxEarlyData=2048, got %+v", trojanSpec.ProtocolOptions)
	}
	trojanLinks, err := MaterializeGatewayListenerLinks(base, "trojan_cf", "")
	if err != nil || len(trojanLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks trojan_cf: len=%d err=%v", len(trojanLinks), err)
	}
	decodedTrojan, err := protocol.DecodeTrojanURL(trojanLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeTrojanURL: %v", err)
	}
	if decodedTrojan.Query.Path != "/tr" || decodedTrojan.Query.MaxEarlyData != 2048 || decodedTrojan.Query.EarlyDataHeader != defaultWSEarlyDataHeader {
		t.Fatalf("unexpected exported Trojan WS early-data query: %+v", decodedTrojan.Query)
	}

	// 3. VMess WS with WSMaxEarlyData=2048 keeps server wsPath clean and exports /vm?ed=2048 in VMess JSON.
	vmessSpec, err := CreateListener(base, ListenerSpec{
		ID: "vmess_cf", Protocol: ProtocolVMess, Enabled: true,
		ListenAddress: "127.0.0.1", Port: reserveFreeTCPPort(t),
		ProtocolOptions: ListenerProtocolOptions{
			TLSMode:        tlsModeNone,
			Transport:      "ws",
			WSPath:         "/vm",
			WSMaxEarlyData: 2048,
		},
	})
	if err != nil {
		t.Fatalf("CreateListener vmess_cf: %v", err)
	}
	if vmessSpec.ProtocolOptions.WSPath != "/vm" || vmessSpec.ProtocolOptions.WSMaxEarlyData != 2048 {
		t.Fatalf("unexpected normalized VMess WS opts: %+v", vmessSpec.ProtocolOptions)
	}
	vmessLinks, err := MaterializeGatewayListenerLinks(base, "vmess_cf", "")
	if err != nil || len(vmessLinks) != 1 {
		t.Fatalf("MaterializeGatewayListenerLinks vmess_cf: len=%d err=%v", len(vmessLinks), err)
	}
	decodedVMess, err := protocol.DecodeVMESSURL(vmessLinks[0].Link)
	if err != nil {
		t.Fatalf("DecodeVMESSURL: %v", err)
	}
	if decodedVMess.Path != "/vm?ed=2048" {
		t.Fatalf("expected VMess exported path /vm?ed=2048, got %q", decodedVMess.Path)
	}

	// 4. DisableCertPin=true in self_signed mode omits pcs/pinSHA256 across VLESS TLS, Trojan, Hysteria2, and AnyTLS.
	pinCases := []struct {
		id       string
		proto    string
		port     int
		extraOpt ListenerProtocolOptions
	}{
		{"vless_nopin", ProtocolVLESSWS, reserveFreeTCPPort(t), ListenerProtocolOptions{Transport: "ws", WSPath: "/v1", TLSMode: tlsModeSelfSigned, TLSSNI: "cf.example.com", DisableCertPin: true}},
		{"trojan_nopin", ProtocolTrojan, reserveFreeTCPPort(t), ListenerProtocolOptions{Transport: "ws", WSPath: "/tr", TLSMode: tlsModeSelfSigned, TLSSNI: "cf.example.com", DisableCertPin: true}},
		{"hy2_nopin", ProtocolHysteria2, reserveFreeUDPPort(t), ListenerProtocolOptions{TLSMode: tlsModeSelfSigned, TLSSNI: "cf.example.com", DisableCertPin: true}},
		{"anytls_nopin", ProtocolAnyTLS, reserveFreeTCPPort(t), ListenerProtocolOptions{TLSMode: tlsModeSelfSigned, TLSSNI: "cf.example.com", DisableCertPin: true}},
	}
	for _, tc := range pinCases {
		created, err := CreateListener(base, ListenerSpec{
			ID: tc.id, Protocol: tc.proto, Enabled: true,
			ListenAddress: "127.0.0.1", Port: tc.port, ProtocolOptions: tc.extraOpt,
		})
		if err != nil {
			t.Fatalf("CreateListener %s: %v", tc.id, err)
		}
		if !created.ProtocolOptions.DisableCertPin || created.ProtocolOptions.CertFingerprint == "" {
			t.Fatalf("expected %s to keep generated cert fingerprint while DisableCertPin=true, got %+v", tc.id, created.ProtocolOptions)
		}
		links, err := MaterializeGatewayListenerLinks(base, tc.id, "")
		if err != nil || len(links) != 1 {
			t.Fatalf("MaterializeGatewayListenerLinks %s: len=%d err=%v", tc.id, len(links), err)
		}
		if strings.Contains(links[0].Link, "pcs=") || strings.Contains(links[0].Link, "pinSHA256=") || strings.Contains(links[0].Link, created.ProtocolOptions.CertFingerprint) {
			t.Fatalf("expected %s with DisableCertPin=true to omit cert fingerprint, got %s", tc.id, links[0].Link)
		}
	}
}
