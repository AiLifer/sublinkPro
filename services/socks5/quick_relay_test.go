package socks5

import (
	"errors"
	"strings"
	"testing"

	"sublink/database"
	"sublink/models"
)

func setupQuickRelayTestNodes(t *testing.T) []models.Node {
	t.Helper()
	setupEncryptedTestDB(t)
	if err := database.DB.AutoMigrate(&models.Node{}); err != nil {
		t.Fatalf("AutoMigrate Node: %v", err)
	}
	if err := models.InitNodeCache(); err != nil {
		t.Fatalf("InitNodeCache: %v", err)
	}
	nodes := []models.Node{
		{
			Name:        "日本01",
			Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.11:443#jp01",
			LinkAddress: "203.0.113.11:443",
			LinkHost:    "203.0.113.11",
			LinkPort:    "443",
			LinkHash:    "qr-node-1",
		},
		{
			Name:        "美国02",
			Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.12:443#us02",
			LinkAddress: "203.0.113.12:443",
			LinkHost:    "203.0.113.12",
			LinkPort:    "443",
			LinkHash:    "qr-node-2",
		},
		{
			Name:        "新加坡03",
			Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.13:443#sg03",
			LinkAddress: "203.0.113.13:443",
			LinkHost:    "203.0.113.13",
			LinkPort:    "443",
			LinkHash:    "qr-node-3",
		},
	}
	for i := range nodes {
		if err := nodes[i].Add(); err != nil {
			t.Fatalf("Add node %d: %v", i, err)
		}
	}
	return nodes
}

func TestCandidateNodeIDsFilterLimitsPoolToSelectedNodes(t *testing.T) {
	nodes := setupQuickRelayTestNodes(t)
	base := Config{
		Selection:        "smart",
		CandidateNodeIDs: []int{nodes[0].ID, nodes[2].ID},
	}
	got, err := listCandidateNodes(base)
	if err != nil {
		t.Fatalf("listCandidateNodes: %v", err)
	}
	if len(got) != 2 || got[0].ID != nodes[0].ID || got[1].ID != nodes[2].ID {
		t.Fatalf("expected only nodes [%d, %d], got %+v", nodes[0].ID, nodes[2].ID, got)
	}
}

func TestQuickCreateRelayMultiNodePoolDefaultNamingAndScopedListenerUpdate(t *testing.T) {
	nodes := setupQuickRelayTestNodes(t)
	base, err := SaveConfig(Config{
		Enabled:       false,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		PublicHost:    "relay.example.com",
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	// Pre-create one existing account and two encrypted listeners (one scoped with allowlist).
	if _, err := CreateAccount(base, Account{ID: "existing_u", Username: "existing_u", ProfileID: defaultProfileID, Enabled: true}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID: "ss_6881", Protocol: ProtocolShadowsocks, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 6881,
		AllowedAccountIDs: []string{"existing_u"},
	}); err != nil {
		t.Fatalf("CreateListener ss: %v", err)
	}
	if _, err := CreateListener(base, ListenerSpec{
		ID: "hy2_6882", Protocol: ProtocolHysteria2, Enabled: true,
		ListenAddress: "0.0.0.0", Port: 6882,
	}); err != nil {
		t.Fatalf("CreateListener hy2: %v", err)
	}

	applied := false
	res, err := quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs:     []int{nodes[0].ID, nodes[1].ID},
		ListenerIDs: []string{"ss_6881", "hy2_6882"},
	}, func(cfg Config) error {
		applied = true
		if !cfg.Enabled {
			return errors.New("expected gateway enabled on apply")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("QuickCreateRelay pool failed: %v", err)
	}
	if !applied {
		t.Fatalf("expected applyFn to be called")
	}
	if res.Mode != QuickRelayModePool {
		t.Fatalf("expected default multi-node mode %q, got %q", QuickRelayModePool, res.Mode)
	}
	if len(res.CreatedProfiles) != 1 || len(res.CreatedAccounts) != 1 {
		t.Fatalf("expected 1 pool profile and 1 account, got profiles=%d accounts=%d", len(res.CreatedProfiles), len(res.CreatedAccounts))
	}
	if !strings.HasPrefix(res.CreatedAccounts[0].DisplayName, "中转-日本01等2个-") {
		t.Fatalf("unexpected default pool name %q", res.CreatedAccounts[0].DisplayName)
	}
	if len(res.CreatedProfiles[0].CandidateNodeIDs) != 2 {
		t.Fatalf("expected 2 CandidateNodeIDs in pool profile, got %+v", res.CreatedProfiles[0].CandidateNodeIDs)
	}
	// 1 pool account × 2 listeners = 2 materialized links (ss:// and hysteria2://), and existing_u must NOT leak into result.
	if len(res.Nodes) != 2 {
		t.Fatalf("expected 2 materialized relay links, got %d: %+v", len(res.Nodes), res.Nodes)
	}
	// Scoped listener ss_6881 must have appended the newly created account ID.
	listeners, err := LoadListeners(base)
	if err != nil {
		t.Fatalf("LoadListeners: %v", err)
	}
	foundScoped := false
	for _, l := range listeners {
		if l.ID == "ss_6881" {
			foundScoped = true
			if len(l.AllowedAccountIDs) != 2 {
				t.Fatalf("expected ss_6881 allowedAccountIds to contain existing_u + new account, got %+v", l.AllowedAccountIDs)
			}
		}
	}
	if !foundScoped {
		t.Fatalf("ss_6881 listener missing after update")
	}
}

func TestQuickCreateRelaySingleNodeNewListenerAndRollbackOnApplyFailure(t *testing.T) {
	nodes := setupQuickRelayTestNodes(t)
	if _, err := SaveConfig(Config{
		Enabled:       false,
		ListenAddress: "127.0.0.1",
		Port:          1080,
		RequireAuth:   true, // fresh VPS with no legacy password set yet
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// 1. Atomic rollback when Apply fails (e.g. port bind error).
	_, err := quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs:    []int{nodes[0].ID},
		PublicHost: "vps.example.com",
		NewListener: &QuickRelayNewListener{
			Protocol: ProtocolShadowsocks,
			Port:     18388,
		},
	}, func(Config) error {
		return errors.New("simulated bind error")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated bind error") {
		t.Fatalf("expected apply error, got %v", err)
	}
	cfgAfterFail, _ := LoadConfig()
	if cfgAfterFail.Enabled || cfgAfterFail.PublicHost != "" {
		t.Fatalf("expected config rolled back after failure, got enabled=%v publicHost=%q", cfgAfterFail.Enabled, cfgAfterFail.PublicHost)
	}
	profilesAfterFail, _ := loadCustomRoutingProfiles(cfgAfterFail)
	accountsAfterFail, _ := LoadAccounts(cfgAfterFail)
	if len(profilesAfterFail) != 0 || len(accountsAfterFail) != 0 {
		t.Fatalf("expected zero orphaned profiles/accounts after rollback, got profiles=%d accounts=%d", len(profilesAfterFail), len(accountsAfterFail))
	}

	// 2. Success path creating a new listener on a fresh gateway (single node default name 中转-日本01-<ts>).
	res, err := quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs:    []int{nodes[0].ID},
		PublicHost: "vps.example.com",
		NewListener: &QuickRelayNewListener{
			Protocol:   ProtocolShadowsocks,
			Port:       18388,
			PublicPort: 28388,
		},
	}, func(Config) error { return nil })
	if err != nil {
		t.Fatalf("QuickCreateRelay with new listener failed: %v", err)
	}
	if res.CreatedListener == nil || res.CreatedListener.Port != 18388 || !strings.HasPrefix(res.CreatedListener.ID, "relay_") {
		t.Fatalf("expected created listener on 18388 with relay_ ID prefix, got %+v", res.CreatedListener)
	}
	if !strings.Contains(res.ComposeSnippet, "28388:18388/tcp") || !strings.Contains(res.ComposeSnippet, "28388:18388/udp") {
		t.Fatalf("expected TCP+UDP compose snippet for new SS listener, got %q", res.ComposeSnippet)
	}
	if len(res.Nodes) != 1 || !strings.HasPrefix(res.Nodes[0].Name, "中转-日本01-") || !strings.HasPrefix(res.Nodes[0].Link, "ss://") {
		t.Fatalf("unexpected single-node materialized result: %+v", res.Nodes)
	}

	// 3. Self-loop landing node must be rejected before mutating state.
	selfNode := models.Node{
		Name:        "Self-Gateway",
		Link:        "ss://YWVzLTI1Ni1nY206cGFzcw==@vps.example.com:28388#self",
		LinkAddress: "vps.example.com:28388",
		LinkHost:    "vps.example.com",
		LinkPort:    "28388",
		LinkHash:    "qr-self-node",
	}
	if err := selfNode.Add(); err != nil {
		t.Fatalf("Add selfNode: %v", err)
	}
	_, err = quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs:     []int{selfNode.ID},
		ListenerIDs: []string{res.CreatedListener.ID},
	}, func(Config) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "self-loop") {
		t.Fatalf("expected self-loop rejection, got %v", err)
	}

	// 4. English locale uses Relay- prefix for both single and pool default names.
	enRes, err := quickCreateRelayWithApply(QuickRelayRequest{
		NodeIDs:     []int{nodes[0].ID, nodes[1].ID},
		Locale:      "en-US",
		ListenerIDs: []string{res.CreatedListener.ID},
	}, func(Config) error { return nil })
	if err != nil {
		t.Fatalf("QuickCreateRelay en-US failed: %v", err)
	}
	if len(enRes.Nodes) != 1 || !strings.HasPrefix(enRes.Nodes[0].Name, "Relay-日本01+2-") {
		t.Fatalf("expected English pool prefix Relay-日本01+2-, got %+v", enRes.Nodes)
	}
}
