package socks5

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"sublink/models"
)

const (
	QuickRelayModePool    = "pool"
	QuickRelayModePerNode = "per_node"

	maxQuickRelayNodes = 32
)

// QuickRelayNewListener describes an optional encrypted listener to create on the fly
// during a one-click relay provisioning flow.
type QuickRelayNewListener struct {
	Protocol      string `json:"protocol"`
	Port          int    `json:"port"`
	PublicPort    int    `json:"publicPort"`
	ListenAddress string `json:"listenAddress"`
}

// QuickRelayRequest provisions one or more landing nodes behind this SublinkPro gateway
// in a single atomic operation.
type QuickRelayRequest struct {
	NodeIDs           []int                  `json:"nodeIds"`
	Mode              string                 `json:"mode"`
	Name              string                 `json:"name"`
	Locale            string                 `json:"locale,omitempty"`
	ListenerIDs       []string               `json:"listenerIds"`
	NewListener       *QuickRelayNewListener `json:"newListener"`
	PublicHost        string                 `json:"publicHost"`
	RespectNodeDialer bool                   `json:"respectNodeDialer"`
}

// QuickRelayResult returns the created resources, ready-to-import links, and optional
// Docker port mapping snippet when a brand-new listener was provisioned.
type QuickRelayResult struct {
	Mode            string              `json:"mode"`
	PublicHost      string              `json:"publicHost"`
	CreatedProfiles []RoutingProfile    `json:"createdProfiles"`
	CreatedAccounts []PublicAccount     `json:"createdAccounts"`
	CreatedListener *ListenerSpec       `json:"createdListener,omitempty"`
	Nodes           []MaterializedNode  `json:"nodes"`
	DockerPorts     []DockerPortMapping `json:"dockerPorts,omitempty"`
	ComposeSnippet  string              `json:"composeSnippet,omitempty"`
	DockerFlags     string              `json:"dockerFlags,omitempty"`
}

// QuickCreateRelay atomically creates routing profile(s), account credential(s), and
// optionally a new encrypted listener for the selected landing nodes, reloads the live
// gateway, and returns the materialized relay links. On any failure, persisted gateway
// settings are restored to their prior snapshot.
func QuickCreateRelay(req QuickRelayRequest) (QuickRelayResult, error) {
	return quickCreateRelayWithApply(req, func(cfg Config) error {
		return DefaultManager().Apply(cfg)
	})
}

func quickCreateRelayWithApply(req QuickRelayRequest, applyFn func(Config) error) (QuickRelayResult, error) {
	defer LockConfiguration()()

	var result QuickRelayResult

	// 1. Resolve and deduplicate landing nodes in caller order.
	landingNodes, err := resolveQuickRelayNodes(req.NodeIDs)
	if err != nil {
		return result, err
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if len(landingNodes) > 1 {
			mode = QuickRelayModePool
		} else {
			mode = QuickRelayModePerNode
		}
	}
	if mode != QuickRelayModePool && mode != QuickRelayModePerNode {
		return result, errors.New("quick relay mode must be pool or per_node")
	}
	if len(landingNodes) == 1 {
		mode = QuickRelayModePerNode
	}

	// 2. Load current gateway state and capture raw snapshots for atomic rollback.
	prevRaw, err := models.GetSettings([]string{settingRoutingProfiles, settingAccounts, settingListeners})
	if err != nil {
		return result, err
	}
	prevCfg, err := LoadConfig()
	if err != nil {
		return result, err
	}
	prevListeners, err := LoadListeners(prevCfg)
	if err != nil {
		return result, err
	}
	prevProfilesRaw := prevRaw[settingRoutingProfiles]
	prevAccountsRaw := prevRaw[settingAccounts]
	prevListenersRaw := prevRaw[settingListeners]

	rollback := func(cause error) (QuickRelayResult, error) {
		var restoreErrs []error
		if _, err := SaveConfig(prevCfg); err != nil {
			restoreErrs = append(restoreErrs, err)
		}
		if err := models.SetSetting(settingRoutingProfiles, prevProfilesRaw); err != nil {
			restoreErrs = append(restoreErrs, err)
		}
		if err := models.SetSetting(settingAccounts, prevAccountsRaw); err != nil {
			restoreErrs = append(restoreErrs, err)
		}
		if err := models.SetSetting(settingListeners, prevListenersRaw); err != nil {
			restoreErrs = append(restoreErrs, err)
		}
		if applyFn != nil {
			if err := applyFn(prevCfg); err != nil {
				restoreErrs = append(restoreErrs, err)
			}
		}
		if len(restoreErrs) > 0 {
			return QuickRelayResult{}, errors.Join(append([]error{cause}, restoreErrs...)...)
		}
		return QuickRelayResult{}, cause
	}

	// 3. Validate target listeners (existing enabled encrypted listeners + optional new listener).
	selectedIDs := normalizeQuickRelayListenerIDs(req.ListenerIDs)
	listenerByID := make(map[string]ListenerSpec, len(prevListeners))
	for _, spec := range prevListeners {
		listenerByID[spec.ID] = spec
	}
	targetListeners := make([]ListenerSpec, 0, len(selectedIDs)+1)
	for _, id := range selectedIDs {
		spec, ok := listenerByID[id]
		if !ok {
			return result, fmt.Errorf("gateway listener %q was not found", id)
		}
		if !spec.Enabled {
			return result, fmt.Errorf("gateway listener %q is disabled", id)
		}
		if !IsMihomoInboundProtocol(spec.Protocol) {
			return result, fmt.Errorf("gateway listener %q uses non-encrypted protocol %q", id, spec.Protocol)
		}
		targetListeners = append(targetListeners, spec)
	}
	if len(targetListeners) == 0 && req.NewListener == nil {
		return result, errors.New("select at least one enabled encrypted listener or create a new listener")
	}

	nextCfg := prevCfg
	if trimmedHost := strings.TrimSpace(req.PublicHost); trimmedHost != "" {
		nextCfg.PublicHost = trimmedHost
	}
	nextCfg.Enabled = true

	// Build preview of the prospective new listener (without mutating yet) for early validation.
	var prospectiveNew *ListenerSpec
	if req.NewListener != nil {
		proto, protoErr := normalizeInboundProtocol(req.NewListener.Protocol)
		if protoErr != nil || !IsMihomoInboundProtocol(proto) {
			return result, fmt.Errorf("new listener protocol %q must be an encrypted protocol (vless, vless_ws, shadowsocks, hysteria2, trojan, vmess, tuic, anytls)", req.NewListener.Protocol)
		}
		if req.NewListener.Port < 1 || req.NewListener.Port > 65535 {
			return result, errors.New("new listener port must be between 1 and 65535")
		}
		listenAddr := strings.TrimSpace(req.NewListener.ListenAddress)
		if listenAddr == "" {
			listenAddr = "0.0.0.0"
		}
		newID, genErr := generateQuickRelayID("relay_")
		if genErr != nil {
			return result, genErr
		}
		spec := ListenerSpec{
			ID:            newID,
			Protocol:      proto,
			Enabled:       true,
			ListenAddress: listenAddr,
			Port:          req.NewListener.Port,
			PublicPort:    req.NewListener.PublicPort,
		}
		prospectiveNew = &spec
	}

	// Ensure every target listener has an effective public host before mutating state.
	checkListeners := append([]ListenerSpec{}, targetListeners...)
	if prospectiveNew != nil {
		checkListeners = append(checkListeners, *prospectiveNew)
	}
	for _, spec := range checkListeners {
		pubHost, _ := ResolveEffectivePublicEndpoint(nextCfg, spec)
		if strings.TrimSpace(pubHost) == "" {
			return result, errors.New("public host is required to generate client relay links")
		}
	}

	// Reject self-loop landing nodes before mutating gateway settings.
	allActiveListeners := make([]ListenerSpec, 0, len(prevListeners)+1)
	allActiveListeners = append(allActiveListeners, prevListeners...)
	if prospectiveNew != nil {
		allActiveListeners = append(allActiveListeners, *prospectiveNew)
	}
	selfEndpoints := collectSelfLoopEndpoints(nextCfg, allActiveListeners)
	nonLoopNodes := filterSelfLoopNodesWithDialer(landingNodes, selfEndpoints, req.RespectNodeDialer)
	if len(nonLoopNodes) != len(landingNodes) {
		return result, errors.New("selected landing nodes include a self-loop endpoint pointing to this gateway")
	}

	// 4. Create optional new encrypted listener first so SaveConfig(Enabled=true) sees an active encrypted listener.
	var createdListenerPublic *ListenerSpec
	if prospectiveNew != nil {
		created, lErr := CreateListener(prevCfg, *prospectiveNew)
		if lErr != nil {
			return rollback(lErr)
		}
		createdListenerPublic = &created
		selectedIDs = append(selectedIDs, created.ID)
	}

	// On a fresh (previously disabled) gateway, disable the unconfigured built-in legacy
	// "default" local SOCKS5 listener if it would fail legacy credential validation so
	// encrypted-only quick relays succeed on the first click without requiring legacy creds.
	if !prevCfg.Enabled {
		if currentListeners, loadErr := LoadListeners(prevCfg); loadErr == nil {
			for _, spec := range currentListeners {
				if spec.ID == defaultProfileID && spec.Enabled && !IsMihomoInboundProtocol(spec.Protocol) {
					if _, cfgErr := listenerConfig(nextCfg, spec); cfgErr != nil {
						spec.Enabled = false
						if _, uErr := UpdateListener(prevCfg, spec.ID, spec); uErr != nil {
							return rollback(uErr)
						}
					}
				}
			}
		}
	}

	// 5. Persist updated base config (PublicHost + Enabled=true).
	savedCfg, err := SaveConfig(nextCfg)
	if err != nil {
		return rollback(err)
	}

	// 6. Provision routing profile(s) and independent account(s).
	ts := time.Now().Format("0102150405")
	createdProfiles := make([]RoutingProfile, 0, len(landingNodes))
	createdAccounts := make([]Account, 0, len(landingNodes))
	createdPublicAccounts := make([]PublicAccount, 0, len(landingNodes))

	if mode == QuickRelayModePool {
		displayName := buildQuickRelayPoolName(req.Name, landingNodes, ts, req.Locale)
		profileID, genErr := generateQuickRelayID("qr_")
		if genErr != nil {
			return rollback(genErr)
		}
		nodeIDs := make([]int, 0, len(landingNodes))
		for _, n := range landingNodes {
			nodeIDs = append(nodeIDs, n.ID)
		}
		profile, pErr := CreateRoutingProfile(savedCfg, RoutingProfile{
			ID:                      profileID,
			Name:                    displayName,
			Enabled:                 true,
			Selection:               "smart",
			MaxAttempts:             min(len(nodeIDs), 5),
			CandidateNodeIDs:        nodeIDs,
			StickySessionEnabled:    true,
			StickySessionMode:       stickySessionModeProfileAccount,
			StickySessionTTLSeconds: defaultStickySessionTTLSeconds,
			RespectNodeDialer:       req.RespectNodeDialer,
		})
		if pErr != nil {
			return rollback(pErr)
		}
		createdProfiles = append(createdProfiles, profile)

		accID, genErr := generateQuickRelayID("qr_")
		if genErr != nil {
			return rollback(genErr)
		}
		acc, aErr := createQuickRelayAccount(savedCfg, accID, displayName, profile.ID)
		if aErr != nil {
			return rollback(aErr)
		}
		createdAccounts = append(createdAccounts, acc)
		createdPublicAccounts = append(createdPublicAccounts, accountToPublic(acc))
	} else {
		for _, node := range landingNodes {
			customName := ""
			if len(landingNodes) == 1 {
				customName = req.Name
			}
			displayName := buildQuickRelayNodeName(customName, node.EffectiveName(), ts, req.Locale)
			profileID, genErr := generateQuickRelayID("qr_")
			if genErr != nil {
				return rollback(genErr)
			}
			profile, pErr := CreateRoutingProfile(savedCfg, RoutingProfile{
				ID:                   profileID,
				Name:                 displayName,
				Enabled:              true,
				Selection:            "specific",
				NodeID:               node.ID,
				MaxAttempts:          1,
				StickySessionEnabled: false,
				RespectNodeDialer:    req.RespectNodeDialer,
			})
			if pErr != nil {
				return rollback(pErr)
			}
			createdProfiles = append(createdProfiles, profile)

			accID, genErr := generateQuickRelayID("qr_")
			if genErr != nil {
				return rollback(genErr)
			}
			acc, aErr := createQuickRelayAccount(savedCfg, accID, displayName, profile.ID)
			if aErr != nil {
				return rollback(aErr)
			}
			createdAccounts = append(createdAccounts, acc)
			createdPublicAccounts = append(createdPublicAccounts, accountToPublic(acc))
		}
	}

	createdAccountIDs := make([]string, 0, len(createdAccounts))
	for _, acc := range createdAccounts {
		createdAccountIDs = append(createdAccountIDs, acc.ID)
	}

	// Update existing scoped listeners so the new accounts are immediately authorized on them,
	// and explicitly scope any brand-new listener created by this quick relay to the newly created accounts.
	if len(selectedIDs) > 0 {
		currentListeners, loadErr := LoadListeners(savedCfg)
		if loadErr != nil {
			return rollback(loadErr)
		}
		selectedSet := toLowerSet(selectedIDs)
		for _, spec := range currentListeners {
			if _, ok := selectedSet[spec.ID]; !ok {
				continue
			}
			isNewlyCreated := createdListenerPublic != nil && spec.ID == createdListenerPublic.ID
			if !isNewlyCreated && len(spec.AllowedAccountIDs) == 0 {
				continue
			}
			merged := append([]string{}, spec.AllowedAccountIDs...)
			changed := false
			for _, accID := range createdAccountIDs {
				if !slices.Contains(merged, accID) {
					merged = append(merged, accID)
					changed = true
				}
			}
			if changed {
				spec.AllowedAccountIDs = merged
				updatedSpec, uErr := UpdateListener(savedCfg, spec.ID, spec)
				if uErr != nil {
					return rollback(uErr)
				}
				if isNewlyCreated {
					createdListenerPublic = &updatedSpec
				}
			}
		}
	}

	// 7. Apply and reload live listeners atomically.
	if applyFn != nil {
		if err := applyFn(savedCfg); err != nil {
			return rollback(err)
		}
	}

	// 8. Materialize links strictly for the newly created accounts × selected/new listeners.
	nameTemplate := "{{account}}"
	if len(selectedIDs) > 1 {
		nameTemplate = "{{account}} · {{protocol}}"
	}
	nodes, err := MaterializeSubscriptionNodes(savedCfg, selectedIDs, createdAccountIDs, nameTemplate)
	if err != nil {
		return rollback(err)
	}

	result = QuickRelayResult{
		Mode:            mode,
		PublicHost:      savedCfg.PublicHost,
		CreatedProfiles: createdProfiles,
		CreatedAccounts: createdPublicAccounts,
		CreatedListener: createdListenerPublic,
		Nodes:           nodes,
	}
	if createdListenerPublic != nil {
		mappings := BuildDockerPortMappings(savedCfg, []ListenerSpec{*createdListenerPublic})
		result.DockerPorts = mappings
		composeLines := make([]string, 0, len(mappings))
		flags := make([]string, 0, len(mappings))
		for _, m := range mappings {
			composeLines = append(composeLines, "  - \""+m.ComposeEntry+"\"")
			flags = append(flags, m.DockerFlag)
		}
		if len(composeLines) > 0 {
			result.ComposeSnippet = "ports:\n" + strings.Join(composeLines, "\n")
			result.DockerFlags = strings.Join(flags, " ")
		}
	}
	return result, nil
}

func resolveQuickRelayNodes(ids []int) ([]models.Node, error) {
	if len(ids) == 0 {
		return nil, errors.New("select at least one landing node")
	}
	seen := make(map[int]struct{}, len(ids))
	nodes := make([]models.Node, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		node, ok := models.GetNodeByID(id)
		if !ok || node == nil || strings.TrimSpace(node.Link) == "" {
			return nil, fmt.Errorf("landing node %d was not found", id)
		}
		nodes = append(nodes, *node)
		if len(nodes) > maxQuickRelayNodes {
			return nil, fmt.Errorf("at most %d landing nodes can be provisioned at once", maxQuickRelayNodes)
		}
	}
	if len(nodes) == 0 {
		return nil, errors.New("select at least one valid landing node")
	}
	return nodes, nil
}

func normalizeQuickRelayListenerIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func createQuickRelayAccount(base Config, id, displayName, profileID string) (Account, error) {
	if _, err := CreateAccount(base, Account{
		ID:          id,
		Username:    id,
		DisplayName: displayName,
		ProfileID:   profileID,
		Enabled:     true,
	}); err != nil {
		return Account{}, err
	}
	accounts, err := LoadAccounts(base)
	if err != nil {
		return Account{}, err
	}
	for _, acc := range accounts {
		if acc.ID == id {
			return acc, nil
		}
	}
	return Account{}, fmt.Errorf("created gateway account %q could not be reloaded", id)
}

func generateQuickRelayID(prefix string) (string, error) {
	buf := make([]byte, 5)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := strings.ToLower(prefix) + hex.EncodeToString(buf)
	if len(id) > 32 {
		id = id[:32]
	}
	return id, nil
}

func isEnglishLocale(locale string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(locale)), "en")
}

func buildQuickRelayNodeName(customName, nodeName, ts, locale string) string {
	if trimmed := strings.TrimSpace(customName); trimmed != "" {
		return truncateUTF8Bytes(trimmed, 64)
	}
	prefix := "中转-"
	fallbackNode := "节点"
	if isEnglishLocale(locale) {
		prefix = "Relay-"
		fallbackNode = "node"
	}
	suffix := "-" + ts
	cleanNode := strings.TrimSpace(nodeName)
	if cleanNode == "" {
		cleanNode = fallbackNode
	}
	maxNodeBytes := 64 - len(prefix) - len(suffix)
	return prefix + truncateUTF8Bytes(cleanNode, maxNodeBytes) + suffix
}

func buildQuickRelayPoolName(customName string, nodes []models.Node, ts, locale string) string {
	if trimmed := strings.TrimSpace(customName); trimmed != "" {
		return truncateUTF8Bytes(trimmed, 64)
	}
	en := isEnglishLocale(locale)
	firstName := "节点池"
	prefix := "中转-"
	suffix := fmt.Sprintf("等%d个-%s", len(nodes), ts)
	if en {
		firstName = "pool"
		prefix = "Relay-"
		suffix = fmt.Sprintf("+%d-%s", len(nodes), ts)
	}
	if len(nodes) > 0 && strings.TrimSpace(nodes[0].EffectiveName()) != "" {
		firstName = strings.TrimSpace(nodes[0].EffectiveName())
	}
	maxNodeBytes := 64 - len(prefix) - len(suffix)
	return prefix + truncateUTF8Bytes(firstName, maxNodeBytes) + suffix
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		if maxBytes <= 0 {
			return ""
		}
		return s
	}
	end := 0
	for i := range s {
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > maxBytes {
			break
		}
		end = i + size
	}
	return strings.TrimSpace(s[:end])
}
