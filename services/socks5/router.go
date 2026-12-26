package socks5

import (
	"cmp"
	"errors"
	"math/rand"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sublink/models"
)

const candidateUngroupedValue = "__ungrouped__"

type nodeHealthState struct {
	NodeID              int
	NodeName            string
	Status              string
	LatencyMs           int
	LastCheckedAt       time.Time
	LastSuccessAt       time.Time
	LastFailureAt       time.Time
	ConsecutiveFailures int
	CooldownUntil       time.Time
	LastError           string
	ExcludeFromRouting  bool
}

type nodeHealth struct {
	mu       sync.Mutex
	states   map[nodeStateKey]*nodeHealthState
	versions trackedNodeVersions
	keyFunc  func(models.Node) string
	sigFunc  func(models.Node) string
	now      func() time.Time
}

func defaultHealthConfigKey(node models.Node) string {
	return stateKey(node).config
}

func newNodeHealth() *nodeHealth {
	return &nodeHealth{
		states:   make(map[nodeStateKey]*nodeHealthState),
		versions: make(trackedNodeVersions),
		keyFunc:  defaultHealthConfigKey,
		sigFunc:  rawLinkHash,
		now:      time.Now,
	}
}

func newNodeHealthWithKeyFunc(keyFunc func(models.Node) string) *nodeHealth {
	if keyFunc == nil {
		keyFunc = defaultHealthConfigKey
	}
	return &nodeHealth{
		states:   make(map[nodeStateKey]*nodeHealthState),
		versions: make(trackedNodeVersions),
		keyFunc:  keyFunc,
		sigFunc:  keyFunc,
		now:      time.Now,
	}
}

func newDialerHealth() *nodeHealth {
	return &nodeHealth{
		states:   make(map[nodeStateKey]*nodeHealthState),
		versions: make(trackedNodeVersions),
		keyFunc:  dialerHealthConfigKey,
		sigFunc:  dialerStateSignature,
		now:      time.Now,
	}
}

func (h *nodeHealth) nodeKey(node models.Node) string {
	if h != nil && h.keyFunc != nil {
		return h.keyFunc(node)
	}
	return defaultHealthConfigKey(node)
}

func (h *nodeHealth) key(node models.Node) nodeStateKey {
	return nodeStateKey{nodeID: node.ID, config: h.nodeKey(node)}
}

func (h *nodeHealth) signature(node models.Node) string {
	if h != nil && h.sigFunc != nil {
		return h.sigFunc(node)
	}
	return rawLinkHash(node)
}

func (h *nodeHealth) stateLocked(key nodeStateKey, node models.Node) *nodeHealthState {
	state := h.states[key]
	if state == nil {
		state = &nodeHealthState{NodeID: node.ID, Status: "unknown"}
		h.states[key] = state
		h.versions.add(key.nodeID)
	}
	state.NodeName = node.EffectiveName()
	return state
}

func (h *nodeHealth) markChecking(node models.Node) {
	key, signature := h.key(node), h.signature(node)
	h.mu.Lock()
	state := h.stateLocked(key, node)
	h.versions.remember(node, signature, key)
	state.Status = "checking"
	h.mu.Unlock()
}

func (h *nodeHealth) markCheckingForKey(key string, node models.Node) {
	h.mu.Lock()
	state := h.stateLocked(nodeStateKey{nodeID: node.ID, config: key}, node)
	state.Status = "checking"
	h.mu.Unlock()
}

func (h *nodeHealth) retain(allowed map[int]nodeStateKey) {
	h.mu.Lock()
	for key := range h.states {
		if !stateAllowed(allowed, key) {
			delete(h.states, key)
			h.versions.remove(key.nodeID)
		}
	}
	h.mu.Unlock()
}

func (h *nodeHealth) recordFailure(node models.Node, cooldown time.Duration) {
	h.recordFailureReason(node, cooldown, "")
}

func (h *nodeHealth) recordFailureReason(node models.Node, cooldown time.Duration, reason string) {
	h.recordFailureStateForKey(h.key(node), h.signature(node), node, cooldown, reason, false, true)
}

func (h *nodeHealth) recordFailureReasonForKey(key string, node models.Node, cooldown time.Duration, reason string) {
	h.recordFailureStateForKey(nodeStateKey{nodeID: node.ID, config: key}, "", node, cooldown, reason, false, false)
}

func (h *nodeHealth) recordProbeFailureReason(node models.Node, cooldown time.Duration, reason string) {
	h.recordFailureStateForKey(h.key(node), h.signature(node), node, cooldown, reason, true, true)
}

func (h *nodeHealth) recordProbeFailureReasonForKey(key string, node models.Node, cooldown time.Duration, reason string) {
	h.recordFailureStateForKey(nodeStateKey{nodeID: node.ID, config: key}, "", node, cooldown, reason, true, false)
}

func (h *nodeHealth) recordFailureStateForKey(key nodeStateKey, signature string, node models.Node, cooldown time.Duration, reason string, excludeFromRouting, remember bool) {
	h.mu.Lock()
	now := h.now()
	state := h.stateLocked(key, node)
	if remember {
		h.versions.remember(node, signature, key)
	}
	state.Status = "unhealthy"
	state.LastCheckedAt = now
	state.LastFailureAt = now
	state.ConsecutiveFailures++
	state.LastError = sanitizeHealthError(reason)
	if excludeFromRouting {
		state.ExcludeFromRouting = true
	}
	if cooldown > 0 {
		backoff := cooldown
		for i := 1; i < state.ConsecutiveFailures && backoff < time.Hour; i++ {
			backoff *= 2
		}
		if backoff > time.Hour {
			backoff = time.Hour
		}
		state.CooldownUntil = now.Add(backoff)
	}
	h.mu.Unlock()
}

func (h *nodeHealth) recordSuccess(node models.Node) {
	h.recordSuccessForKeyState(h.key(node), h.signature(node), node, true)
}

func (h *nodeHealth) recordSuccessForKey(key string, node models.Node) {
	h.recordSuccessForKeyState(nodeStateKey{nodeID: node.ID, config: key}, "", node, false)
}

func (h *nodeHealth) recordSuccessForKeyState(key nodeStateKey, signature string, node models.Node, remember bool) {
	h.mu.Lock()
	now := h.now()
	state := h.stateLocked(key, node)
	if remember {
		h.versions.remember(node, signature, key)
	}
	state.Status = "healthy"
	state.LastCheckedAt = now
	state.LastSuccessAt = now
	state.ConsecutiveFailures = 0
	state.CooldownUntil = time.Time{}
	state.LastError = ""
	state.ExcludeFromRouting = false
	h.mu.Unlock()
}

func (h *nodeHealth) recordProbeSuccess(node models.Node, latency int) {
	h.recordProbeSuccessForKeyState(h.key(node), h.signature(node), node, latency, true)
}

func (h *nodeHealth) recordProbeSuccessForKey(key string, node models.Node, latency int) {
	h.recordProbeSuccessForKeyState(nodeStateKey{nodeID: node.ID, config: key}, "", node, latency, false)
}

func (h *nodeHealth) recordProbeSuccessForKeyState(key nodeStateKey, signature string, node models.Node, latency int, remember bool) {
	h.mu.Lock()
	now := h.now()
	state := h.stateLocked(key, node)
	if remember {
		h.versions.remember(node, signature, key)
	}
	state.Status = "healthy"
	state.LatencyMs = latency
	state.LastCheckedAt = now
	state.LastSuccessAt = now
	state.ConsecutiveFailures = 0
	state.CooldownUntil = time.Time{}
	state.LastError = ""
	state.ExcludeFromRouting = false
	h.mu.Unlock()
}

func (h *nodeHealth) copyFrom(src *nodeHealth) {
	if h == nil || src == nil || h == src {
		return
	}
	src.mu.Lock()
	copiedStates := make(map[nodeStateKey]*nodeHealthState, len(src.states))
	for key, state := range src.states {
		if state == nil {
			continue
		}
		clone := *state
		if clone.Status == "checking" {
			clone.Status = "unknown"
		}
		copiedStates[key] = &clone
	}
	copiedVersions := make(trackedNodeVersions, len(src.versions))
	for key := range copiedStates {
		version := copiedVersions[key.nodeID]
		version.observations++
		if srcVersion, ok := src.versions[key.nodeID]; ok && srcVersion.key == key {
			version.signature = srcVersion.signature
			version.key = srcVersion.key
		}
		copiedVersions[key.nodeID] = version
	}
	src.mu.Unlock()

	h.mu.Lock()
	h.states = copiedStates
	h.versions = copiedVersions
	h.mu.Unlock()
}

func (h *nodeHealth) routingMetrics(node models.Node) (int, int) {
	signature := h.signature(node)
	h.mu.Lock()
	key, tracked := h.versions.lookup(node, signature)
	if key.config == "" {
		h.mu.Unlock()
		if !tracked {
			return 0, 0
		}
		key = h.key(node)
		h.mu.Lock()
		h.versions.remember(node, signature, key)
	}
	defer h.mu.Unlock()
	state := h.states[key]
	if state == nil {
		return 0, 0
	}
	return state.LatencyMs, state.ConsecutiveFailures
}

// currentState returns the latest observation for the node without resolving
// an outbound configuration for nodes that have never been observed.
func (h *nodeHealth) currentState(node models.Node) (nodeHealthState, bool) {
	signature := h.signature(node)
	h.mu.Lock()
	key, tracked := h.versions.lookup(node, signature)
	h.mu.Unlock()
	if key.config == "" {
		if !tracked {
			return nodeHealthState{}, false
		}
		key = h.key(node)
	}
	h.mu.Lock()
	state := h.states[key]
	var copied nodeHealthState
	found := state != nil
	if found {
		copied = *state
	}
	h.mu.Unlock()
	return copied, found
}

type rankedNode struct {
	status     string
	latencyMs  int
	excluded   bool
	originalAt int
}

func (h *nodeHealth) filter(nodes []models.Node) []models.Node {
	return h.rank(nodes, false)
}

func (h *nodeHealth) rank(nodes []models.Node, preferLatency bool) []models.Node {
	if len(nodes) == 0 {
		return nil
	}
	now := h.now()
	h.mu.Lock()
	if len(h.states) == 0 {
		h.mu.Unlock()
		return nodes
	}
	keys := newCandidateStateKeysWithFuncs(len(nodes), h.key, h.signature)
	h.versions.collect(nodes, keys)
	h.mu.Unlock()
	changed := keys.resolve(nodes)
	h.mu.Lock()
	if changed {
		h.versions.rememberCandidates(nodes, keys)
	}
	available := make([]rankedNode, 0, len(nodes))
	var probeIndex int
	var probeAt time.Time
	for index := range nodes {
		candidate := rankedNode{status: "unknown", originalAt: index}
		if state := h.states[keys.values[index]]; state != nil {
			if until := state.CooldownUntil; until.After(now) {
				if probeAt.IsZero() || until.Before(probeAt) {
					probeIndex, probeAt = index, until
				}
				continue
			}
			state.CooldownUntil = time.Time{}
			candidate.status = state.Status
			candidate.latencyMs = state.LatencyMs
			candidate.excluded = state.ExcludeFromRouting
		}
		available = append(available, candidate)
	}
	h.mu.Unlock()
	if len(available) == 0 {
		// Avoid a permanently dead pool: when every node is cooling down, probe
		// the node whose cooldown expires first.
		return []models.Node{nodes[probeIndex]}
	}

	hasRoutable := false
	for _, candidate := range available {
		if !candidate.excluded {
			hasRoutable = true
			break
		}
	}
	if hasRoutable {
		filtered := available[:0]
		for _, candidate := range available {
			if !candidate.excluded {
				filtered = append(filtered, candidate)
			}
		}
		available = filtered
	}

	if preferLatency {
		sort.SliceStable(available, func(i, j int) bool {
			leftRank := healthCandidateRank(available[i])
			rightRank := healthCandidateRank(available[j])
			if leftRank != rightRank {
				return leftRank < rightRank
			}
			if leftRank == 0 && available[i].latencyMs != available[j].latencyMs {
				return available[i].latencyMs < available[j].latencyMs
			}
			return available[i].originalAt < available[j].originalAt
		})
	}

	result := make([]models.Node, 0, len(available))
	for _, candidate := range available {
		result = append(result, nodes[candidate.originalAt])
	}
	return result
}

func healthCandidateRank(candidate rankedNode) int {
	switch candidate.status {
	case "healthy":
		if candidate.latencyMs > 0 {
			return 0
		}
		return 1
	case "checking":
		if candidate.latencyMs > 0 {
			return 0
		}
		return 2
	case "unknown", "":
		return 2
	default:
		return 3
	}
}

type nodeRouter struct {
	health       *nodeHealth
	dialerHealth *nodeHealth
	sticky       *stickySessionTable
	runtime      *nodeRuntimeTable
	randomIndex  func(int) int
	roundRobinMu sync.Mutex
	roundRobin   map[string]uint64
}

func newNodeRouter() *nodeRouter {
	return &nodeRouter{
		health:       newNodeHealth(),
		dialerHealth: newDialerHealth(),
		sticky:       newStickySessionTable(),
		runtime:      newNodeRuntimeTable(),
		randomIndex:  rand.Intn,
		roundRobin:   make(map[string]uint64),
	}
}

func (r *nodeRouter) healthFor(respectNodeDialer bool) *nodeHealth {
	if respectNodeDialer && r.dialerHealth != nil {
		return r.dialerHealth
	}
	return r.health
}

func (r *nodeRouter) collectStateKeys(nodes []models.Node, keys candidateStateKeys) {
	r.health.mu.Lock()
	r.health.versions.collect(nodes, keys)
	r.health.mu.Unlock()
	if r.dialerHealth != nil {
		dialerKeys := newCandidateStateKeysWithFuncs(len(nodes), dialerStateKey, dialerStateSignature)
		r.dialerHealth.mu.Lock()
		r.dialerHealth.versions.collect(nodes, dialerKeys)
		r.dialerHealth.mu.Unlock()
		dialerKeys.resolve(nodes)
		for i := range nodes {
			if keys.values[i].config == "" && dialerKeys.values[i].config != "" {
				keys.values[i] = stateKey(nodes[i])
			}
		}
	}
	r.runtime.mu.Lock()
	r.runtime.versions.collect(nodes, keys)
	r.runtime.mu.Unlock()
}

func (r *nodeRouter) rememberStateKeys(nodes []models.Node, keys candidateStateKeys) {
	r.health.mu.Lock()
	r.health.versions.rememberCandidates(nodes, keys)
	r.health.mu.Unlock()
	r.runtime.mu.Lock()
	r.runtime.versions.rememberCandidates(nodes, keys)
	r.runtime.mu.Unlock()
}

var listCandidateNodesFunc = listCandidateNodes

func (r *nodeRouter) candidates(cfg Config) ([]models.Node, error) {
	return r.candidatesFor(cfg, "")
}

func (r *nodeRouter) candidatesFor(cfg Config, stickyKey string) ([]models.Node, error) {
	return r.candidatesForScope(cfg, stickyKey, defaultProfileID)
}

func (r *nodeRouter) candidatesForScope(cfg Config, stickyKey, scope string) ([]models.Node, error) {
	return r.candidatesForScopeWithLimit(cfg, stickyKey, scope, true)
}

func (r *nodeRouter) candidatesForScopeUnlimited(cfg Config, stickyKey, scope string) ([]models.Node, error) {
	return r.candidatesForScopeWithLimit(cfg, stickyKey, scope, false)
}

func (r *nodeRouter) candidatesForScopeWithLimit(cfg Config, stickyKey, scope string, applyMaxAttempts bool) ([]models.Node, error) {
	nodes, err := listCandidateNodesFunc(cfg)
	if err != nil {
		return nil, err
	}
	nodes = filterSelfLoopNodesWithDialer(nodes, cfg.SelfLoopEndpoints, cfg.RespectNodeDialer)
	if len(nodes) == 0 {
		return nil, errors.New("no proxy nodes are available")
	}

	health := r.healthFor(cfg.RespectNodeDialer)
	if cfg.Selection == "best" {
		nodes = health.rank(nodes, true)
	} else {
		nodes = health.filter(nodes)
	}

	stickyHit := false
	if cfg.StickySessionEnabled && stickyKey != "" && cfg.Selection != "specific" {
		nodes, stickyHit = r.sticky.promote(stickyKey, nodes)
	}

	switch cfg.Selection {
	case "smart":
		limit := cfg.MaxAttempts
		if !applyMaxAttempts {
			limit = len(nodes)
		}
		nodes = r.smartOrderWithHealth(nodes, stickyHit, limit, health)
	case "random":
		start := 0
		if stickyHit {
			start = 1
		}
		rand.Shuffle(len(nodes)-start, func(i, j int) {
			i += start
			j += start
			nodes[i], nodes[j] = nodes[j], nodes[i]
		})
	case "round_robin":
		if !stickyHit {
			start := r.nextRoundRobin(scope, len(nodes))
			nodes = append(append(make([]models.Node, 0, len(nodes)), nodes[start:]...), nodes[:start]...)
		}
	}
	if applyMaxAttempts && cfg.MaxAttempts < len(nodes) {
		nodes = nodes[:cfg.MaxAttempts]
	}
	return nodes, nil
}

func (r *nodeRouter) nextRoundRobin(scope string, count int) int {
	if count <= 0 {
		return 0
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = defaultProfileID
	}
	r.roundRobinMu.Lock()
	value := r.roundRobin[scope]
	r.roundRobin[scope] = value + 1
	r.roundRobinMu.Unlock()
	return int(value % uint64(count))
}

func (r *nodeRouter) smartOrder(nodes []models.Node, stickyHit bool, maxAttempts int) []models.Node {
	return r.smartOrderWithHealth(nodes, stickyHit, maxAttempts, r.health)
}

func (r *nodeRouter) smartOrderWithHealth(nodes []models.Node, stickyHit bool, maxAttempts int, health *nodeHealth) []models.Node {
	if len(nodes) < 2 {
		return nodes
	}
	if !stickyHit {
		count := len(nodes)
		left := r.randomIndex(count)
		right := r.randomIndex(count - 1)
		if right >= left {
			right++
		}
		if r.smartScoreWithHealth(nodes[right], health) < r.smartScoreWithHealth(nodes[left], health) {
			left = right
		}
		nodes[0], nodes[left] = nodes[left], nodes[0]
	}
	const fallbackStart = 1
	limit := maxAttempts
	if limit <= 0 || limit > len(nodes) {
		limit = len(nodes)
	}
	if limit <= fallbackStart {
		return nodes
	}

	// Precompute each fallback candidate's score once to avoid O(n^2) lock acquisitions
	// when ordering large pools (e.g. UDP unlimited candidate fallback).
	type scoredNode struct {
		node  models.Node
		score float64
	}
	restCount := len(nodes) - fallbackStart
	scored := make([]scoredNode, restCount)
	for i := 0; i < restCount; i++ {
		n := nodes[fallbackStart+i]
		scored[i] = scoredNode{node: n, score: r.smartScoreWithHealth(n, health)}
	}
	slices.SortFunc(scored, func(a, b scoredNode) int {
		if c := cmp.Compare(a.score, b.score); c != 0 {
			return c
		}
		return cmp.Compare(a.node.ID, b.node.ID)
	})
	for i := 0; i < restCount; i++ {
		nodes[fallbackStart+i] = scored[i].node
	}
	return nodes
}

func (r *nodeRouter) smartScore(node models.Node) float64 {
	return r.smartScoreWithHealth(node, r.health)
}

func (r *nodeRouter) smartScoreWithHealth(node models.Node, health *nodeHealth) float64 {
	if health == nil {
		health = r.health
	}
	latency, failures := health.routingMetrics(node)
	if latency <= 0 {
		latency = node.DelayTime
	}
	if latency <= 0 {
		latency = 500
	}
	runtime := r.runtime.metrics(node)
	return float64(latency)*(1+float64(runtime.ActiveConnections)*0.5) + float64(failures)*100
}

func listCandidateNodes(cfg Config) ([]models.Node, error) {
	pool, err := newCandidatePool(cfg)
	if err != nil {
		return nil, err
	}
	var nodes []models.Node
	if pool.filter != nil && pool.filter.unrestricted() {
		nodes = make([]models.Node, 0, models.CachedNodeCount())
	}
	pool.visit(func(node models.Node) {
		nodes = append(nodes, node)
	})

	start := 0
	if pool.fixed != nil {
		start = 1
	}
	ordered := nodes[start:]
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	if cfg.Selection == "best" {
		if index := bestCandidateIndex(nodes); index > 0 {
			best := nodes[index]
			copy(nodes[1:index+1], nodes[:index])
			nodes[0] = best
		}
	}
	return nodes, nil
}

type candidatePool struct {
	fixed  *models.Node
	filter *candidateFilter
}

func newCandidatePool(cfg Config) (candidatePool, error) {
	var pool candidatePool
	if cfg.Selection == "specific" {
		specific, ok := models.GetNodeByID(cfg.NodeID)
		if !ok || strings.TrimSpace(specific.Link) == "" {
			return candidatePool{}, errors.New("configured SOCKS5 node was not found")
		}
		pool.fixed = specific
		if !cfg.SpecificFallback {
			return pool, nil
		}
	}
	filter := newCandidateFilter(cfg)
	pool.filter = &filter
	return pool, nil
}

func (p candidatePool) visit(visit func(models.Node)) {
	if p.fixed != nil {
		visit(*p.fixed)
	}
	if p.filter == nil {
		return
	}
	models.VisitCachedNodes(func(node models.Node) {
		if (p.fixed == nil || node.ID != p.fixed.ID) && p.filter.matches(node) {
			visit(node)
		}
	})
}

type candidateFilter struct {
	groups, sources, protocols, countries []string
	tags                                  map[string]struct{}
	nodeIDs                               map[int]struct{}
}

func newCandidateFilter(cfg Config) candidateFilter {
	tags := make(map[string]struct{}, len(cfg.CandidateTags))
	for _, tag := range cfg.CandidateTags {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags[tag] = struct{}{}
		}
	}
	nodeIDs := make(map[int]struct{}, len(cfg.CandidateNodeIDs))
	for _, id := range cfg.CandidateNodeIDs {
		if id > 0 {
			nodeIDs[id] = struct{}{}
		}
	}
	return candidateFilter{
		groups: cfg.CandidateGroups, sources: cfg.CandidateSources,
		protocols: cfg.CandidateProtocols, countries: cfg.CandidateCountries, tags: tags, nodeIDs: nodeIDs,
	}
}

func (f candidateFilter) unrestricted() bool {
	return len(f.groups)+len(f.sources)+len(f.protocols)+len(f.countries)+len(f.tags)+len(f.nodeIDs) == 0
}

func (f candidateFilter) matches(node models.Node) bool {
	if len(f.nodeIDs) > 0 {
		if _, ok := f.nodeIDs[node.ID]; !ok {
			return false
		}
	}
	if strings.TrimSpace(node.Link) == "" ||
		!matchesCandidateGroup(node.Group, f.groups) ||
		!matchesCandidateSource(node.Source, f.sources) ||
		!matchesCandidateValue(node.Protocol, f.protocols) ||
		!matchesCandidateValue(node.LinkCountry, f.countries) {
		return false
	}
	if len(f.tags) == 0 {
		return true
	}
	for tag := range strings.SplitSeq(node.Tags, ",") {
		if _, ok := f.tags[strings.TrimSpace(tag)]; ok {
			return true
		}
	}
	return false
}

func matchesCandidateGroup(group string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, candidate := range allowed {
		if (strings.EqualFold(candidate, candidateUngroupedValue) || candidate == "未分组") && strings.TrimSpace(group) == "" {
			return true
		}
		if strings.EqualFold(group, candidate) {
			return true
		}
	}
	return false
}

func matchesCandidateSource(source string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, candidate := range allowed {
		if (candidate == "手动添加" || strings.EqualFold(candidate, "manual")) && (strings.TrimSpace(source) == "" || strings.EqualFold(source, "manual")) {
			return true
		}
		if strings.EqualFold(source, candidate) {
			return true
		}
	}
	return false
}

func matchesCandidateValue(value string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, candidate := range allowed {
		if strings.EqualFold(value, candidate) {
			return true
		}
	}
	return false
}

func bestCandidateIndex(nodes []models.Node) int {
	best := -1
	for index, node := range nodes {
		if node.DelayTime <= 0 || node.Speed <= 0 {
			continue
		}
		if best < 0 || node.DelayTime < nodes[best].DelayTime {
			best = index
		}
	}
	return best
}

func normalizeEndpointHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSpace(host[1 : len(host)-1])
	}
	if idx := strings.IndexByte(host, '%'); idx > 0 {
		if net.ParseIP(host[:idx]) != nil {
			host = host[:idx]
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return strings.ToLower(ip.String())
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func normalizeEndpointHostPort(host, port string) string {
	host = normalizeEndpointHost(host)
	port = strings.TrimSpace(port)
	if host == "" || port == "" {
		return ""
	}
	if p, err := strconv.Atoi(port); err != nil || p <= 0 || p > 65535 {
		return ""
	}
	return strings.ToLower(net.JoinHostPort(host, port))
}

func normalizeEndpointAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		return normalizeEndpointHostPort(host, port)
	}
	// Handle unbracketed IPv6:port stored by node importers (e.g. "2001:db8::1:443").
	if idx := strings.LastIndex(raw, ":"); idx > 0 && idx < len(raw)-1 {
		hostPart := raw[:idx]
		portPart := raw[idx+1:]
		if net.ParseIP(hostPart) != nil {
			return normalizeEndpointHostPort(hostPart, portPart)
		}
	}
	return ""
}

func nodeEndpointAddr(node models.Node) string {
	if ep := normalizeEndpointHostPort(node.LinkHost, node.LinkPort); ep != "" {
		return ep
	}
	return normalizeEndpointAddr(node.LinkAddress)
}

func filterSelfLoopNodes(nodes []models.Node, selfEndpoints []string) []models.Node {
	return filterSelfLoopNodesWithDialer(nodes, selfEndpoints, false)
}

func filterSelfLoopNodesWithDialer(nodes []models.Node, selfEndpoints []string, respectNodeDialer bool) []models.Node {
	if len(selfEndpoints) == 0 || len(nodes) == 0 {
		return nodes
	}
	blocked := make(map[string]struct{}, len(selfEndpoints))
	for _, ep := range selfEndpoints {
		if normalized := normalizeEndpointAddr(ep); normalized != "" {
			blocked[normalized] = struct{}{}
		}
	}
	if len(blocked) == 0 {
		return nodes
	}
	result := make([]models.Node, 0, len(nodes))
	for _, node := range nodes {
		if isSelfLoopNode(node, blocked, respectNodeDialer) {
			continue
		}
		result = append(result, node)
	}
	return result
}

func nodeMatchesBlockedEndpoint(node models.Node, blocked map[string]struct{}) bool {
	if ep := nodeEndpointAddr(node); ep != "" {
		if _, isSelf := blocked[ep]; isSelf {
			return true
		}
	}
	return nodeMatchesBlockedHY2MPort(node, blocked)
}

func nodeMatchesBlockedHY2MPort(node models.Node, blocked map[string]struct{}) bool {
	link := strings.TrimSpace(node.Link)
	lower := strings.ToLower(link)
	if !strings.HasPrefix(lower, "hy2://") && !strings.HasPrefix(lower, "hysteria2://") {
		return false
	}
	// Parse host and mport directly via net/url to avoid protocol.DecodeHY2URL debug stdout logging.
	parsed, err := url.Parse(link)
	if err != nil {
		return false
	}
	mport := strings.TrimSpace(parsed.Query().Get("mport"))
	if mport == "" {
		return false
	}
	host := normalizeEndpointHost(parsed.Hostname())
	if host == "" {
		host = normalizeEndpointHost(node.LinkHost)
	}
	if host == "" {
		return false
	}
	for ep := range blocked {
		bHost, bPortStr, err := net.SplitHostPort(ep)
		if err != nil {
			continue
		}
		if normalizeEndpointHost(bHost) != host {
			continue
		}
		bPort, err := strconv.Atoi(bPortStr)
		if err != nil || bPort <= 0 || bPort > 65535 {
			continue
		}
		if portInMPortSpec(bPort, mport) {
			return true
		}
	}
	return false
}

// portInMPortSpec reports whether port falls inside a Hysteria2 mport specification
// (comma/slash separated single ports or inclusive start-end ranges such as "20000-20050,30000").
func portInMPortSpec(port int, spec string) bool {
	for _, token := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == '/' }) {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if idx := strings.IndexByte(token, '-'); idx > 0 {
			start, err1 := strconv.Atoi(strings.TrimSpace(token[:idx]))
			end, err2 := strconv.Atoi(strings.TrimSpace(token[idx+1:]))
			if err1 == nil && err2 == nil {
				if start > end {
					start, end = end, start
				}
				if port >= start && port <= end {
					return true
				}
			}
			continue
		}
		if single, err := strconv.Atoi(token); err == nil && single == port {
			return true
		}
	}
	return false
}

func isSelfLoopNode(node models.Node, blocked map[string]struct{}, respectNodeDialer bool) bool {
	if nodeMatchesBlockedEndpoint(node, blocked) {
		return true
	}
	if !respectNodeDialer {
		return false
	}
	visited := make(map[int]struct{}, 4)
	if node.ID > 0 {
		visited[node.ID] = struct{}{}
	}
	curr := node
	for depth := 0; depth < 8; depth++ {
		front, ok := resolveNodeDialerNode(curr)
		if !ok {
			break
		}
		if nodeMatchesBlockedEndpoint(front, blocked) {
			return true
		}
		if front.ID > 0 {
			if _, seen := visited[front.ID]; seen {
				break
			}
			visited[front.ID] = struct{}{}
		}
		curr = front
	}
	return false
}
