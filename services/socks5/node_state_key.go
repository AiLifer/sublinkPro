package socks5

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"

	"sublink/models"
	"sublink/services/mihomo"
)

const maxCachedOutboundConfigs = 16384

type nodeStateKey struct {
	nodeID int
	config string
}

type outboundConfigEntry struct {
	linkHash string
	once     sync.Once
	key      string
}

// outboundConfigCache shares link-version digests across listeners. Slotting
// by node ID bounds memory and lets a new link replace its previous version.
// A collision only causes the evicted version to be recomputed on demand.
type outboundConfigCache [maxCachedOutboundConfigs]atomic.Pointer[outboundConfigEntry]

var gatewayOutboundConfigs outboundConfigCache

func rawLinkHash(node models.Node) string {
	if node.LinkHash != "" {
		return node.LinkHash
	}
	digest := sha256.Sum256([]byte(node.Link))
	return hex.EncodeToString(digest[:])
}

func stateKey(node models.Node) nodeStateKey {
	linkHash := rawLinkHash(node)
	entry := gatewayOutboundConfigs.entry(node.ID, linkHash)
	entry.once.Do(func() {
		digest, err := mihomo.OutboundConfigDigest(node.Link)
		if err != nil {
			// Keep unparseable links isolated by their full link version.
			entry.key = "raw:" + linkHash
		} else {
			entry.key = hex.EncodeToString(digest[:])
		}
	})
	return nodeStateKey{nodeID: node.ID, config: entry.key}
}

func dialerPathKey(node models.Node) string {
	return dialerPathKeyForResolved(resolveNodeDialer(node))
}

// dialerStateKey separates dialer health by both outbound configuration and
// front proxy path, so switching the front proxy starts from a clean state.
func dialerHealthConfigKey(node models.Node) string {
	return stateKey(node).config + "|" + dialerPathKey(node)
}

func dialerStateKey(node models.Node) nodeStateKey {
	return nodeStateKey{nodeID: node.ID, config: dialerHealthConfigKey(node)}
}

func dialerStateSignature(node models.Node) string {
	return rawLinkHash(node) + "|" + dialerPathKey(node)
}

type trackedNodeVersion struct {
	observations int
	signature    string
	key          nodeStateKey
}

// trackedNodeVersions keeps one resolved link version per observed node so
// pool scans can skip unobserved nodes and survive shared cache evictions.
type trackedNodeVersions map[int]trackedNodeVersion

func (versions trackedNodeVersions) add(id int) {
	version := versions[id]
	version.observations++
	versions[id] = version
}

func (versions trackedNodeVersions) remove(id int) {
	version := versions[id]
	if version.observations == 1 {
		delete(versions, id)
		return
	}
	version.observations--
	versions[id] = version
}

func (versions trackedNodeVersions) remember(node models.Node, signature string, key nodeStateKey) {
	if version, ok := versions[node.ID]; ok {
		version.signature = signature
		version.key = key
		versions[node.ID] = version
	}
}

func (versions trackedNodeVersions) lookup(node models.Node, signature string) (nodeStateKey, bool) {
	version, tracked := versions[node.ID]
	if tracked && version.signature == signature {
		return version.key, true
	}
	return nodeStateKey{}, tracked
}

type candidateStateKeys struct {
	values  []nodeStateKey
	changed []bool
	keyFunc func(models.Node) nodeStateKey
	sigFunc func(models.Node) string
}

func newCandidateStateKeys(count int) candidateStateKeys {
	return newCandidateStateKeysWithFuncs(count, stateKey, rawLinkHash)
}

func newCandidateStateKeysWithFuncs(count int, keyFunc func(models.Node) nodeStateKey, sigFunc func(models.Node) string) candidateStateKeys {
	return candidateStateKeys{
		values:  make([]nodeStateKey, count),
		changed: make([]bool, count),
		keyFunc: keyFunc,
		sigFunc: sigFunc,
	}
}

func (versions trackedNodeVersions) collect(nodes []models.Node, candidates candidateStateKeys) {
	if len(versions) == 0 {
		return
	}
	for i := range nodes {
		key, tracked := versions.lookup(nodes[i], candidates.sigFunc(nodes[i]))
		if key.config != "" {
			candidates.values[i] = key
		} else if tracked {
			candidates.changed[i] = true
		}
	}
}

// Resolve changed links outside health and statistics locks.
func (c candidateStateKeys) resolve(nodes []models.Node) bool {
	changed := false
	for i := range nodes {
		if c.changed[i] {
			changed = true
			if c.values[i].config == "" {
				c.values[i] = c.keyFunc(nodes[i])
			}
		}
	}
	return changed
}

func (versions trackedNodeVersions) rememberCandidates(nodes []models.Node, candidates candidateStateKeys) {
	for i, changed := range candidates.changed {
		if changed {
			versions.remember(nodes[i], candidates.sigFunc(nodes[i]), candidates.values[i])
		}
	}
}

func stateAllowed(allowed map[int]nodeStateKey, key nodeStateKey) bool {
	current, exists := allowed[key.nodeID]
	// A candidate with no observation at collection time may have been
	// selected while the sweep was preparing the set.
	return exists && (current.config == "" || current == key)
}

func (c *outboundConfigCache) entry(nodeID int, linkHash string) *outboundConfigEntry {
	slot := &c[uint(nodeID)%maxCachedOutboundConfigs]
	var replacement *outboundConfigEntry
	for {
		entry := slot.Load()
		if entry != nil && entry.linkHash == linkHash {
			return entry
		}
		if replacement == nil {
			replacement = &outboundConfigEntry{linkHash: linkHash}
		}
		if slot.CompareAndSwap(entry, replacement) {
			return replacement
		}
	}
}
