package socks5

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"sublink/models"

	"github.com/metacubex/mihomo/component/nat"
	"github.com/metacubex/mihomo/constant"
)

const (
	defaultUDPIdleTimeout       = 60 * time.Second
	udpWriteTimeout             = 5 * time.Second
	udpReadBufferSize           = 64 * 1024
	defaultUDPPendingPerSession = 32
	defaultMaxUDPPendingDials   = 64
)

// PacketDialFunc allows tests to stub UDP packet outbound dialing.
type PacketDialFunc func(ctx context.Context, node models.Node, metadata *constant.Metadata) (constant.PacketConn, error)

type udpQueuedPacket struct {
	packet   constant.UDPPacket
	metadata *constant.Metadata
}

type udpSessionEntry struct {
	inUser string
	ready  chan struct{}
	sendCh chan udpQueuedPacket
	done   chan struct{}

	mu      sync.Mutex
	closed  bool
	cleanup func()
}

func (e *udpSessionEntry) enqueue(item udpQueuedPacket) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	select {
	case e.sendCh <- item:
		return true
	default:
		return false
	}
}

func (e *udpSessionEntry) closeAndDrain() {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.sendCh)
	}
	e.mu.Unlock()
	for item := range e.sendCh {
		if item.packet != nil {
			item.packet.Drop()
		}
	}
}

// gatewayTunnel bridges mihomo's constant.InboundListener callbacks (VLESS, Shadowsocks,
// Hysteria2, etc.) into the gateway Server's routing, sticky-session, health, and session registry.
type gatewayTunnel struct {
	server            *Server
	ctx               context.Context
	spec              ListenerSpec
	natTable          *nat.Table
	udpMu             sync.Mutex
	udpClosed         bool
	udpSessions       map[string]*udpSessionEntry
	udpPendingDials   int
	udpQueueLimit     int
	udpPendingDialCap int
}

func newGatewayTunnel(ctx context.Context, server *Server, spec ListenerSpec) *gatewayTunnel {
	return &gatewayTunnel{
		server:            server,
		ctx:               ctx,
		spec:              spec,
		natTable:          nat.New(),
		udpSessions:       make(map[string]*udpSessionEntry),
		udpQueueLimit:     defaultUDPPendingPerSession,
		udpPendingDialCap: defaultMaxUDPPendingDials,
	}
}

func (t *gatewayTunnel) effectiveQueueLimit() int {
	if t.udpQueueLimit > 0 {
		return t.udpQueueLimit
	}
	return defaultUDPPendingPerSession
}

func (t *gatewayTunnel) effectivePendingDialCap() int {
	if t.udpPendingDialCap > 0 {
		return t.udpPendingDialCap
	}
	return defaultMaxUDPPendingDials
}

func (t *gatewayTunnel) NatTable() constant.NatTable {
	return t.natTable
}

func (t *gatewayTunnel) removeUDPEntry(key string, entry *udpSessionEntry) {
	t.udpMu.Lock()
	if t.udpSessions[key] == entry {
		delete(t.udpSessions, key)
	}
	t.udpMu.Unlock()
}

func (t *gatewayTunnel) Close() {
	t.udpMu.Lock()
	t.udpClosed = true
	entries := make([]*udpSessionEntry, 0, len(t.udpSessions))
	for key, entry := range t.udpSessions {
		entries = append(entries, entry)
		delete(t.udpSessions, key)
	}
	t.udpMu.Unlock()
	for _, entry := range entries {
		entry.closeAndDrain()
		<-entry.ready
		entry.mu.Lock()
		cleanup := entry.cleanup
		entry.mu.Unlock()
		if cleanup != nil {
			cleanup()
		}
	}
}

func (t *gatewayTunnel) resolveAccountIdentity(account Account) (routingIdentity, error) {
	if !account.Enabled {
		return routingIdentity{}, errors.New("gateway account is disabled")
	}
	profile, _, found := t.server.profiles.resolve(account.ProfileID)
	if !found {
		return routingIdentity{}, errors.New("gateway account routing profile is unavailable")
	}
	return routingIdentity{
		RawUsername: account.Username,
		ProfileID:   profile.ID,
		ProfileName: profile.Name,
		AccountKey:  "id:" + account.ID,
		Account:     account.EffectiveDisplayName(),
		Extended:    true,
	}, nil
}

func (t *gatewayTunnel) resolveIdentity(inUser string) (routingIdentity, error) {
	inUser = strings.TrimSpace(inUser)
	if inUser != "" && t.server.accounts != nil {
		// Isolate identity lookup namespace by inbound protocol so a username equal to
		// another account's UUID (or ID) can never hijack routing or attribution.
		proto := strings.ToLower(strings.TrimSpace(t.spec.Protocol))
		if proto == ProtocolTUIC {
			account, ok := t.server.accounts.byUUID(inUser)
			if !ok {
				return routingIdentity{}, errors.New("gateway TUIC account was not found")
			}
			return t.resolveAccountIdentity(account)
		}
		if IsMihomoInboundProtocol(proto) {
			account, ok := t.server.accounts.byID(inUser)
			if !ok {
				return routingIdentity{}, errors.New("gateway account was not found")
			}
			return t.resolveAccountIdentity(account)
		}
		if account, ok := t.server.accounts.byID(inUser); ok {
			return t.resolveAccountIdentity(account)
		}
		if account, ok := t.server.accounts.byUsername(inUser); ok {
			return t.resolveAccountIdentity(account)
		}
	}
	identity := defaultRoutingIdentity()
	identity.ProfileID = t.server.defaultProfileID
	if profile, _, ok := t.server.profiles.resolve(identity.ProfileID); ok {
		identity.ProfileName = profile.Name
	}
	return identity, nil
}

func metadataTargetHostPort(metadata *constant.Metadata) (string, uint16, error) {
	if metadata == nil {
		return "", 0, errors.New("missing connection metadata")
	}
	host := strings.TrimSpace(metadata.Host)
	if host == "" && metadata.DstIP.IsValid() {
		host = metadata.DstIP.String()
	}
	if host == "" || metadata.DstPort == 0 {
		return "", 0, errors.New("invalid destination address")
	}
	return host, metadata.DstPort, nil
}

func metadataClientIP(metadata *constant.Metadata, fallback net.Addr) string {
	if metadata != nil && metadata.SrcIP.IsValid() {
		return metadata.SrcIP.String()
	}
	if fallback != nil {
		return clientIP(fallback.String())
	}
	return ""
}

// HandleTCPConn implements constant.Tunnel for blocking TCP connections from mihomo inbounds.
func (t *gatewayTunnel) HandleTCPConn(conn net.Conn, metadata *constant.Metadata) {
	defer func() { _ = conn.Close() }()
	s := t.server
	if !s.beginConnection() {
		return
	}
	defer s.finishConnection()

	session, connCtx, ok := s.registry.registerWithAddress(t.ctx, conn, metadataClientIP(metadata, conn.RemoteAddr()))
	if !ok {
		return
	}
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-connCtx.Done():
			session.close()
		case <-watchDone:
		}
	}()
	established := false
	defer func() {
		close(watchDone)
		if !established {
			s.registry.recordFailure()
		}
		session.close()
		s.registry.remove(session.ID)
	}()

	session.setInbound(s.protocol, "TCP")
	identity, err := t.resolveIdentity(metadata.InUser)
	if err != nil {
		return
	}
	host, port, err := metadataTargetHostPort(metadata)
	if err != nil {
		return
	}
	upstream, release, err := s.dialTarget(connCtx, session, identity, host, port, s.protocol)
	if err != nil {
		return
	}
	defer release()
	defer func() { _ = upstream.Close() }()

	established = true
	s.registry.recordSuccess()
	pumpWithSession(connCtx, session, conn, upstream, s.cfg.IdleTimeoutSeconds, s.cfg.MaxConnectionDurationSeconds)
}

// HandleUDPPacket implements constant.Tunnel for non-blocking UDP packets from mihomo inbounds.
func (t *gatewayTunnel) HandleUDPPacket(packet constant.UDPPacket, metadata *constant.Metadata) {
	if packet == nil || metadata == nil || t.ctx.Err() != nil {
		if packet != nil {
			packet.Drop()
		}
		return
	}
	localAddr := packet.LocalAddr()
	if localAddr == nil {
		packet.Drop()
		return
	}
	host, port, err := metadataTargetHostPort(metadata)
	if err != nil {
		packet.Drop()
		return
	}
	inUser := strings.TrimSpace(metadata.InUser)
	targetKey := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(int(port)))
	key := localAddr.String() + "|" + inUser + "|" + targetKey

	t.udpMu.Lock()
	if t.udpClosed {
		t.udpMu.Unlock()
		packet.Drop()
		return
	}
	if entry, exists := t.udpSessions[key]; exists && entry.inUser == inUser {
		enqueued := entry.enqueue(udpQueuedPacket{packet: packet, metadata: metadata})
		t.udpMu.Unlock()
		if !enqueued {
			packet.Drop()
		}
		return
	}
	if t.udpPendingDials >= t.effectivePendingDialCap() {
		t.udpMu.Unlock()
		packet.Drop()
		return
	}
	if t.server != nil && t.server.cfg.MaxConnections > 0 && len(t.udpSessions) >= t.server.cfg.MaxConnections {
		t.udpMu.Unlock()
		packet.Drop()
		return
	}
	entry := &udpSessionEntry{
		inUser: inUser,
		ready:  make(chan struct{}),
		sendCh: make(chan udpQueuedPacket, t.effectiveQueueLimit()),
		done:   make(chan struct{}),
	}
	t.udpSessions[key] = entry
	t.udpPendingDials++
	t.udpMu.Unlock()

	go t.runUDPSession(key, entry, packet, metadata)
}

func (t *gatewayTunnel) runUDPSession(key string, entry *udpSessionEntry, firstPacket constant.UDPPacket, firstMetadata *constant.Metadata) {
	defer close(entry.done)

	pc, connCtx, session, nodeRelease, err := t.openUDPSession(firstPacket, firstMetadata)

	t.udpMu.Lock()
	if t.udpPendingDials > 0 {
		t.udpPendingDials--
	}
	t.udpMu.Unlock()

	if err != nil || pc == nil {
		firstPacket.Drop()
		t.removeUDPEntry(key, entry)
		entry.closeAndDrain()
		close(entry.ready)
		return
	}

	var stopOnce sync.Once
	stopIO := func() {
		stopOnce.Do(func() {
			t.removeUDPEntry(key, entry)
			entry.closeAndDrain()
			_ = pc.Close()
			session.close()
		})
	}
	entry.mu.Lock()
	entry.cleanup = stopIO
	alreadyClosed := entry.closed
	entry.mu.Unlock()
	close(entry.ready)

	finalize := func() {
		stopIO()
		if nodeRelease != nil {
			nodeRelease()
		}
		t.server.registry.remove(session.ID)
		t.server.finishConnection()
	}

	if alreadyClosed || connCtx.Err() != nil {
		firstPacket.Drop()
		finalize()
		return
	}

	// Start cancellation watcher BEFORE the first WriteTo so admin close or shutdown
	// immediately closes pc and unblocks even a stalled first packet write.
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-connCtx.Done():
			stopIO()
		case <-watchDone:
		}
	}()

	writeBack := nat.NewWriteBackProxy(firstPacket)
	var respWg sync.WaitGroup
	respWg.Add(1)
	go func() {
		defer respWg.Done()
		t.pumpUDPResponses(connCtx, pc, writeBack, session, stopIO)
	}()

	t.writeUDPPacket(pc, session, firstPacket, firstMetadata)
	firstPacket.Drop()

	for item := range entry.sendCh {
		if connCtx.Err() != nil {
			if item.packet != nil {
				item.packet.Drop()
			}
			continue
		}
		if item.packet != nil {
			t.writeUDPPacket(pc, session, item.packet, item.metadata)
			item.packet.Drop()
		}
	}

	// Wake up pumpUDPResponses if the send loop terminated first, then wait for
	// both I/O loops to finish updating byte counters before removing the session.
	stopIO()
	respWg.Wait()
	close(watchDone)
	finalize()
}

func (t *gatewayTunnel) openUDPSession(packet constant.UDPPacket, metadata *constant.Metadata) (constant.PacketConn, context.Context, *connectionInfo, func(), error) {
	s := t.server
	if !s.beginConnection() {
		return nil, nil, nil, nil, errors.New("server is closing")
	}
	session, connCtx, ok := s.registry.registerWithAddress(t.ctx, nil, metadataClientIP(metadata, packet.LocalAddr()))
	if !ok {
		s.finishConnection()
		return nil, nil, nil, nil, errors.New("connection limit reached")
	}
	session.setInbound(s.protocol, "UDP")

	identity, err := t.resolveIdentity(metadata.InUser)
	if err != nil {
		s.registry.recordFailure()
		session.close()
		s.registry.remove(session.ID)
		s.finishConnection()
		return nil, nil, nil, nil, err
	}
	host, port, err := metadataTargetHostPort(metadata)
	if err != nil {
		s.registry.recordFailure()
		session.close()
		s.registry.remove(session.ID)
		s.finishConnection()
		return nil, nil, nil, nil, err
	}

	pc, nodeRelease, err := s.dialPacketTarget(connCtx, session, identity, host, port, s.protocol)
	if err != nil {
		s.registry.recordFailure()
		session.close()
		s.registry.remove(session.ID)
		s.finishConnection()
		return nil, nil, nil, nil, err
	}

	s.registry.recordSuccess()
	return pc, connCtx, session, nodeRelease, nil
}

func (t *gatewayTunnel) writeUDPPacket(pc constant.PacketConn, session *connectionInfo, packet constant.UDPPacket, metadata *constant.Metadata) {
	targetAddr := udpDestinationAddr(metadata)
	if targetAddr == nil {
		return
	}
	_ = pc.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
	n, err := pc.WriteTo(packet.Data(), targetAddr)
	if err == nil && n > 0 && session != nil {
		session.UploadBytes.Add(int64(n))
		session.touch()
	}
}

func (t *gatewayTunnel) pumpUDPResponses(connCtx context.Context, pc constant.PacketConn, wb constant.WriteBackProxy, session *connectionInfo, stopIO func()) {
	defer stopIO()

	idleTimeout := defaultUDPIdleTimeout
	if t.server.cfg.IdleTimeoutSeconds > 0 {
		configured := time.Duration(t.server.cfg.IdleTimeoutSeconds) * time.Second
		if configured < idleTimeout {
			idleTimeout = configured
		}
	}
	var maxDeadline time.Time
	if t.server.cfg.MaxConnectionDurationSeconds > 0 {
		maxDeadline = time.Now().Add(time.Duration(t.server.cfg.MaxConnectionDurationSeconds) * time.Second)
	}
	buf := make([]byte, udpReadBufferSize)
	for {
		if connCtx.Err() != nil {
			return
		}
		now := time.Now()
		if !maxDeadline.IsZero() && !now.Before(maxDeadline) {
			return
		}
		lastAct := session.lastActivity()
		if lastAct.IsZero() {
			lastAct = now
		}
		idleDeadline := lastAct.Add(idleTimeout)
		if !now.Before(idleDeadline) {
			return
		}
		deadline := idleDeadline
		if !maxDeadline.IsZero() && maxDeadline.Before(deadline) {
			deadline = maxDeadline
		}
		_ = pc.SetReadDeadline(deadline)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && connCtx.Err() == nil {
				// Re-check bidirectional LastActivity (upload traffic may have refreshed it).
				now = time.Now()
				if (!maxDeadline.IsZero() && !now.Before(maxDeadline)) || time.Since(session.lastActivity()) >= idleTimeout {
					return
				}
				continue
			}
			return
		}
		if n > 0 {
			session.DownloadBytes.Add(int64(n))
			session.touch()
			if _, wbErr := wb.WriteBack(buf[:n], addr); wbErr != nil {
				return
			}
		}
	}
}

func udpDestinationAddr(metadata *constant.Metadata) net.Addr {
	if metadata == nil {
		return nil
	}
	if metadata.DstIP.IsValid() {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(metadata.DstIP, metadata.DstPort))
	}
	if ip := net.ParseIP(strings.TrimSpace(metadata.Host)); ip != nil {
		return &net.UDPAddr{IP: ip, Port: int(metadata.DstPort)}
	}
	if strings.TrimSpace(metadata.Host) != "" && metadata.DstPort > 0 {
		return &domainUDPAddr{host: strings.TrimSpace(metadata.Host), port: metadata.DstPort}
	}
	return nil
}

type domainUDPAddr struct {
	host string
	port uint16
}

func (a *domainUDPAddr) Network() string { return "udp" }
func (a *domainUDPAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }
