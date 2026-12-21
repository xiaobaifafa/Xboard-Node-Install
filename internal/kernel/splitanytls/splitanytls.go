package splitanytls

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
	"github.com/xtls/reality"
	"golang.org/x/time/rate"
)

const (
	defaultMaxConns        = 4096
	defaultMaxPreAuthConns = transport.DefaultMaxPreAuthGlobal
	defaultMaxPreAuthPerIP = transport.DefaultMaxPreAuthPerIP
	defaultReplayTTL       = 120 * time.Second
	defaultReplayMaxEntry  = 200000
	globalDeviceStateTTL   = 60 * time.Second
)

type trafficCounter struct {
	up   atomic.Int64
	down atomic.Int64
}

type userLimiterSlot struct {
	lim atomic.Pointer[rate.Limiter]
}

// LocalPeerUsesReality inspects local override/cache policy files to determine
// whether the local peer is configured for REALITY mode.
func LocalPeerUsesReality(kcfg config.KernelConfig) bool {
	return LocalPeerUsesRealityWithSpec(kcfg, nil)
}

// LocalPeerUsesRealityWithSpec inspects panel policy (if present), override
// file, and cache file in read-only precedence order without mutating cache
// files on disk.
func LocalPeerUsesRealityWithSpec(kcfg config.KernelConfig, nodeConfig *model.NodeSpec) bool {
	peerID := kcfg.SplitPeerID
	if peerID == 0 {
		peerID = protocol.PeerA
	}
	panelPolicy := extractSplitPolicyJSON(nodeConfig)
	return requestedPeerSecurityMode(panelPolicy, kcfg.SplitPolicyFile, kcfg.SplitPolicyCache, peerID) == "reality"
}

func requestedPeerSecurityMode(panelJSON []byte, overrideFile, cacheFile string, peerID uint8) string {
	if mode := protocol.RequestedPeerSecurityMode(panelJSON, peerID); mode != "" {
		return mode
	}
	for _, p := range []string{overrideFile, cacheFile} {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if mode := protocol.RequestedPeerSecurityMode(raw, peerID); mode != "" {
			return mode
		}
	}
	return ""
}

func extractSplitPolicyJSON(nodeConfig *model.NodeSpec) []byte {
	if nodeConfig == nil || nodeConfig.TLSSettings == nil {
		return nil
	}
	raw, ok := nodeConfig.TLSSettings["split_policy"]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		return []byte(v)
	case []byte:
		return v
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		return b
	}
}

func isPrivateOrTunnelIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	// Allow RFC 6598 shared/CGNAT space (100.64.0.0/10) commonly used by WireGuard/Tailscale.
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func validateMeshEndpoint(name, addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || strings.TrimSpace(port) == "" {
		return fmt.Errorf("splitanytls invalid %s %q: must be host:port", name, addr)
	}
	ip := net.ParseIP(host)
	if !isPrivateOrTunnelIP(ip) {
		return fmt.Errorf("splitanytls %s=%q must bind/connect to a private, loopback, or tunnel IP (PeerMesh is unencrypted)", name, addr)
	}
	return nil
}

func normalizeIPString(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func normalizeSourceIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return normalizeIPString(addr.String())
}

func remoteAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

type SplitAnyTLS struct {
	cfg config.KernelConfig

	mu        sync.RWMutex
	running   bool
	ln        net.Listener
	mgr       *session.Manager
	mesh      *transport.PeerMesh
	replay    *protocol.ReplayCache
	runCancel context.CancelFunc

	usersByID map[int]model.UserSpec
	hashToID  map[[16]byte]int
	hashToPSK map[[16]byte][]byte
	traffic   map[int]*trafficCounter
	limiters  map[int]*userLimiterSlot

	// Lock order: aliveMu -> globalMu (never acquire aliveMu while holding globalMu).
	aliveMu  sync.Mutex
	aliveIPs map[int]map[string]int

	globalMu         sync.RWMutex
	globalDevices    map[int]map[string]bool
	globalLastUpdate time.Time

	speedLimitFunc  atomic.Pointer[func(uuid string) *rate.Limiter]
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	connCount atomic.Int64
}

func New(cfg config.KernelConfig) *SplitAnyTLS {
	return &SplitAnyTLS{
		cfg:           cfg,
		usersByID:     make(map[int]model.UserSpec),
		hashToID:      make(map[[16]byte]int),
		hashToPSK:     make(map[[16]byte][]byte),
		traffic:       make(map[int]*trafficCounter),
		limiters:      make(map[int]*userLimiterSlot),
		aliveIPs:      make(map[int]map[string]int),
		globalDevices: make(map[int]map[string]bool),
	}
}

func (s *SplitAnyTLS) Name() string { return "splitanytls" }

func (s *SplitAnyTLS) Protocols() []string {
	return []string{"anytls", "trojan", "vless", "vmess", "shadowsocks", "split-anytls"}
}

func (s *SplitAnyTLS) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:   true,
		DeviceLimit:         true,
		BuiltInTrafficStats: true,
		AliveIPTracking:     true,
		ForceCloseUser:      true,
	}
}

func (s *SplitAnyTLS) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tlsCert kernel.TLSCert) error {
	if nodeConfig == nil {
		return fmt.Errorf("splitanytls node config is nil")
	}
	s.Stop()

	peerID := s.cfg.SplitPeerID
	if peerID == 0 {
		peerID = protocol.PeerA
	}

	panelPolicy := extractSplitPolicyJSON(nodeConfig)
	expectedMode := requestedPeerSecurityMode(panelPolicy, s.cfg.SplitPolicyFile, s.cfg.SplitPolicyCache, peerID)
	pol, polSource, polWarn := protocol.LoadSplitPolicyWithFallback(panelPolicy, s.cfg.SplitPolicyFile, s.cfg.SplitPolicyCache)
	if polWarn != nil {
		nlog.Core().Warn("splitanytls policy warning, using fallback", "source", polSource, "error", polWarn)
	}
	peerPol, ok := pol.Peer(peerID)
	if !ok {
		return fmt.Errorf("splitanytls invalid split_peer_id %d (expected 1 or 2)", peerID)
	}

	secMode := peerPol.NormalizedSecurityMode()
	if nodeConfig.TLS == 2 {
		secMode = "reality"
	}
	if expectedMode == "reality" && secMode != "reality" {
		if polWarn != nil {
			return fmt.Errorf("splitanytls refusing silent downgrade from reality to %s (policy_source=%s): %w", secMode, polSource, polWarn)
		}
		return fmt.Errorf("splitanytls refusing silent downgrade from reality to %s (policy_source=%s)", secMode, polSource)
	}

	if strings.TrimSpace(s.cfg.SplitMeshListen) != "" {
		if err := validateMeshEndpoint("split_mesh_listen", s.cfg.SplitMeshListen); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.cfg.SplitMeshRemote) != "" {
		if err := validateMeshEndpoint("split_mesh_remote", s.cfg.SplitMeshRemote); err != nil {
			return err
		}
	}

	fallbackTarget := strings.TrimSpace(peerPol.TLS.Fallback)
	if fallbackTarget == "" {
		fallbackTarget = strings.TrimSpace(s.cfg.SplitFallback)
	}

	var (
		ln        net.Listener
		mesh      *transport.PeerMesh
		mgr       *session.Manager
		replay    *protocol.ReplayCache
		runCancel context.CancelFunc
		started   bool
	)
	defer func() {
		if started {
			return
		}
		if runCancel != nil {
			runCancel()
		}
		if ln != nil {
			_ = ln.Close()
		}
		if mesh != nil {
			_ = mesh.Close()
		}
		if mgr != nil {
			mgr.Close()
		}
		if replay != nil {
			replay.Close()
		}
	}()

	replay = protocol.NewReplayCache(defaultReplayTTL, defaultReplayMaxEntry)
	mgr = session.NewManager(session.ManagerConfig{
		LocalPeerID:  peerID,
		Padding:      pol.Padding,
		SessionIdle:  time.Duration(pol.Session.IdleTTLSec) * time.Second,
		DownBufBytes: pol.Session.DownBufBytes,
		OnTraffic:    s.recordTraffic,
	})

	var err error
	if strings.TrimSpace(s.cfg.SplitMeshListen) != "" || strings.TrimSpace(s.cfg.SplitMeshRemote) != "" {
		mesh, err = transport.NewPeerMeshWithSecret(
			s.cfg.SplitMeshListen,
			s.cfg.SplitMeshRemote,
			[]byte(s.cfg.SplitMeshSecret),
			mgr.HandleMeshFrame,
		)
		if err != nil {
			return fmt.Errorf("init peer mesh failed: %w", err)
		}
		mgr.SetMesh(mesh)
		if err := mesh.Start(); err != nil {
			return fmt.Errorf("start peer mesh failed: %w", err)
		}
	}

	listenIP := nodeConfig.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr := net.JoinHostPort(listenIP, strconv.Itoa(nodeConfig.ServerPort))

	var realityCfg *reality.Config
	if secMode == "reality" {
		if err := pol.ValidatePeerServer(peerID); err != nil {
			return fmt.Errorf("invalid reality policy: %w", err)
		}
		realityCfg, err = transport.BuildRealityServerConfig(peerPol.Reality)
		if err != nil {
			return err
		}
		reality.DetectPostHandshakeRecordsLens(realityCfg)
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("reality listen on %s failed: %w", addr, err)
		}
	} else {
		if !tlsCert.HasCert() {
			return fmt.Errorf("splitanytls tls mode requires a valid TLS certificate")
		}
		cert, certErr := tls.X509KeyPair(tlsCert.CertPEM, tlsCert.KeyPEM)
		if certErr != nil {
			return fmt.Errorf("load tls cert failed: %w", certErr)
		}
		ln, err = tls.Listen("tcp", addr, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			return fmt.Errorf("tls listen on %s failed: %w", addr, err)
		}
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runCancel = cancel

	s.mu.Lock()
	s.usersByID = make(map[int]model.UserSpec, len(users))
	s.hashToID = make(map[[16]byte]int, len(users))
	s.hashToPSK = make(map[[16]byte][]byte, len(users))
	s.traffic = make(map[int]*trafficCounter, len(users))
	if s.limiters == nil {
		s.limiters = make(map[int]*userLimiterSlot, len(users))
	}
	for _, u := range users {
		psk := []byte(u.UUID)
		h := protocol.DeriveUserHash(psk)
		s.usersByID[u.ID] = u
		s.hashToID[h] = u.ID
		s.hashToPSK[h] = psk
		s.traffic[u.ID] = &trafficCounter{}
		if _, exists := s.limiters[u.ID]; !exists {
			s.limiters[u.ID] = &userLimiterSlot{}
		}
	}
	s.ln = ln
	s.mgr = mgr
	s.mesh = mesh
	s.replay = replay
	s.runCancel = runCancel
	s.running = true
	s.mu.Unlock()

	s.refreshAllLimiters()
	started = true

	nlog.Core().Info("splitanytls started",
		"peer", peerID,
		"mode", secMode,
		"policy_source", polSource,
		"addr", ln.Addr().String(),
		"role_mode", pol.Scheduler.RoleMode,
		"strict_peer_binding", s.cfg.SplitStrictPeerBinding,
	)

	go s.acceptLoop(runCtx, ln, mgr, replay, realityCfg, fallbackTarget, peerID, s.cfg.SplitStrictPeerBinding)
	return nil
}

func (s *SplitAnyTLS) acceptLoop(
	runCtx context.Context,
	ln net.Listener,
	mgr *session.Manager,
	replay *protocol.ReplayCache,
	realityCfg *reality.Config,
	fallbackTarget string,
	peerID uint8,
	strictPeerBinding bool,
) {
	preAuthGuard := transport.NewPreAuthGuard(defaultMaxPreAuthConns, defaultMaxPreAuthPerIP)
	connSem := make(chan struct{}, defaultMaxConns)

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		releasePreAuth, ok := preAuthGuard.Acquire(conn.RemoteAddr())
		if !ok {
			_ = conn.Close()
			continue
		}

		go s.handleAcceptedConn(runCtx, conn, releasePreAuth, mgr, replay, realityCfg, fallbackTarget, peerID, strictPeerBinding, connSem)
	}
}

func (s *SplitAnyTLS) handleAcceptedConn(
	runCtx context.Context,
	c net.Conn,
	releasePreAuth func(),
	mgr *session.Manager,
	replay *protocol.ReplayCache,
	realityCfg *reality.Config,
	fallbackTarget string,
	peerID uint8,
	strictPeerBinding bool,
	connSem chan struct{},
) {
	defer releasePreAuth()
	if realityCfg != nil {
		rConn, rErr := transport.AcceptRealityServer(runCtx, c, realityCfg, 0, 0)
		if rErr != nil {
			nlog.Core().Debug("splitanytls reality handshake failed", "remote", remoteAddrString(c.RemoteAddr()), "error", rErr)
			return
		}
		c = rConn
	}
	auth, err := transport.PeekAuthOrFallbackForPeerStrict(
		c,
		fallbackTarget,
		peerID,
		strictPeerBinding,
		s.lookupPSK,
		replay.CheckAndRecordForUser,
	)
	releasePreAuth()
	if err != nil {
		nlog.Core().Debug("splitanytls auth/fallback failed", "remote", remoteAddrString(c.RemoteAddr()), "error", err)
		return
	}

	select {
	case connSem <- struct{}{}:
	default:
		_ = c.Close()
		return
	}
	defer func() { <-connSem }()

	uid, ip, limSlot, allowed := s.tryAcquireDeviceSlot(auth.UserHash, c.RemoteAddr())
	if !allowed {
		_ = c.Close()
		return
	}
	if uid != 0 && ip != "" {
		defer s.trackAliveEnd(uid, ip)
	}

	s.connCount.Add(1)
	defer s.connCount.Add(-1)

	if limSlot != nil {
		c = newRateLimitedConn(c, limSlot, runCtx)
	}
	mgr.HandleClientConn(c, auth)
}

func (s *SplitAnyTLS) lookupPSK(hash [16]byte) ([]byte, bool) {
	s.mu.RLock()
	psk, ok := s.hashToPSK[hash]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return bytes.Clone(psk), true
}

func (s *SplitAnyTLS) recordTraffic(userHash [16]byte, up, down int64) {
	s.mu.RLock()
	uid, ok := s.hashToID[userHash]
	var c *trafficCounter
	if ok {
		c = s.traffic[uid]
	}
	s.mu.RUnlock()
	if c == nil {
		return
	}
	if up > 0 {
		c.up.Add(up)
	}
	if down > 0 {
		c.down.Add(down)
	}
}

// tryAcquireDeviceSlot atomically checks the user's device limit (combining
// local alive IPs with fresh multi-node global state) and registers sourceIP
// under aliveMu so concurrent connections from distinct IPs cannot race past
// the limit. Same-IP multi-channel connections (RoleUp/RoleDown/rotation) are
// always admitted once the IP is active.
func (s *SplitAnyTLS) tryAcquireDeviceSlot(userHash [16]byte, remote net.Addr) (uid int, ip string, slot *userLimiterSlot, allowed bool) {
	s.mu.RLock()
	uid, ok := s.hashToID[userHash]
	var uuid string
	if ok {
		uuid = s.usersByID[uid].UUID
		slot = s.limiters[uid]
	}
	s.mu.RUnlock()
	if !ok || uid == 0 {
		return 0, "", nil, false
	}

	ip = normalizeSourceIP(remote)
	if ip == "" {
		return uid, "", slot, true
	}

	limit := 0
	hasLimit := false
	if fnPtr := s.deviceLimitFunc.Load(); fnPtr != nil && *fnPtr != nil && uuid != "" {
		limit, hasLimit = (*fnPtr)(uuid)
	}

	s.aliveMu.Lock()
	defer s.aliveMu.Unlock()

	localIPs := s.aliveIPs[uid]
	if localIPs != nil && localIPs[ip] > 0 {
		localIPs[ip]++
		return uid, ip, slot, true
	}

	if hasLimit && limit > 0 {
		s.globalMu.RLock()
		globalFresh := !s.globalLastUpdate.IsZero() && time.Since(s.globalLastUpdate) <= globalDeviceStateTTL
		globalIPs := s.globalDevices[uid]
		knownGlobal := globalFresh && globalIPs != nil && globalIPs[ip]
		distinct := len(localIPs)
		if globalFresh && len(globalIPs) > 0 && !knownGlobal {
			for gip := range globalIPs {
				if localIPs == nil || localIPs[gip] == 0 {
					distinct++
				}
			}
		}
		s.globalMu.RUnlock()

		if !knownGlobal && distinct >= limit {
			nlog.Core().Info("splitanytls: device limit gate-keep, rejecting connection",
				"user_id", uid, "ip", ip, "active_ips", distinct, "limit", limit)
			return 0, "", nil, false
		}
	}

	if localIPs == nil {
		localIPs = make(map[string]int)
		s.aliveIPs[uid] = localIPs
	}
	localIPs[ip]++
	return uid, ip, slot, true
}

func (s *SplitAnyTLS) trackAliveEnd(uid int, ip string) {
	s.aliveMu.Lock()
	if m := s.aliveIPs[uid]; m != nil {
		if m[ip] <= 1 {
			delete(m, ip)
		} else {
			m[ip]--
		}
		if len(m) == 0 {
			delete(s.aliveIPs, uid)
		}
	}
	s.aliveMu.Unlock()
}

func (s *SplitAnyTLS) Stop() {
	s.mu.Lock()
	ln := s.ln
	mesh := s.mesh
	mgr := s.mgr
	replay := s.replay
	runCancel := s.runCancel
	s.ln = nil
	s.mesh = nil
	s.mgr = nil
	s.replay = nil
	s.runCancel = nil
	s.running = false
	s.mu.Unlock()

	if runCancel != nil {
		runCancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if mesh != nil {
		_ = mesh.Close()
	}
	if mgr != nil {
		mgr.Close()
	}
	if replay != nil {
		replay.Close()
	}
}

func (s *SplitAnyTLS) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *SplitAnyTLS) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tlsCert kernel.TLSCert) error {
	return s.Start(nodeConfig, users, tlsCert)
}

func (s *SplitAnyTLS) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	var revoked [][16]byte
	added := 0
	for _, u := range users {
		if old, exists := s.usersByID[u.ID]; exists {
			if old.UUID == u.UUID {
				// Refresh user metadata (e.g. speed/device limits) even if UUID is unchanged.
				s.usersByID[u.ID] = u
				continue
			}
			oldHash := protocol.DeriveUserHash([]byte(old.UUID))
			delete(s.hashToID, oldHash)
			delete(s.hashToPSK, oldHash)
			revoked = append(revoked, oldHash)
		}
		psk := []byte(u.UUID)
		h := protocol.DeriveUserHash(psk)
		s.usersByID[u.ID] = u
		s.hashToID[h] = u.ID
		s.hashToPSK[h] = psk
		if _, ok := s.traffic[u.ID]; !ok {
			s.traffic[u.ID] = &trafficCounter{}
		}
		if _, ok := s.limiters[u.ID]; !ok {
			s.limiters[u.ID] = &userLimiterSlot{}
		}
		added++
	}
	mgr := s.mgr
	s.mu.Unlock()

	if mgr != nil && len(revoked) > 0 {
		mgr.RevokeUsers(revoked)
	}
	s.refreshAllLimiters()
	return added, nil
}

func (s *SplitAnyTLS) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	var revoked [][16]byte
	removed := 0
	for _, u := range users {
		old, exists := s.usersByID[u.ID]
		if !exists {
			continue
		}
		h := protocol.DeriveUserHash([]byte(old.UUID))
		delete(s.usersByID, u.ID)
		delete(s.hashToID, h)
		delete(s.hashToPSK, h)
		if slot, ok := s.limiters[u.ID]; ok {
			slot.lim.Store(nil)
			delete(s.limiters, u.ID)
		}
		revoked = append(revoked, h)
		removed++
	}
	mgr := s.mgr
	s.mu.Unlock()

	if mgr != nil && len(revoked) > 0 {
		mgr.RevokeUsers(revoked)
	}
	return removed, nil
}

func (s *SplitAnyTLS) UpdateUsers(users []model.UserSpec) (int, int, error) {
	s.mu.RLock()
	oldList := make([]model.UserSpec, 0, len(s.usersByID))
	for _, u := range s.usersByID {
		oldList = append(oldList, u)
	}
	s.mu.RUnlock()

	toAdd, toRemove := kernel.UserDiff(oldList, users)
	removed, _ := s.RemoveUsers(toRemove)
	added, _ := s.AddUsers(toAdd)

	// Sync metadata (such as updated SpeedLimit/DeviceLimit) for unchanged UUIDs.
	s.mu.Lock()
	for _, u := range users {
		if _, exists := s.usersByID[u.ID]; exists {
			s.usersByID[u.ID] = u
		}
	}
	s.mu.Unlock()

	s.refreshAllLimiters()
	return added, removed, nil
}

func (s *SplitAnyTLS) GetUserTraffic(ctx context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	s.mu.RLock()
	traffic := make(map[int][2]int64, len(s.traffic))
	for uid, c := range s.traffic {
		up, down := c.up.Load(), c.down.Load()
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}
	}
	s.mu.RUnlock()

	s.aliveMu.Lock()
	alive := make(map[int]map[string]bool, len(s.aliveIPs))
	for uid, ips := range s.aliveIPs {
		set := make(map[string]bool, len(ips))
		for ip := range ips {
			set[ip] = true
		}
		alive[uid] = set
	}
	s.aliveMu.Unlock()

	return traffic, alive, int(s.connCount.Load()), nil
}

func (s *SplitAnyTLS) CloseConnection(ctx context.Context, connID string) error { return nil }

func (s *SplitAnyTLS) CloseUserConnections(ctx context.Context, uuid string) error {
	s.mu.RLock()
	mgr := s.mgr
	s.mu.RUnlock()
	if mgr != nil && uuid != "" {
		h := protocol.DeriveUserHash([]byte(uuid))
		mgr.RevokeUsers([][16]byte{h})
	}
	return nil
}

func (s *SplitAnyTLS) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.speedLimitFunc.Store(&fn)
	s.refreshAllLimiters()
}

func (s *SplitAnyTLS) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.deviceLimitFunc.Store(&fn)
}

func (s *SplitAnyTLS) UpdateGlobalDevices(users map[int][]string) {
	s.globalMu.Lock()
	next := make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		if len(ips) == 0 {
			continue
		}
		m := make(map[string]bool, len(ips))
		for _, rawIP := range ips {
			if ip := normalizeIPString(rawIP); ip != "" {
				m[ip] = true
			}
		}
		if len(m) > 0 {
			next[uid] = m
		}
	}
	s.globalDevices = next
	s.globalLastUpdate = time.Now()
	s.globalMu.Unlock()
}

func (s *SplitAnyTLS) ClearGlobalDevices() {
	s.globalMu.Lock()
	s.globalDevices = make(map[int]map[string]bool)
	s.globalLastUpdate = time.Time{}
	s.globalMu.Unlock()
}

func (s *SplitAnyTLS) refreshAllLimiters() {
	type entry struct {
		uuid string
		slot *userLimiterSlot
	}
	s.mu.RLock()
	list := make([]entry, 0, len(s.usersByID))
	for uid, u := range s.usersByID {
		if slot := s.limiters[uid]; slot != nil {
			list = append(list, entry{uuid: u.UUID, slot: slot})
		}
	}
	s.mu.RUnlock()

	var lookup func(string) *rate.Limiter
	if fnPtr := s.speedLimitFunc.Load(); fnPtr != nil {
		lookup = *fnPtr
	}
	for _, item := range list {
		if lookup == nil || item.uuid == "" {
			item.slot.lim.Store(nil)
		} else {
			item.slot.lim.Store(lookup(item.uuid))
		}
	}
}

// rateLimitedConn enforces dynamic per-user bandwidth limits on authenticated
// Split-AnyTLS connections without locking on the unlimited/fast path.
type rateLimitedConn struct {
	net.Conn
	slot *userLimiterSlot
	ctx  context.Context

	closeOnce sync.Once
	closedCh  chan struct{}

	dlMu      sync.Mutex
	readDL    time.Time
	writeDL   time.Time
	readWake  chan struct{}
	writeWake chan struct{}
}

func newRateLimitedConn(conn net.Conn, slot *userLimiterSlot, ctx context.Context) *rateLimitedConn {
	if ctx == nil {
		ctx = context.Background()
	}
	return &rateLimitedConn{
		Conn:      conn,
		slot:      slot,
		ctx:       ctx,
		closedCh:  make(chan struct{}),
		readWake:  make(chan struct{}),
		writeWake: make(chan struct{}),
	}
}

func (c *rateLimitedConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
	return c.Conn.Close()
}

func (c *rateLimitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *rateLimitedConn) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	c.writeDL = t
	close(c.readWake)
	c.readWake = make(chan struct{})
	close(c.writeWake)
	c.writeWake = make(chan struct{})
	c.dlMu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *rateLimitedConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	close(c.readWake)
	c.readWake = make(chan struct{})
	c.dlMu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *rateLimitedConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDL = t
	close(c.writeWake)
	c.writeWake = make(chan struct{})
	c.dlMu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *rateLimitedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Read(p)
	}
	if c.slot != nil {
		if lim := c.slot.lim.Load(); lim != nil {
			if burst := lim.Burst(); burst > 0 && len(p) > burst {
				p = p[:burst]
			}
		}
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if waitErr := c.waitTokens(n, false); waitErr != nil {
			if err != nil {
				return n, err
			}
			return n, waitErr
		}
	}
	return n, err
}

func (c *rateLimitedConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Write(p)
	}
	if c.slot == nil || c.slot.lim.Load() == nil {
		return c.Conn.Write(p)
	}
	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if lim := c.slot.lim.Load(); lim != nil {
			if burst := lim.Burst(); burst > 0 && chunkLen > burst {
				chunkLen = burst
			}
			if err := c.waitTokens(chunkLen, true); err != nil {
				return total, err
			}
		}
		n, err := c.Conn.Write(p[:chunkLen])
		total += n
		if err != nil {
			return total, err
		}
		if n <= 0 {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	return total, nil
}

func (c *rateLimitedConn) waitTokens(remaining int, isWrite bool) error {
	if remaining <= 0 || c.slot == nil {
		return nil
	}
	lim := c.slot.lim.Load()
	if lim == nil {
		return nil
	}
	// Fast path: tokens immediately available, zero mutex and zero timer allocation.
	if lim.AllowN(time.Now(), remaining) {
		return nil
	}

	for remaining > 0 {
		select {
		case <-c.closedCh:
			return net.ErrClosed
		case <-c.ctx.Done():
			return net.ErrClosed
		default:
		}

		lim = c.slot.lim.Load()
		if lim == nil {
			return nil
		}
		burst := lim.Burst()
		if burst <= 0 {
			return net.ErrClosed
		}
		step := remaining
		if step > burst {
			step = burst
		}

		c.dlMu.Lock()
		var dl time.Time
		var wakeCh chan struct{}
		if isWrite {
			dl = c.writeDL
			wakeCh = c.writeWake
		} else {
			dl = c.readDL
			wakeCh = c.readWake
		}
		c.dlMu.Unlock()

		now := time.Now()
		if !dl.IsZero() && !now.Before(dl) {
			return os.ErrDeadlineExceeded
		}

		resv := lim.ReserveN(now, step)
		if !resv.OK() {
			if lim.Burst() < step {
				// Burst shrunk concurrently; re-chunk on next iteration.
				continue
			}
			// Limit is 0 (no refill); block until deadline, close, or context cancel.
			var dlTimer *time.Timer
			var dlC <-chan time.Time
			if !dl.IsZero() {
				dlTimer = time.NewTimer(dl.Sub(now))
				dlC = dlTimer.C
			}
			select {
			case <-dlC:
				return os.ErrDeadlineExceeded
			case <-wakeCh:
				if dlTimer != nil {
					dlTimer.Stop()
				}
				continue
			case <-c.closedCh:
				if dlTimer != nil {
					dlTimer.Stop()
				}
				return net.ErrClosed
			case <-c.ctx.Done():
				if dlTimer != nil {
					dlTimer.Stop()
				}
				return net.ErrClosed
			}
		}

		delay := resv.DelayFrom(now)
		if delay <= 0 {
			remaining -= step
			continue
		}

		var dlTimer *time.Timer
		var dlC <-chan time.Time
		if !dl.IsZero() {
			rem := dl.Sub(now)
			if rem <= 0 {
				resv.CancelAt(now)
				return os.ErrDeadlineExceeded
			}
			dlTimer = time.NewTimer(rem)
			dlC = dlTimer.C
		}

		tokTimer := time.NewTimer(delay)
		select {
		case <-tokTimer.C:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			remaining -= step
		case <-dlC:
			tokTimer.Stop()
			resv.Cancel()
			return os.ErrDeadlineExceeded
		case <-wakeCh:
			tokTimer.Stop()
			if dlTimer != nil {
				dlTimer.Stop()
			}
			resv.Cancel()
		case <-c.closedCh:
			tokTimer.Stop()
			if dlTimer != nil {
				dlTimer.Stop()
			}
			resv.Cancel()
			return net.ErrClosed
		case <-c.ctx.Done():
			tokTimer.Stop()
			if dlTimer != nil {
				dlTimer.Stop()
			}
			resv.Cancel()
			return net.ErrClosed
		}
	}
	return nil
}
