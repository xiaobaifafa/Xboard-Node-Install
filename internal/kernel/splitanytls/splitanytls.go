package splitanytls

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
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

type trafficCounter struct {
	up   atomic.Int64
	down atomic.Int64
}

type replayKey struct {
	user  [16]byte
	nonce [16]byte
}

type simpleReplayCache struct {
	mu      sync.Mutex
	entries map[replayKey]time.Time
}

func newSimpleReplayCache() *simpleReplayCache {
	return &simpleReplayCache{entries: make(map[replayKey]time.Time)}
}

func (r *simpleReplayCache) CheckAndRecord(userHash, nonce [16]byte) bool {
	now := time.Now()
	k := replayKey{user: userHash, nonce: nonce}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) > 65536 {
		for ek, exp := range r.entries {
			if now.After(exp) {
				delete(r.entries, ek)
			}
		}
	}
	if exp, ok := r.entries[k]; ok && now.Before(exp) {
		return false
	}
	r.entries[k] = now.Add(5 * time.Minute)
	return true
}

func LocalPeerUsesReality(kcfg config.KernelConfig) bool {
	pol, _, _ := protocol.LoadSplitPolicyWithFallback(nil, kcfg.SplitPolicyFile, kcfg.SplitPolicyCache)
	peerID := kcfg.SplitPeerID
	if peerID == 0 {
		peerID = protocol.PeerA
	}
	peer, ok := pol.Peer(peerID)
	return ok && peer.NormalizedSecurityMode() == "reality"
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

type SplitAnyTLS struct {
	cfg config.KernelConfig

	mu          sync.RWMutex
	running     bool
	ln          net.Listener
	mgr         *session.Manager
	mesh        *transport.PeerMesh
	replay      *simpleReplayCache
	realityStop context.CancelFunc

	usersByID map[int]model.UserSpec
	hashToID  map[[16]byte]int
	hashToPSK map[[16]byte][]byte
	traffic   map[int]*trafficCounter

	aliveMu  sync.Mutex
	aliveIPs map[int]map[string]int

	connCount atomic.Int64
}

func New(cfg config.KernelConfig) *SplitAnyTLS {
	return &SplitAnyTLS{
		cfg:       cfg,
		usersByID: make(map[int]model.UserSpec),
		hashToID:  make(map[[16]byte]int),
		hashToPSK: make(map[[16]byte][]byte),
		traffic:   make(map[int]*trafficCounter),
		aliveIPs:  make(map[int]map[string]int),
	}
}

func (s *SplitAnyTLS) Name() string { return "splitanytls" }

func (s *SplitAnyTLS) Protocols() []string {
	return []string{"anytls", "trojan", "vless", "vmess", "shadowsocks", "split-anytls"}
}

func (s *SplitAnyTLS) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		BuiltInTrafficStats: true,
		AliveIPTracking:     true,
		ForceCloseUser:      true,
	}
}

func (s *SplitAnyTLS) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tlsCert kernel.TLSCert) error {
	s.Stop()

	peerID := s.cfg.SplitPeerID
	if peerID == 0 {
		peerID = protocol.PeerA
	}

	panelPolicy := extractSplitPolicyJSON(nodeConfig)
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

	if s.cfg.SplitMeshListen != "" {
		if host, _, err := net.SplitHostPort(s.cfg.SplitMeshListen); err == nil {
			ip := net.ParseIP(host)
			if host == "" || host == "0.0.0.0" || host == "::" || (ip != nil && !ip.IsPrivate() && !ip.IsLoopback()) {
				nlog.Core().Warn("splitanytls mesh_listen is not bound to a WireGuard/private IP; PeerMesh frames are not encrypted", "listen", s.cfg.SplitMeshListen)
			}
		}
	}

	fallbackTarget := strings.TrimSpace(peerPol.TLS.Fallback)
	if fallbackTarget == "" {
		fallbackTarget = strings.TrimSpace(s.cfg.SplitFallback)
	}

	replay := newSimpleReplayCache()
	s.mu.Lock()
	s.usersByID = make(map[int]model.UserSpec, len(users))
	s.hashToID = make(map[[16]byte]int, len(users))
	s.hashToPSK = make(map[[16]byte][]byte, len(users))
	s.traffic = make(map[int]*trafficCounter, len(users))
	for _, u := range users {
		psk := []byte(u.UUID)
		h := protocol.DeriveUserHash(psk)
		s.usersByID[u.ID] = u
		s.hashToID[h] = u.ID
		s.hashToPSK[h] = psk
		s.traffic[u.ID] = &trafficCounter{}
	}
	s.replay = replay
	s.mu.Unlock()

	mgr := session.NewManager(session.ManagerConfig{
		LocalPeerID:  peerID,
		Padding:      pol.Padding,
		SessionIdle:  time.Duration(pol.Session.IdleTTLSec) * time.Second,
		DownBufBytes: pol.Session.DownBufBytes,
		OnTraffic:    s.recordTraffic,
	})

	var mesh *transport.PeerMesh
	var err error
	if s.cfg.SplitMeshListen != "" || s.cfg.SplitMeshRemote != "" {
		mesh, err = transport.NewPeerMeshWithSecret(
			s.cfg.SplitMeshListen,
			s.cfg.SplitMeshRemote,
			[]byte(s.cfg.SplitMeshSecret),
			mgr.HandleMeshFrame,
		)
		if err != nil {
			mgr.Close()
			return fmt.Errorf("init peer mesh failed: %w", err)
		}
		mgr.SetMesh(mesh)
		if err := mesh.Start(); err != nil {
			mesh.Close()
			mgr.Close()
			return fmt.Errorf("start peer mesh failed: %w", err)
		}
	}

	listenIP := nodeConfig.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr := net.JoinHostPort(listenIP, strconv.Itoa(nodeConfig.ServerPort))

	var ln net.Listener
	var realityCfg *reality.Config
	var rCtx context.Context
	var rCancel context.CancelFunc

	if secMode == "reality" {
		if err := pol.ValidatePeerServer(peerID); err != nil {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return fmt.Errorf("invalid reality policy: %w", err)
		}
		realityCfg, err = transport.BuildRealityServerConfig(peerPol.Reality)
		if err != nil {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return err
		}
			reality.DetectPostHandshakeRecordsLens(realityCfg)
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return fmt.Errorf("reality listen on %s failed: %w", addr, err)
		}
		rCtx, rCancel = context.WithCancel(context.Background())
	} else {
		if !tlsCert.HasCert() {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return fmt.Errorf("splitanytls tls mode requires a valid TLS certificate")
		}
		cert, certErr := tls.X509KeyPair(tlsCert.CertPEM, tlsCert.KeyPEM)
		if certErr != nil {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return fmt.Errorf("load tls cert failed: %w", certErr)
		}
		ln, err = tls.Listen("tcp", addr, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			if mesh != nil {
				mesh.Close()
			}
			mgr.Close()
			return fmt.Errorf("tls listen on %s failed: %w", addr, err)
		}
	}

	s.mu.Lock()
	s.ln = ln
	s.mgr = mgr
	s.mesh = mesh
	s.realityStop = rCancel
	s.running = true
	s.mu.Unlock()

	nlog.Core().Info("splitanytls started",
		"peer", peerID,
		"mode", secMode,
		"policy_source", polSource,
		"addr", addr,
		"role_mode", pol.Scheduler.RoleMode,
	)

	go s.acceptLoop(ln, mgr, replay, realityCfg, rCtx, fallbackTarget)
	return nil
}

func (s *SplitAnyTLS) acceptLoop(
	ln net.Listener,
	mgr *session.Manager,
	replay *simpleReplayCache,
	realityCfg *reality.Config,
	rCtx context.Context,
	fallbackTarget string,
) {
	preAuthSem := make(chan struct{}, 512)
	connSem := make(chan struct{}, 4096)

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case preAuthSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		go func(c net.Conn) {
			if realityCfg != nil {
				rConn, rErr := reality.Server(rCtx, c, realityCfg)
				if rErr != nil {
					nlog.Core().Debug("splitanytls reality handshake failed", "remote", c.RemoteAddr().String(), "error", rErr)
					_ = c.Close()
					<-preAuthSem
					return
				}
				c = rConn
			}
			auth, err := transport.PeekAuthOrFallbackScoped(c, fallbackTarget, s.lookupPSK, replay.CheckAndRecord)
			<-preAuthSem
			if err != nil {
				nlog.Core().Debug("splitanytls auth/fallback failed", "remote", c.RemoteAddr().String(), "error", err)
				return
			}
			select {
			case connSem <- struct{}{}:
			default:
				_ = c.Close()
				return
			}
			defer func() { <-connSem }()

			s.connCount.Add(1)
			defer s.connCount.Add(-1)

			uid, ip := s.trackAliveStart(auth.UserHash, c.RemoteAddr())
			if uid != 0 && ip != "" {
				defer s.trackAliveEnd(uid, ip)
			}
			mgr.HandleClientConn(c, auth)
		}(conn)
	}
}

func (s *SplitAnyTLS) lookupPSK(hash [16]byte) ([]byte, bool) {
	s.mu.RLock()
	psk, ok := s.hashToPSK[hash]
	s.mu.RUnlock()
	return psk, ok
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

func (s *SplitAnyTLS) trackAliveStart(userHash [16]byte, remote net.Addr) (int, string) {
	s.mu.RLock()
	uid := s.hashToID[userHash]
	s.mu.RUnlock()
	if uid == 0 || remote == nil {
		return 0, ""
	}
	ip, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		ip = remote.String()
	}
	s.aliveMu.Lock()
	if s.aliveIPs[uid] == nil {
		s.aliveIPs[uid] = make(map[string]int)
	}
	s.aliveIPs[uid][ip]++
	s.aliveMu.Unlock()
	return uid, ip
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
	rCancel := s.realityStop
	s.ln = nil
	s.mesh = nil
	s.mgr = nil
	s.realityStop = nil
	s.running = false
	s.mu.Unlock()

	if rCancel != nil {
		rCancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if mesh != nil {
		mesh.Close()
	}
	if mgr != nil {
		mgr.Close()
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
	defer s.mu.Unlock()
	added := 0
	for _, u := range users {
		if old, exists := s.usersByID[u.ID]; exists && old.UUID == u.UUID {
			continue
		}
		psk := []byte(u.UUID)
		h := protocol.DeriveUserHash(psk)
		s.usersByID[u.ID] = u
		s.hashToID[h] = u.ID
		s.hashToPSK[h] = psk
		if _, ok := s.traffic[u.ID]; !ok {
			s.traffic[u.ID] = &trafficCounter{}
		}
		added++
	}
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

func (s *SplitAnyTLS) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {}
func (s *SplitAnyTLS) SetDeviceLimitFunc(fn func(uuid string) (int, bool))  {}
func (s *SplitAnyTLS) UpdateGlobalDevices(users map[int][]string)           {}
func (s *SplitAnyTLS) ClearGlobalDevices()                                  {}
