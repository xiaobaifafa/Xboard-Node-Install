package splitanytls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xiaobaifafa/split-anytls/protocol"
	"golang.org/x/time/rate"
)

func testTLSCert(t *testing.T) kernel.TLSCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.TLSCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

func TestLocalPeerUsesRealityWithSpecAndNoDowngrade(t *testing.T) {
	spec := &model.NodeSpec{
		Protocol:   "anytls",
		ListenIP:   "127.0.0.1",
		ServerPort: 0,
		TLS:        1,
		TLSSettings: map[string]any{
			// Valid security_mode=reality, invalid role_mode forces LoadSplitPolicyWithFallback warning.
			"split_policy": `{"scheduler":{"role_mode":"invalid_mode"},"peers":{"peer_a":{"security_mode":"reality"}}}`,
		},
	}

	kcfg := config.KernelConfig{
		Type:             "splitanytls",
		SplitPeerID:      protocol.PeerA,
		SplitPolicyCache: filepath.Join(t.TempDir(), "policy.cache.json"),
	}

	if !LocalPeerUsesRealityWithSpec(kcfg, spec) {
		t.Fatal("LocalPeerUsesRealityWithSpec did not detect reality from panel policy")
	}
	if _, err := os.Stat(kcfg.SplitPolicyCache); !os.IsNotExist(err) {
		t.Fatal("LocalPeerUsesRealityWithSpec must not mutate cache file on disk")
	}

	k := New(kcfg)
	defer k.Stop()
	err := k.Start(spec, []model.UserSpec{{ID: 1, UUID: "user-1-uuid"}}, testTLSCert(t))
	if err == nil || !strings.Contains(err.Error(), "refusing silent downgrade from reality") {
		t.Fatalf("Start() error = %v, want silent downgrade refusal", err)
	}
}

func TestMeshEndpointValidation(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:19001", "[::]:19001", "8.8.8.8:19001", "mesh.example.com:19001", "10.0.0.1"} {
		if err := validateMeshEndpoint("split_mesh_listen", bad); err == nil {
			t.Fatalf("expected invalid/public mesh addr %q to be rejected", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:19001", "[::1]:19001", "10.77.0.1:19001", "100.64.0.1:19001", "192.168.1.2:19001"} {
		if err := validateMeshEndpoint("split_mesh_listen", good); err != nil {
			t.Fatalf("expected private/tunnel mesh addr %q to be accepted, got %v", good, err)
		}
	}
}

func TestDeviceLimitLocalGlobalNormalizationAndConcurrency(t *testing.T) {
	k := New(config.KernelConfig{SplitPeerID: protocol.PeerA})
	defer k.Stop()

	u := model.UserSpec{ID: 42, UUID: "device-limit-user-uuid", DeviceLimit: 1}
	_, _ = k.AddUsers([]model.UserSpec{u})
	k.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid == u.UUID {
			return 1, true
		}
		return 0, false
	})
	uh := protocol.DeriveUserHash([]byte(u.UUID))

	// 1. First connection from IPv4 succeeds; dual-stack IPv4-mapped IPv6 of the SAME IP
	// (representing RoleUp/RoleDown/rotation overlap) must also succeed.
	uid1, ip1, _, ok1 := k.tryAcquireDeviceSlot(uh, &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 50001})
	if !ok1 || uid1 != 42 || ip1 != "203.0.113.10" {
		t.Fatalf("first device acquire = (%d, %q, %v)", uid1, ip1, ok1)
	}
	uid2, ip2, _, ok2 := k.tryAcquireDeviceSlot(uh, &net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.10"), Port: 50002})
	if !ok2 || uid2 != 42 || ip2 != "203.0.113.10" {
		t.Fatalf("same-device dual-stack acquire = (%d, %q, %v)", uid2, ip2, ok2)
	}

	// 2. Second distinct IP must be rejected locally.
	if _, _, _, ok := k.tryAcquireDeviceSlot(uh, &net.TCPAddr{IP: net.ParseIP("203.0.113.11"), Port: 50003}); ok {
		t.Fatal("second distinct IP bypassed local device limit=1")
	}

	// Release both local refs from ip1.
	k.trackAliveEnd(uid1, ip1)
	k.trackAliveEnd(uid2, ip2)

	// 3. Multi-node global device sync: Peer B reports 198.51.100.7 active ->
	// same IP is allowed here, a different IP is rejected, and ClearGlobalDevices lifts it.
	k.UpdateGlobalDevices(map[int][]string{42: {"198.51.100.7"}})
	if _, _, _, ok := k.tryAcquireDeviceSlot(uh, &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 50004}); ok {
		t.Fatal("distinct IP bypassed fresh global device limit=1")
	}
	uidG, ipG, _, okG := k.tryAcquireDeviceSlot(uh, &net.TCPAddr{IP: net.ParseIP("198.51.100.7"), Port: 50005})
	if !okG || ipG != "198.51.100.7" {
		t.Fatalf("globally known same-device IP rejected: (%d, %q, %v)", uidG, ipG, okG)
	}
	k.trackAliveEnd(uidG, ipG)

	k.ClearGlobalDevices()

	// 4. Concurrency race check: 16 distinct IPs racing for device limit=1 -> exactly 1 wins.
	var wg sync.WaitGroup
	winners := make(chan string, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			addr := &net.TCPAddr{IP: net.IPv4(198, 51, 100, byte(20+idx)), Port: 40000 + idx}
			if uid, ip, _, ok := k.tryAcquireDeviceSlot(uh, addr); ok {
				winners <- ip
				time.Sleep(15 * time.Millisecond)
				k.trackAliveEnd(uid, ip)
			}
		}(i)
	}
	wg.Wait()
	close(winners)
	count := 0
	for range winners {
		count++
	}
	if count != 1 {
		t.Fatalf("concurrent distinct IP winners = %d, want 1", count)
	}
}

func TestRateLimitedConnThrottlingDynamicHotUpdateAndCloseWake(t *testing.T) {
	// 1. Throttling + chunking larger than Burst().
	slot := &userLimiterSlot{}
	// 16 KB/s with 4 KB burst: writing 12 KB consumes initial 4 KB burst + waits ~500ms for remaining 8 KB.
	slot.lim.Store(rate.NewLimiter(rate.Limit(16*1024), 4*1024))

	c1, c2 := net.Pipe()
	defer c2.Close()
	recvd := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 12*1024)
		_, _ = io.ReadFull(c2, buf)
		recvd <- buf
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rl := newRateLimitedConn(c1, slot, ctx)
	defer rl.Close()

	payload := bytes.Repeat([]byte("S"), 12*1024)
	start := time.Now()
	n, err := rl.Write(payload)
	elapsed := time.Since(start)
	if err != nil || n != len(payload) {
		t.Fatalf("rateLimitedConn.Write = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("Write completed too fast (%v), expected throttling >= 350ms", elapsed)
	}
	got := <-recvd
	if !bytes.Equal(got, payload) {
		t.Fatal("rateLimitedConn corrupted chunked write payload")
	}

	// 2. Close() must immediately wake a blocked throttled Write without hanging.
	slot.lim.Store(rate.NewLimiter(rate.Limit(64), 64)) // very slow: 64 B/s
	// Drain the 64B burst first.
	c3, c4 := net.Pipe()
	defer c4.Close()
	go func() { _, _ = io.Copy(io.Discard, c4) }()
	rl2 := newRateLimitedConn(c3, slot, ctx)
	if _, err := rl2.Write(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, wErr := rl2.Write(make([]byte, 64))
		writeDone <- wErr
	}()
	time.Sleep(30 * time.Millisecond)
	wakeStart := time.Now()
	_ = rl2.Close()
	select {
	case err := <-writeDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Write after Close err = %v, want net.ErrClosed", err)
		}
		if time.Since(wakeStart) > 300*time.Millisecond {
			t.Fatalf("Close took too long to wake throttled Write: %v", time.Since(wakeStart))
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake blocked rateLimitedConn.Write")
	}

	// 3. Dynamic 0 -> limited -> 0 via Kernel UpdateUsers refreshes existing slot without dropping connections.
	k := New(config.KernelConfig{SplitPeerID: protocol.PeerA})
	defer k.Stop()
	user := model.UserSpec{ID: 7, UUID: "dyn-speed-uuid", SpeedLimit: 0}
	_, _ = k.AddUsers([]model.UserSpec{user})

	var curLim *rate.Limiter
	var limMu sync.Mutex
	k.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		limMu.Lock()
		defer limMu.Unlock()
		if uuid == user.UUID {
			return curLim
		}
		return nil
	})

	k.mu.RLock()
	userSlot := k.limiters[7]
	k.mu.RUnlock()
	if userSlot.lim.Load() != nil {
		t.Fatal("expected nil limiter when SpeedLimit=0")
	}

	lim1 := rate.NewLimiter(rate.Limit(100*1024), 64*1024)
	limMu.Lock()
	curLim = lim1
	limMu.Unlock()
	user.SpeedLimit = 1
	_, _, _ = k.UpdateUsers([]model.UserSpec{user})
	if userSlot.lim.Load() != lim1 {
		t.Fatal("UpdateUsers did not refresh limiter slot for unchanged UUID")
	}

	limMu.Lock()
	curLim = nil
	limMu.Unlock()
	user.SpeedLimit = 0
	_, _, _ = k.UpdateUsers([]model.UserSpec{user})
	if userSlot.lim.Load() != nil {
		t.Fatal("UpdateUsers did not clear limiter slot back to unlimited")
	}
}

func TestStartTLSAuthPaddingStrictPeerBindingAndStopCleanup(t *testing.T) {
	k := New(config.KernelConfig{
		Type:                   "splitanytls",
		SplitPeerID:            protocol.PeerA,
		SplitStrictPeerBinding: true,
	})
	defer k.Stop()

	u := model.UserSpec{ID: 10, UUID: "e2e-strict-peer-user-uuid"}
	spec := &model.NodeSpec{
		Protocol:   "anytls",
		ListenIP:   "127.0.0.1",
		ServerPort: 0,
		TLS:        1,
	}
	if err := k.Start(spec, []model.UserSpec{u}, testTLSCert(t)); err != nil {
		t.Fatalf("Start TLS failed: %v", err)
	}
	if !k.IsRunning() {
		t.Fatal("expected kernel running")
	}

	k.mu.RLock()
	addr := k.ln.Addr().String()
	k.mu.RUnlock()

	psk := []byte(u.UUID)
	uh := protocol.DeriveUserHash(psk)

	// 1. Legacy unbound header (TargetPeer == 0) must be rejected when SplitStrictPeerBinding=true.
	var n1, s1 [16]byte
	_, _ = rand.Read(n1[:])
	_, _ = rand.Read(s1[:])
	legacy := &protocol.AuthHeader{
		UserHash:  uh,
		Timestamp: time.Now().Unix(),
		Nonce:     n1,
		SessionID: s1,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	legacyRaw := legacy.Encode(psk)
	cBad, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cBad.Write(legacyRaw[:])
	_ = cBad.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := cBad.Read(one[:]); err == nil {
		t.Fatal("strict peer binding accepted legacy unbound header")
	}
	_ = cBad.Close()

	// 2. PeerA-bound header with 192B auth padding must be accepted and track alive IP.
	var n2, s2 [16]byte
	_, _ = rand.Read(n2[:])
	_, _ = rand.Read(s2[:])
	good := &protocol.AuthHeader{
		UserHash:  uh,
		Timestamp: time.Now().Unix(),
		Nonce:     n2,
		SessionID: s2,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	good.SetTargetPeer(protocol.PeerA)
	pkt, err := good.EncodeWithPadding(psk, 192)
	if err != nil {
		t.Fatal(err)
	}
	cGood, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer cGood.Close()
	if _, err := cGood.Write(pkt); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(cGood, &protocol.Frame{Cmd: protocol.CmdPaddingSync, PadLen: 16}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	seenAlive := false
	for time.Now().Before(deadline) {
		_, alive, conns, _ := k.GetUserTraffic(context.Background())
		if conns == 1 && alive[10]["127.0.0.1"] {
			seenAlive = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !seenAlive {
		t.Fatal("valid peer-bound padded auth connection was not admitted/tracked")
	}

	k.Stop()
	if k.IsRunning() {
		t.Fatal("kernel still marked running after Stop")
	}
}

func TestAddUsersUUIDRotationRevokesOldHash(t *testing.T) {
	k := New(config.KernelConfig{SplitPeerID: protocol.PeerA})
	defer k.Stop()

	oldUUID := "old-user-uuid-1"
	newUUID := "new-user-uuid-2"
	if added, err := k.AddUsers([]model.UserSpec{{ID: 9, UUID: oldUUID}}); err != nil || added != 1 {
		t.Fatalf("initial AddUsers = (%d, %v), want (1, nil)", added, err)
	}
	oldHash := protocol.DeriveUserHash([]byte(oldUUID))
	if _, ok := k.lookupPSK(oldHash); !ok {
		t.Fatal("expected old hash to exist before rotation")
	}

	if added, err := k.AddUsers([]model.UserSpec{{ID: 9, UUID: newUUID}}); err != nil || added != 1 {
		t.Fatalf("UUID rotation AddUsers = (%d, %v), want (1, nil)", added, err)
	}
	if _, ok := k.lookupPSK(oldHash); ok {
		t.Fatal("old UUID hash remained valid after UUID rotation")
	}
	newHash := protocol.DeriveUserHash([]byte(newUUID))
	if got, ok := k.lookupPSK(newHash); !ok || string(got) != newUUID {
		t.Fatalf("new UUID lookup = (%q, %v), want (%q, true)", string(got), ok, newUUID)
	}
}
