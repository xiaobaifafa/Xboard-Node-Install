package xray

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	B "github.com/sagernet/sing/common/buf"
	metadata "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	ss "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/transport"
)

// Drive the real inbound handlers after authentication. The link and the
// client both reach EOF while the parent context stays live, as in UDP NAT.
type endingDispatcher struct {
	routing.Dispatcher
	closed atomic.Int32
}

func (d *endingDispatcher) Dispatch(context.Context, xnet.Destination) (*transport.Link, error) {
	return &transport.Link{Reader: d, Writer: d}, nil
}

func (*endingDispatcher) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }
func (*endingDispatcher) WriteMultiBuffer(b buf.MultiBuffer) error {
	buf.ReleaseMulti(b)
	return nil
}
func (d *endingDispatcher) Close() error { d.closed.Add(1); return nil }

type eofPackets struct{ net.Conn }

func (eofPackets) ReadPacket(*B.Buffer) (metadata.Socksaddr, error) {
	return metadata.Socksaddr{}, io.EOF
}
func (eofPackets) WritePacket(b *B.Buffer, _ metadata.Socksaddr) error { b.Release(); return nil }

type ss2022Handler interface {
	NewConnection(context.Context, net.Conn, metadata.Metadata) error
	NewPacketConnection(context.Context, N.PacketConn, metadata.Metadata) error
}

func TestSS2022InboundReleasesDevices(t *testing.T) {
	const method = "2022-blake3-aes-128-gcm"
	email := userEmail(1)
	serverKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	userKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))
	single, err := ss.NewServer(t.Context(), &ss.ServerConfig{Method: method, Key: serverKey, Email: email})
	if err != nil {
		t.Fatal(err)
	}
	multi, err := ss.NewMultiServer(t.Context(), &ss.MultiUserServerConfig{
		Method: method, Key: serverKey,
		Users: []*protocol.User{{Email: email, Account: serial.ToTypedMessage(&ss.Account{Key: userKey})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	relay, err := ss.NewRelayServer(t.Context(), &ss.RelayServerConfig{
		Method: method, Key: serverKey,
		Destinations: []*ss.RelayDestination{{Key: userKey, Email: email,
			Address: xnet.NewIPOrDomain(xnet.LocalHostIP), Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for name, inbound := range map[string]ss2022Handler{"multi": multi, "single": single, "relay": relay} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(name+"/"+network, func(t *testing.T) {
				ld := newTestDispatcher()
				inner := &endingDispatcher{}
				ld.innerDisp = inner
				ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
				parent := session.ContextWithDispatcher(auth.ContextWithUser(t.Context(), 0), ld)
				for i := 1; i <= 20; i++ {
					source := xnet.ParseAddress(fmt.Sprintf("192.0.2.%d", i))
					src := xnet.TCPDestination(source, 1234)
					if network == "udp" {
						src = xnet.UDPDestination(source, 1234)
					}
					ctx := session.ContextWithInbound(parent, &session.Inbound{Source: src})
					meta := metadata.Metadata{Source: metadata.ParseSocksaddr(src.NetAddr()), Destination: metadata.ParseSocksaddr("198.51.100.1:443")}
					client, peer := net.Pipe()
					peer.Close()
					var copyErr error
					if network == "tcp" {
						copyErr = inbound.NewConnection(ctx, client, meta)
					} else {
						copyErr = inbound.NewPacketConnection(ctx, eofPackets{client}, meta)
					}
					client.Close()
					if ctx.Err() != nil || inner.closed.Load() != int32(i) {
						t.Fatalf("IP %d: expected one writer close per handler return, got %d (copy error %v)", i, inner.closed.Load(), copyErr)
					}
					checkNoTrackedDevices(t, ld)
				}
			})
		}
	}
}

func checkNoTrackedDevices(t *testing.T, ld *LimitDispatcher) {
	t.Helper()
	ld.mu.RLock()
	defer ld.mu.RUnlock()
	ld.connMu.Lock()
	defer ld.connMu.Unlock()
	if len(ld.activeIPs) != 0 || len(ld.activeWriters) != 0 || ld.connCount.Load() != 0 {
		t.Fatalf("remaining IPs=%v, writer sets=%d, count=%d", ld.activeIPs, len(ld.activeWriters), ld.connCount.Load())
	}
}

func TestTrackedWriterCancellation(t *testing.T) {
	for _, raceClose := range []bool{false, true} {
		ld := newTestDispatcher()
		email := userEmail(1)
		ld.UpdateLimits(map[string]int{email: 1}, nil, nil)
		ctx, cancel := context.WithCancel(t.Context())
		if ld.checkDeviceLimit(email, "192.0.2.1") {
			t.Fatal("rejected IP")
		}
		link := &transport.Link{Writer: buf.Discard}
		ld.trackLink(ctx, link, email, "192.0.2.1")
		w := link.Writer.(*closeTrackingWriter)
		var wg sync.WaitGroup
		wg.Go(cancel)
		if raceClose {
			wg.Go(w.Interrupt)
			wg.Go(func() { _ = w.Close() })
		}
		wg.Wait()
		deadline := time.Now().Add(time.Second)
		for {
			ips, n := ld.GetConnectionState()
			if len(ips) == 0 && n == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("cancellation failed to release IP")
			}
			time.Sleep(time.Millisecond)
		}
		w.Interrupt()
		checkNoTrackedDevices(t, ld)
	}
}
