package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
)

type devicePush struct {
	connected bool
	full      bool
	batches   []map[int][]string
	result    chan error
}

func (*devicePush) Run(context.Context) {}
func (p *devicePush) IsConnected() bool { return p.connected }
func (p *devicePush) SendDeviceReport(devices map[int][]string) <-chan error {
	if p.full {
		return nil
	}
	p.batches = append(p.batches, devices)
	p.result = make(chan error, 1)
	return p.result
}

type deviceSink struct {
	controlplane.PanelControlPlane
	reports []controlplane.ReportPayload
	err     error
}

func (s *deviceSink) Report(r controlplane.ReportPayload) error {
	s.reports = append(s.reports, r)
	return s.err
}

type sampleKernel struct {
	fakeKernel
	ips map[int]map[string]bool
	err error
}

func (k *sampleKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	return map[int][2]int64{1: {10, 20}}, k.ips, len(k.ips), k.err
}

func reportingService() (*Service, *sampleKernel, *devicePush, *deviceSink) {
	cfg := &config.Config{Node: config.NodeConfig{DeviceReportInterval: 60}}
	cfg.Kernel.Type = "xray"
	s := newService(cfg, controlplane.NewLocalControlPlane(cfg))
	k := &sampleKernel{ips: map[int]map[string]bool{1: {"192.0.2.1": true}}}
	k.running = true
	ws := &devicePush{connected: true}
	sink := new(deviceSink)
	s.kernel, s.wsClient, s.sink = k, ws, sink
	return s, k, ws, sink
}

func completeWS(t *testing.T, s *Service, ws *devicePush, now time.Time, err error) {
	t.Helper()
	if s.deviceWrite == nil || s.deviceWrite != ws.result {
		t.Fatal("expected a pending device write")
	}
	ws.result <- err
	s.finishDeviceWrite(<-s.deviceWrite, now)
}

func TestDeviceChangeHeartbeatAndReconnect(t *testing.T) {
	s, k, ws, _ := reportingService()
	now := time.Now()
	s.trackAndEnforce(t.Context())
	if len(ws.batches) != 1 || !s.lastWS.sentAt.IsZero() {
		t.Fatal("enqueue must not commit delivery")
	}
	completeWS(t, s, ws, now, nil)
	s.sendDeviceBatch(now.Add(59 * time.Second))
	if len(ws.batches) != 1 {
		t.Fatal("duplicate before heartbeat")
	}
	s.sendDeviceBatch(now.Add(60 * time.Second))
	if len(ws.batches) != 2 {
		t.Fatal("missing 60s heartbeat")
	}
	completeWS(t, s, ws, now.Add(time.Minute), nil)

	k.ips = map[int]map[string]bool{1: {"192.0.2.2": true}}
	s.trackAndEnforce(t.Context())
	if len(ws.batches) != 3 || ws.batches[2][1][0] != "192.0.2.2" {
		t.Fatal("change did not send immediately")
	}
	k.ips = nil
	s.trackAndEnforce(t.Context())
	if len(ws.batches) != 3 {
		t.Fatal("overlapping writes")
	}
	completeWS(t, s, ws, now, nil)
	if len(ws.batches) != 4 {
		t.Fatal("lost all-offline change during write")
	}
	completeWS(t, s, ws, now, nil)
	s.handleWSStatus(t.Context(), controlplane.StatusChange{Connected: true})
	if len(ws.batches) != 5 {
		t.Fatal("reconnect did not force a snapshot")
	}
	completeWS(t, s, ws, now, nil)
	s.sendDeviceBatch(now.Add(time.Minute))
	if len(ws.batches) != 6 {
		t.Fatal("missing empty heartbeat")
	}
	for _, snapshot := range ws.batches[3:] {
		if snapshot == nil || len(snapshot) != 0 {
			t.Fatalf("expected empty object, got %#v", snapshot)
		}
	}
}

func TestDeviceWriteFailureAndQueueRetry(t *testing.T) {
	s, _, ws, _ := reportingService()
	s.trackAndEnforce(t.Context())
	now := time.Now()
	completeWS(t, s, ws, now, errors.New("write failed"))
	if !s.lastWS.sentAt.IsZero() || s.lastWS.hash != "" {
		t.Fatal("recorded failed write")
	}
	s.trackAndEnforce(t.Context())
	if len(ws.batches) != 2 {
		t.Fatal("missing retry on next sample")
	}
	completeWS(t, s, ws, now, nil)
	prev := s.lastWS
	ws.full = true
	s.handleWSStatus(t.Context(), controlplane.StatusChange{Connected: true})
	if s.lastWS != prev || s.deviceWrite != nil {
		t.Fatal("queue rejection advanced delivery state")
	}
	ws.full = false
	s.trackAndEnforce(t.Context())
	if len(ws.batches) != 3 {
		t.Fatal("failed forced snapshot suppressed by previous hash")
	}
	completeWS(t, s, ws, now, nil)
}

func pushHTTP(t *testing.T, s *Service) {
	t.Helper()
	s.pushReportAsync()
	deadline := time.Now().Add(5 * time.Second)
	for s.pushActive.Load() {
		if time.Now().After(deadline) {
			t.Fatal("HTTP push did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDeviceTransportHandoff(t *testing.T) {
	s, k, ws, sink := reportingService()
	s.trackAndEnforce(t.Context())
	pushHTTP(t, s)
	s.pushReportSync()
	if len(sink.reports) != 2 || len(ws.batches) != 1 || s.lastHTTP.Load() != nil {
		t.Fatal("incorrect device transport")
	}
	for _, report := range sink.reports {
		if report.Alive != nil || report.Online[1] != 1 {
			t.Fatalf("WS active: %#v", report)
		}
	}
	if sink.reports[0].Traffic[1] != [2]int64{10, 20} {
		t.Fatal("lost traffic")
	}
	completeWS(t, s, ws, time.Now(), nil)
	prev := s.lastWS

	ws.connected = false
	k.ips = map[int]map[string]bool{1: {"192.0.2.9": true}}
	s.trackAndEnforce(t.Context())
	sink.err = errors.New("HTTP failed")
	pushHTTP(t, s)
	if s.lastHTTP.Load() != nil {
		t.Fatal("HTTP failure advanced delivery state")
	}
	sink.err = nil
	pushHTTP(t, s)
	pushHTTP(t, s)
	if len(sink.reports) != 5 || s.lastHTTP.Load() == nil || s.lastHTTP.Load().hash != s.tracker.AliveIPsHash() {
		t.Fatal("HTTP fallback not retried or refreshed")
	}
	for _, report := range sink.reports[2:] {
		if len(report.Alive[1]) != 1 || report.Alive[1][0] != "192.0.2.9" {
			t.Fatalf("HTTP missing snapshot: %#v", report.Alive)
		}
	}
	if s.lastWS != prev || len(ws.batches) != 1 {
		t.Fatal("HTTP consumed WS state")
	}
	ws.connected = true
	s.handleWSStatus(t.Context(), controlplane.StatusChange{Connected: true})
	if len(ws.batches) != 2 || ws.batches[1][1][0] != "192.0.2.9" {
		t.Fatal("reconnect must report even if HTTP just succeeded")
	}
}

func TestDeviceSamplingFailuresAndStoppedKernel(t *testing.T) {
	s, k, ws, _ := reportingService()
	s.trackAndEnforce(t.Context())
	completeWS(t, s, ws, time.Now(), nil)
	k.err = errors.New("temporary failure")
	for range 3 {
		s.trackAndEnforce(t.Context())
	}
	if s.trackFailures != 3 || s.tracker.CurrentOnline()[1] != 1 || len(ws.batches) != 1 {
		t.Fatal("lost last valid snapshot")
	}
	k.err = nil
	s.trackAndEnforce(t.Context())
	if s.trackFailures != 0 {
		t.Fatal("failure counter not reset")
	}
	k.Stop()
	s.trackAndEnforce(t.Context())
	if len(s.tracker.CurrentOnline()) != 0 || s.tracker.ActiveConnections() != 0 || len(ws.batches) != 2 || ws.batches[1] == nil || len(ws.batches[1]) != 0 {
		t.Fatal("stopped kernel retained online state")
	}
	if !s.tracker.HasTraffic() {
		t.Fatal("clearing devices lost pending traffic")
	}
}
