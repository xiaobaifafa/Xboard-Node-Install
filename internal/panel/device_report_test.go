package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/gorilla/websocket"
)

func TestWSDeviceReportOnWire(t *testing.T) {
	got := make(chan wsMessage, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			t.Error(err)
			return
		}
		for {
			var msg wsMessage
			if conn.ReadJSON(&msg) != nil {
				return
			}
			if msg.Event == WSEventReportDevices {
				got <- msg
			}
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	connected := make(chan struct{}, 1)
	client := NewWSClient("ws"+strings.TrimPrefix(srv.URL, "http"), "test", 5, WSClientConfig{}, nil,
		func(s WSStatusChange) {
			if s.Connected {
				connected <- struct{}{}
			}
		}, nil)
	done := make(chan struct{})
	go func() { defer close(done); client.Run(ctx) }()
	select {
	case <-connected:
	case <-ctx.Done():
		t.Fatal("connection timed out")
	}
	for _, tc := range []struct {
		id      int
		devices map[int][]string
		want    string
	}{
		{0, nil, `{"devices":{}}`},
		{5, map[int][]string{}, `{"node_id":5,"devices":{}}`},
		{0, map[int][]string{1: {"192.0.2.1"}}, `{"devices":{"1":["192.0.2.1"]}}`},
	} {
		var result <-chan error
		if tc.id == 0 {
			result = client.SendDeviceReport(tc.devices)
		} else {
			result = client.SendDeviceReportForNode(tc.id, tc.devices)
		}
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("missing write confirmation")
		}
		select {
		case msg := <-got:
			if string(msg.Data) != tc.want {
				t.Fatalf("data=%s, want %s", msg.Data, tc.want)
			}
		case <-ctx.Done():
			t.Fatal("device report not received")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WS client did not stop")
	}
}

func TestDeviceQueueIsNotAWriteConfirmation(t *testing.T) {
	w := &WSClient{writeCh: make(chan wsMessage, 1)}
	w.connected.Store(true)
	result := w.SendDeviceReport(nil)
	if result == nil || w.SendDeviceReport(nil) != nil {
		t.Fatal("expected second report to be rejected by full queue")
	}
	select {
	case <-result:
		t.Fatal("enqueue was incorrectly acknowledged")
	default:
	}
	w.retireWrites()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("disconnected queued report marked successful")
		}
	default:
		t.Fatal("queued report stranded on disconnect")
	}
}

func TestHTTPDeviceFieldOnWire(t *testing.T) {
	got := make(chan map[string]json.RawMessage, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := NewClient(config.PanelConfig{URL: srv.URL, NodeID: 5})
	for _, tc := range []struct {
		alive map[int][]string
		want  string
	}{
		{nil, ""},
		{map[int][]string{}, `{}`},
		{map[int][]string{1: {"192.0.2.1"}}, `{"1":["192.0.2.1"]}`},
	} {
		if err := client.Report(nil, tc.alive, map[int]int{1: 1}, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
			t.Fatal(err)
		}
		body := <-got
		if string(body["alive"]) != tc.want || string(body["online"]) != `{"1":1}` {
			t.Fatalf("wrong alive or online field: %s %s", body["alive"], body["online"])
		}
	}
}
