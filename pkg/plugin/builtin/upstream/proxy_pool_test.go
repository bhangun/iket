package upstream

import (
	"io"
	"net/http"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/logging"
)

func TestInitializeAppliesBoundedConnectionPoolSettings(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })

	if err := plugin.Initialize(map[string]interface{}{
		"max_idle_conns": float64(250),
		"max_idle_conns_per_host": float64(25),
		"max_conns_per_host": float64(75),
		"max_in_flight_per_host": float64(60),
		"idle_conn_timeout": "45s",
	}); err != nil {
		t.Fatalf("initialize pool settings: %v", err)
	}
	if plugin.transport.MaxIdleConns != 250 ||
		plugin.transport.MaxIdleConnsPerHost != 25 ||
		plugin.transport.MaxConnsPerHost != 75 ||
		plugin.transport.IdleConnTimeout != 45*time.Second {
		t.Fatalf("unexpected transport pool settings: %+v", plugin.transport)
	}
	stats := plugin.GetStats()
	if stats["max_conns_per_host"] != 75 {
		t.Fatalf("max_conns_per_host stat = %v, want 75", stats["max_conns_per_host"])
	}
	if stats["max_in_flight_per_host"] != 60 {
		t.Fatalf("max_in_flight_per_host stat = %v, want 60", stats["max_in_flight_per_host"])
	}
}

func TestConnectionPoolDefaultsAreBounded(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })
	if plugin.transport.MaxIdleConns != 100 ||
		plugin.transport.MaxIdleConnsPerHost != 10 ||
		plugin.transport.MaxConnsPerHost != 100 {
		t.Fatalf("unexpected default pool limits: idle=%d idle_per_host=%d total_per_host=%d",
			plugin.transport.MaxIdleConns, plugin.transport.MaxIdleConnsPerHost, plugin.transport.MaxConnsPerHost)
	}
}

func TestInitializeRejectsInvalidPoolLimitWithoutReplacingTransport(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })
	previous := plugin.transport

	for _, value := range []interface{}{float64(0), float64(-1), float64(1.5), float64(10001), "10"} {
		if err := plugin.Initialize(map[string]interface{}{"max_conns_per_host": value}); err == nil {
			t.Errorf("expected invalid pool limit %v to fail", value)
		}
		if plugin.transport != previous {
			t.Fatal("invalid pool config replaced the active transport")
		}
	}
}

func TestTransportReusesIdleConnections(t *testing.T) {
	var newConnections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConnections.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })
	client := &http.Client{Transport: plugin.transport}
	for i := 0; i < 2; i++ {
		response, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}
	if got := newConnections.Load(); got != 1 {
		t.Fatalf("expected one reused connection, observed %d new connections", got)
	}
}

func TestMaxConnectionsPerHostBoundsConcurrentRequests(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"max_conns_per_host": float64(1)}); err != nil {
		t.Fatalf("initialize pool limit: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })
	client := &http.Client{Transport: plugin.transport}
	errors := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			response, err := client.Get(server.URL)
			if err == nil {
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
			}
			errors <- err
		}()
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach upstream")
	}
	select {
	case <-started:
		t.Fatal("second request exceeded max_conns_per_host before a slot was released")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errors:
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("request did not complete after releasing connection slot")
		}
	}
}

func TestInitializeRejectsInvalidPerHostAdmissionLimit(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })

	for _, value := range []interface{}{float64(0), float64(-1), float64(1.5), float64(10001), "10"} {
		if err := plugin.Initialize(map[string]interface{}{"max_in_flight_per_host": value}); err == nil {
			t.Errorf("expected invalid max_in_flight_per_host %v to fail", value)
		}
		if got := plugin.GetStats()["max_in_flight_per_host"]; got != 100 {
			t.Fatalf("invalid setting changed active limit: got %v, want 100", got)
		}
	}
}
