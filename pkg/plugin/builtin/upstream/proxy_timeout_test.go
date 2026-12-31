package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

func TestInitializeAppliesIndependentTimeoutSettings(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })

	err := plugin.Initialize(map[string]interface{}{
		"enabled":                 true,
		"request_timeout":         "2s",
		"connect_timeout":         "350ms",
		"tls_handshake_timeout":   "700ms",
		"response_header_timeout": "900ms",
	})
	if err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	if got := plugin.Timeout(); got != 2*time.Second {
		t.Fatalf("request timeout = %s, want 2s", got)
	}
	if got := plugin.transport.TLSHandshakeTimeout; got != 700*time.Millisecond {
		t.Fatalf("TLS handshake timeout = %s, want 700ms", got)
	}
	if got := plugin.transport.ResponseHeaderTimeout; got != 900*time.Millisecond {
		t.Fatalf("response header timeout = %s, want 900ms", got)
	}
	stats := plugin.GetStats()
	if got := stats["connect_timeout"]; got != "350ms" {
		t.Fatalf("connect timeout stat = %v, want 350ms", got)
	}
}

func TestLegacyTimeoutRemainsCompatibleAndExplicitValuesWin(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })

	err := plugin.Initialize(map[string]interface{}{
		"timeout":                float64(4),
		"request_timeout":        "3s",
		"response_header_timeout": "500ms",
	})
	if err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	if got := plugin.Timeout(); got != 3*time.Second {
		t.Fatalf("request timeout = %s, want explicit 3s", got)
	}
	if got := plugin.transport.ResponseHeaderTimeout; got != 500*time.Millisecond {
		t.Fatalf("response header timeout = %s, want explicit 500ms", got)
	}

	legacy := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = legacy.Close() })
	if err := legacy.Initialize(map[string]interface{}{"timeout": float64(4)}); err != nil {
		t.Fatalf("initialize legacy timeout: %v", err)
	}
	if legacy.Timeout() != 4*time.Second || legacy.transport.ResponseHeaderTimeout != 4*time.Second {
		t.Fatalf("legacy timeout must set both budgets: request=%s response_header=%s", legacy.Timeout(), legacy.transport.ResponseHeaderTimeout)
	}
}

func TestInitializeRejectsInvalidTimeoutWithoutChangingCurrentSettings(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	t.Cleanup(func() { _ = plugin.Close() })
	before := plugin.Timeout()

	if err := plugin.Initialize(map[string]interface{}{"connect_timeout": "0s"}); err == nil {
		t.Fatal("expected zero connect timeout to be rejected")
	}
	if got := plugin.Timeout(); got != before {
		t.Fatalf("invalid config partially changed request timeout: got %s want %s", got, before)
	}
}

func TestProxyUsesExecutionDeadlineForUpstreamRequest(t *testing.T) {
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer upstream.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true, "request_timeout": "80ms"}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })

	// Deliberately leave the inbound request context unbounded. The execution
	// context models the engine's per-plugin deadline and must govern transport I/O.
	execCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	exec := &engine.ExecutionContext{Context: execCtx}
	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	response := httptest.NewRecorder()
	done := make(chan error, 1)
	go func() {
		done <- plugin.proxyRequest(exec, response, request, proxyTarget(t, upstream))
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request did not start")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected execution deadline, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop at execution deadline")
	}
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("deadline must not commit synthetic transport response: status=%d body=%q", response.Code, response.Body.String())
	}
}


func TestResponseHeaderTimeoutIsIndependentFromRequestDeadline(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte("late response"))
	}))
	defer upstream.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{
		"enabled":                 true,
		"request_timeout":         "2s",
		"response_header_timeout": "40ms",
	}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })

	execCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	exec := &engine.ExecutionContext{Context: execCtx}
	response := httptest.NewRecorder()
	if err := plugin.proxyRequest(exec, response, httptest.NewRequest(http.MethodGet, "/resource", nil), proxyTarget(t, upstream)); err != nil {
		t.Fatalf("response-header timeout should be represented as a gateway response: %v", err)
	}
	if response.Code != http.StatusBadGateway {
		t.Fatalf("expected response-header timeout to produce 502, got %d", response.Code)
	}
}
