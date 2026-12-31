package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

func TestProxyBulkheadRejectsSaturatedHostWithoutBlockingOtherHosts(t *testing.T) {
	started := make(chan struct{}, 1)
	releaseUpstream := make(chan struct{})
	var releaseOnce sync.Once
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-releaseUpstream
		_, _ = io.WriteString(w, "slow-ok")
	}))
	defer slow.Close()
	defer releaseOnce.Do(func() { close(releaseUpstream) })
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fast-ok")
	}))
	defer fast.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"max_in_flight_per_host": float64(1)}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })

	slowURL := proxyTarget(t, slow)
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- plugin.proxyRequest(
			engine.NewExecutionContext(context.Background(), "bulkhead-first", "", "route-a"),
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/slow", nil),
			slowURL,
		)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach slow upstream")
	}

	rejected := httptest.NewRecorder()
	if err := plugin.proxyRequest(
		engine.NewExecutionContext(context.Background(), "bulkhead-rejected", "", "route-a"),
		rejected,
		httptest.NewRequest(http.MethodGet, "/slow", nil),
		slowURL,
	); err != nil {
		t.Fatalf("saturated request should return a gateway response, got error: %v", err)
	}
	if rejected.Code != http.StatusServiceUnavailable || rejected.Header().Get("Retry-After") != "1" {
		t.Fatalf("expected fail-fast 503 with Retry-After, got status=%d headers=%v", rejected.Code, rejected.Header())
	}

	independent := httptest.NewRecorder()
	if err := plugin.proxyRequest(
		engine.NewExecutionContext(context.Background(), "bulkhead-independent", "", "route-b"),
		independent,
		httptest.NewRequest(http.MethodGet, "/fast", nil),
		proxyTarget(t, fast),
	); err != nil {
		t.Fatalf("independent upstream should remain available: %v", err)
	}
	if independent.Code != http.StatusOK || independent.Body.String() != "fast-ok" {
		t.Fatalf("unexpected independent upstream response: status=%d body=%q", independent.Code, independent.Body.String())
	}

	releaseOnce.Do(func() { close(releaseUpstream) })
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not finish after upstream release")
	}
}
