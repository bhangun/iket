package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

func TestUpstreamProxyRecordsConnectionReuse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	defer plugin.Close()

	target := proxyTarget(t, upstream)
	for i := 0; i < 2; i++ {
		exec := engine.NewExecutionContext(context.Background(), "connection-observation", "", "route-observation")
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/health", nil)
		if err := plugin.proxyRequest(exec, response, request, target); err != nil {
			t.Fatalf("proxy request %d: %v", i+1, err)
		}
		if response.Code != http.StatusNoContent {
			t.Fatalf("request %d returned status %d", i+1, response.Code)
		}
	}

	stats := plugin.GetStats()["transport_observations"].(map[string]uint64)
	if got := stats["connection_acquisitions_total"]; got != 2 {
		t.Fatalf("expected two connection acquisitions, got %d (%v)", got, stats)
	}
	if got := stats["connections_new_total"]; got < 1 {
		t.Fatalf("expected at least one new connection, got %d (%v)", got, stats)
	}
	if got := stats["connections_reused_total"]; got < 1 {
		t.Fatalf("expected a reused keep-alive connection, got %d (%v)", got, stats)
	}
	if got := stats["connect_attempts_total"]; got < 1 {
		t.Fatalf("expected at least one dial attempt, got %d (%v)", got, stats)
	}
	if got := stats["connection_acquire_duration_ns_total"]; got == 0 {
		t.Fatalf("expected measured connection acquisition duration, got %d", got)
	}
}
