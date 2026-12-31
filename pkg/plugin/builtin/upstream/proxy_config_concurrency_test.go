package upstream

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

// Configuration reload swaps the transport while request handlers may still
// hold the previous transport. Run this test with -race to validate that
// transport/config reads are synchronized and in-flight requests remain valid.
func TestConcurrentProxyConfigReloadAndRequests(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	target := proxyTarget(t, upstream)
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })

	const iterations = 40
	var workers sync.WaitGroup
	workers.Add(4)

	go func() {
		defer workers.Done()
		for i := 0; i < iterations; i++ {
			err := plugin.Initialize(map[string]interface{}{
				"enabled": true,
				"timeout": float64(5 + i%3),
				"max_idle_conns": float64(16 + i%8),
				"max_idle_conns_per_host": float64(4 + i%4),
				"max_retries": float64(i % 2),
				"preserve_host": i%2 == 0,
				"add_forwarded_headers": i%2 != 0,
			})
			if err != nil {
				t.Errorf("reload config: %v", err)
				return
			}
		}
	}()

	go func() {
		defer workers.Done()
		for i := 0; i < iterations; i++ {
			request := httptest.NewRequest(http.MethodGet, "/health", nil)
			execution := engine.NewExecutionContext(context.Background(), fmt.Sprintf("reload-%d", i), "", "route")
			response := httptest.NewRecorder()
			if err := plugin.proxyRequest(execution, response, request, target); err != nil {
				t.Errorf("proxy request: %v", err)
				return
			}
			if response.Code != http.StatusOK || response.Body.String() != "ok" {
				t.Errorf("unexpected response: status=%d body=%q", response.Code, response.Body.String())
				return
			}
		}
	}()

	go func() {
		defer workers.Done()
		for i := 0; i < iterations; i++ {
			_ = plugin.Health()
			_ = plugin.Timeout()
			_ = plugin.GetStats()
		}
	}()

	go func() {
		defer workers.Done()
		for i := 0; i < iterations; i++ {
			// CloseIdleConnections is safe while active requests use a captured
			// transport; it must not race with transport replacement.
			if err := plugin.Close(); err != nil {
				t.Errorf("close idle connections: %v", err)
				return
			}
		}
	}()

	workers.Wait()
}
