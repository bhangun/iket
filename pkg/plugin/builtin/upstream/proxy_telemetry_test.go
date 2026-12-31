package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

func TestUpstreamProxyEmitsBackendTelemetry(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer upstream.Close()

	recorder := telemetry.NewRecorder(0)
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	defer plugin.Close()

	exec := engine.NewExecutionContext(context.Background(), "request-1", "", "route-checkout")
	exec.Telemetry = recorder
	exec.SetState("service_name", "payments")
	exec.SetState("compiled_route", map[string]interface{}{"upstream": upstream.URL})
	exec.SetState("http_request", httptest.NewRequest(http.MethodGet, "/orders", nil))
	response := httptest.NewRecorder()
	exec.SetState("http_response", response)

	if err := plugin.Execute(exec); err != nil {
		t.Fatalf("execute proxy: %v", err)
	}

	snapshot := recorder.Snapshot(time.Time{})
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one backend event, got %+v", snapshot.Events)
	}
	event := snapshot.Events[0]
	if event.Kind != telemetry.KindBackend || event.Outcome != "failure" || event.Reason != "upstream_status" {
		t.Fatalf("unexpected backend event: %+v", event)
	}
	if event.Service != "payments" || event.Route != "route-checkout" || event.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("backend dimensions/status missing: %+v", event)
	}
	if event.Duration <= 0 {
		t.Fatalf("expected positive backend duration, got %s", event.Duration)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), upstream.URL) || strings.Contains(string(encoded), "orders") {
		t.Fatalf("backend telemetry leaked destination/request data: %s", encoded)
	}
}

func TestUpstreamProxyEmitsTransportFailureWithoutRawError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	upstreamURL := upstream.URL
	upstream.Close()

	recorder := telemetry.NewRecorder(0)
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	defer plugin.Close()

	exec := engine.NewExecutionContext(context.Background(), "request-2", "", "route-catalog")
	exec.Telemetry = recorder
	exec.SetState("service_name", "catalog")
	exec.SetState("compiled_route", map[string]interface{}{"upstream": upstreamURL})
	exec.SetState("http_request", httptest.NewRequest(http.MethodGet, "/items", nil))
	response := httptest.NewRecorder()
	exec.SetState("http_response", response)

	if err := plugin.Execute(exec); err != nil {
		t.Fatalf("transport failure should be represented by a gateway response, got execution error: %v", err)
	}
	if response.Code != http.StatusBadGateway {
		t.Fatalf("expected gateway 502 response, got %d", response.Code)
	}
	snapshot := recorder.Snapshot(time.Time{})
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one backend event, got %+v", snapshot.Events)
	}
	event := snapshot.Events[0]
	if event.Outcome != "failure" || event.Reason != "transport_error" {
		t.Fatalf("unexpected transport failure event: %+v", event)
	}
	if event.Service != "catalog" || event.Route != "route-catalog" {
		t.Fatalf("backend dimensions missing: %+v", event)
	}
	if event.Reason == upstreamURL {
		t.Fatalf("raw upstream URL leaked into reason: %+v", event)
	}
}
