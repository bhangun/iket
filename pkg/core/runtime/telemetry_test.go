package runtime

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/compiler"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

func TestAccessLogMiddlewareRecordsRequestTelemetry(t *testing.T) {
	gateway := &Gateway{
		logger:    logging.NewLogger(false),
		telemetry: telemetry.NewRecorder(8),
	}
	handler := gateway.accessLogMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/untrusted/path/with/identifier", nil)
	handler.ServeHTTP(response, request)

	snapshot := gateway.TelemetrySnapshot(time.Time{})
	if snapshot.TotalEvents != 1 || snapshot.ByKind[telemetry.KindRequest] != 1 {
		t.Fatalf("expected one request event, got %+v", snapshot)
	}
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one retained event, got %d", len(snapshot.Events))
	}
	event := snapshot.Events[0]
	if event.StatusCode != http.StatusServiceUnavailable || event.Outcome != "error" {
		t.Fatalf("unexpected request event: %+v", event)
	}
	if event.Duration < 0 {
		t.Fatalf("request duration must not be negative: %s", event.Duration)
	}
	if event.Route != "" || event.Service != "" || event.Reason != "" {
		t.Fatalf("request telemetry must not capture arbitrary request path data: %+v", event)
	}
}

func TestRuntimeCanRecordTypedPhaseTelemetry(t *testing.T) {
	gateway := &Gateway{telemetry: telemetry.NewRecorder(4)}
	err := gateway.RecordTelemetryEvent(telemetry.Event{
		Kind:    telemetry.KindPolicy,
		Service: "catalog",
		Route:   "/items",
		Reason:  "policy_denied",
	})
	if err != nil {
		t.Fatalf("record phase event: %v", err)
	}

	snapshot := gateway.TelemetrySnapshot(time.Time{})
	if snapshot.TotalEvents != 1 || snapshot.ByKind[telemetry.KindPolicy] != 1 {
		t.Fatalf("unexpected phase telemetry snapshot: %+v", snapshot)
	}
	if got := snapshot.Events[0].Service; got != "catalog" {
		t.Fatalf("expected service dimension catalog, got %q", got)
	}
}

func TestRuntimeTelemetrySnapshotIsAvailableBeforeAnyEvents(t *testing.T) {
	gateway := &Gateway{telemetry: telemetry.NewRecorder(4)}
	snapshot := gateway.TelemetrySnapshot(time.Time{})
	if snapshot.TotalEvents != 0 || snapshot.Events == nil || snapshot.ByKind == nil {
		t.Fatalf("expected initialized empty snapshot, got %+v", snapshot)
	}
}

func TestAccessLogMiddlewareAttributesCompiledServiceAndRoute(t *testing.T) {
	gateway := &Gateway{
		logger:    logging.NewLogger(false),
		telemetry: telemetry.NewRecorder(8),
	}
	gateway.current.Store(&compiler.CompiledConfig{
		Routes: []*compiler.CompiledRoute{{
			ID:      "catalog-items",
			Path:    "/items",
			Methods: []string{http.MethodGet},
			Enabled: true,
			Metadata: map[string]interface{}{
				"service": "catalog",
			},
		}},
	})
	handler := gateway.accessLogMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/items", nil))

	snapshot := gateway.TelemetrySnapshot(time.Time{})
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one request event, got %+v", snapshot)
	}
	event := snapshot.Events[0]
	if event.Service != "catalog" || event.Route != "catalog-items" {
		t.Fatalf("expected stable service/route dimensions, got %+v", event)
	}
}
