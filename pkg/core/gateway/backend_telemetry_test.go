package gateway

import (
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/telemetry"
)

func TestRecordBackendObservationUsesOnlyStableDimensions(t *testing.T) {
	recorder := telemetry.NewRecorder(8)
	gateway := &Gateway{telemetry: recorder}
	gateway.recordBackendObservation(config.RouterConfig{
		ServiceName: "payments",
		Path:        "/v1/charge",
	}, "failure", "transport_error", 502, 12*time.Millisecond)

	snapshot := gateway.BackendTelemetrySnapshot(time.Time{})
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one backend event, got %d", len(snapshot.Events))
	}
	event := snapshot.Events[0]
	if event.Kind != telemetry.KindBackend || event.Service != "payments" || event.Route != "/v1/charge" {
		t.Fatalf("unexpected backend dimensions: %+v", event)
	}
	if event.Outcome != "failure" || event.Reason != "transport_error" || event.StatusCode != 502 {
		t.Fatalf("unexpected backend outcome: %+v", event)
	}
	if event.Duration != 12*time.Millisecond {
		t.Fatalf("unexpected latency: %s", event.Duration)
	}
}

func TestBackendTelemetrySnapshotNilGatewayIsSafe(t *testing.T) {
	var gateway *Gateway
	snapshot := gateway.BackendTelemetrySnapshot(time.Time{})
	if len(snapshot.Events) != 0 || snapshot.Events == nil {
		t.Fatalf("expected initialized empty snapshot: %+v", snapshot)
	}
}
