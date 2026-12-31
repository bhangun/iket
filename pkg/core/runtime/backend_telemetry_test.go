package runtime

import (
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/telemetry"
)

func TestBackendTelemetryAggregatesRecordedRuntimeEvents(t *testing.T) {
	recorder := telemetry.NewRecorder(8)
	gateway := &Gateway{telemetry: recorder}
	if err := gateway.RecordTelemetryEvent(telemetry.Event{
		Kind: telemetry.KindBackend,
		Service: "payments",
		Route: "/v1/charge",
		Outcome: "failover",
		Reason: "primary_unhealthy",
		StatusCode: 502,
		Duration: 25*time.Millisecond,
	}); err != nil {
		t.Fatalf("record backend event: %v", err)
	}
	summary := gateway.BackendTelemetry(time.Time{})
	if summary.Total != 1 || len(summary.Routes) != 1 {
		t.Fatalf("unexpected backend summary: %+v", summary)
	}
	if summary.Routes[0].Failures != 1 || summary.Outcomes[0].Value != "failover" {
		t.Fatalf("backend event dimensions were not aggregated: %+v", summary)
	}
}

func TestBackendTelemetryUnavailableRecorderReturnsEmptySummary(t *testing.T) {
	var gateway *Gateway
	summary := gateway.BackendTelemetry(time.Time{})
	if summary.Total != 0 || summary.Outcomes == nil || summary.Routes == nil {
		t.Fatalf("expected safe empty summary: %+v", summary)
	}
}
