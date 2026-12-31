package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/telemetry"
)

type telemetryRecorderFunc func(telemetry.Event) error

func (f telemetryRecorderFunc) Record(event telemetry.Event) error { return f(event) }

func TestExecutionContextRecordsRouteScopedEvent(t *testing.T) {
	var recorded telemetry.Event
	ctx := NewExecutionContext(context.Background(), "request-id", "192.0.2.1", "route-42")
	ctx.Telemetry = telemetryRecorderFunc(func(event telemetry.Event) error {
		recorded = event
		return nil
	})
	ctx.SetState("service_name", "billing")

	ctx.RecordTelemetryEvent(telemetry.Event{
		Kind: telemetry.KindRateLimit, Outcome: "limited",
		Reason: "limit_exceeded", Duration: 3 * time.Millisecond,
	})

	if recorded.Kind != telemetry.KindRateLimit || recorded.Route != "route-42" || recorded.Service != "billing" {
		t.Fatalf("unexpected telemetry event: %+v", recorded)
	}
	if recorded.Outcome != "limited" || recorded.Reason != "limit_exceeded" {
		t.Fatalf("unexpected event dimensions: %+v", recorded)
	}
	if recorded.Duration != 3*time.Millisecond {
		t.Fatalf("unexpected event duration: %s", recorded.Duration)
	}
}

func TestExecutionContextTelemetryFailureDoesNotAffectRequest(t *testing.T) {
	ctx := NewExecutionContext(context.Background(), "request-id", "192.0.2.1", "route-42")
	ctx.Telemetry = telemetryRecorderFunc(func(telemetry.Event) error {
		return errors.New("recorder unavailable")
	})

	// Event delivery is best-effort and must not turn an otherwise valid
	// request execution into a failure.
	ctx.RecordTelemetryEvent(telemetry.Event{Kind: telemetry.KindPolicy, Outcome: "allowed"})
}
