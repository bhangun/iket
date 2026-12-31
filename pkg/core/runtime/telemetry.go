package runtime

import (
	"time"

	"github.com/bhangun/iket/pkg/core/telemetry"
)

// RateLimitTelemetry returns deterministic aggregates from the runtime's
// retained rate-limit event history. The history is bounded; this is not a
// durable or lifetime counter API.
func (g *Gateway) RateLimitTelemetry(since time.Time) telemetry.RateLimitSummary {
	snapshot := g.TelemetrySnapshot(since)
	return telemetry.AggregateRateLimits(snapshot.Events, since)
}

// PolicyTelemetry returns deterministic aggregates from the runtime's
// retained policy event history. The history is bounded; this is not a
// durable or lifetime counter API.
func (g *Gateway) PolicyTelemetry(since time.Time) telemetry.PolicySummary {
	snapshot := g.TelemetrySnapshot(since)
	return telemetry.AggregatePolicies(snapshot.Events, since)
}

// RequestTelemetry returns a deterministic summary of retained request events.
// The summary is bounded by recorder history and is not a durable lifetime view.
func (g *Gateway) RequestTelemetry(since time.Time) telemetry.RequestSummary {
	snapshot := g.TelemetrySnapshot(since)
	return telemetry.AggregateRequests(snapshot.Events, since)
}
