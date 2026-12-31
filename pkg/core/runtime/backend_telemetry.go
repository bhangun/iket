package runtime

import (
	"time"

	"github.com/bhangun/iket/pkg/core/telemetry"
)

// BackendTelemetry returns deterministic aggregates from retained backend
// observations. The recorder is bounded, so this is not a durable event log.
func (g *Gateway) BackendTelemetry(since time.Time) telemetry.BackendSummary {
	snapshot := g.TelemetrySnapshot(since)
	return telemetry.AggregateBackends(snapshot.Events, since)
}
