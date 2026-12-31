package gateway

import (
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/telemetry"
)

// recordBackendObservation emits only stable route/service dimensions and
// bounded outcome metadata. Backend URLs and raw transport errors are excluded.
func (g *Gateway) recordBackendObservation(route config.RouterConfig, outcome, reason string, statusCode int, latency time.Duration) {
	if g == nil || g.telemetry == nil {
		return
	}
	_ = g.telemetry.Record(telemetry.Event{
		Kind:       telemetry.KindBackend,
		Service:    route.ServiceName,
		Route:      route.Path,
		Outcome:    outcome,
		Reason:     reason,
		StatusCode: statusCode,
		Duration:   latency,
	})
}

// BackendTelemetrySnapshot returns the bounded backend event history.
func (g *Gateway) BackendTelemetrySnapshot(since time.Time) telemetry.Snapshot {
	if g == nil || g.telemetry == nil {
		return telemetry.Snapshot{ByKind: map[telemetry.Kind]uint64{}, Events: []telemetry.Event{}}
	}
	return g.telemetry.Snapshot(since)
}
