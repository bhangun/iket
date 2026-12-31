package api

import (
	"time"

	"github.com/bhangun/iket/pkg/core/telemetry"
)

// BackendTelemetryProvider supplies a bounded-window backend summary to the
// management API. Implementations may adapt any gateway runtime without
// coupling the API package to a concrete gateway implementation.
type BackendTelemetryProvider interface {
	BackendTelemetry(since time.Time) telemetry.BackendSummary
}

// SetBackendTelemetryProvider replaces the optional backend telemetry source.
// Pass nil to make the endpoint report that the capability is unavailable.
func (api *ManagementAPI) SetBackendTelemetryProvider(provider BackendTelemetryProvider) {
	api.mu.Lock()
	defer api.mu.Unlock()
	api.backendTelemetry = provider
}
