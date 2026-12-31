package api

import (
	"net/http"
)

// getGatewayBackendTelemetry returns a bounded-window aggregate from the
// configured backend telemetry provider. It never serializes raw events.
func (api *ManagementAPI) getGatewayBackendTelemetry(w http.ResponseWriter, r *http.Request) {
	since, err := telemetrySince(r)
	if err != nil {
		api.writeError(w, "since must be an RFC3339 timestamp", http.StatusBadRequest)
		return
	}

	api.mu.RLock()
	provider := api.backendTelemetry
	api.mu.RUnlock()
	if provider == nil {
		api.writeError(w, "backend telemetry is not available", http.StatusNotImplemented)
		return
	}

	api.writeJSON(w, provider.BackendTelemetry(since))
}
