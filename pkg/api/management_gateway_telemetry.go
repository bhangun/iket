package api

import (
	"net/http"
	"strings"
	"time"
)

// telemetrySince parses the optional RFC3339Nano lower bound used by summary
// endpoints. An omitted value means all events still retained by the recorder.
func telemetrySince(r *http.Request) (time.Time, error) {
	value := strings.TrimSpace(r.URL.Query().Get("since"))
	if value == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, value)
}

// getGatewayRateLimitTelemetry returns aggregates over the bounded in-memory
// event history. It does not represent durable or lifetime request totals.
func (api *ManagementAPI) getGatewayRateLimitTelemetry(w http.ResponseWriter, r *http.Request) {
	since, err := telemetrySince(r)
	if err != nil {
		api.writeError(w, "since must be an RFC3339 timestamp", http.StatusBadRequest)
		return
	}
	api.writeJSON(w, api.gateway.RateLimitTelemetry(since))
}

// getGatewayPolicyTelemetry returns aggregates over the bounded in-memory
// event history. It does not represent durable or lifetime policy totals.
func (api *ManagementAPI) getGatewayPolicyTelemetry(w http.ResponseWriter, r *http.Request) {
	since, err := telemetrySince(r)
	if err != nil {
		api.writeError(w, "since must be an RFC3339 timestamp", http.StatusBadRequest)
		return
	}
	api.writeJSON(w, api.gateway.PolicyTelemetry(since))
}

// getGatewayRequestTelemetry returns request outcomes and latency statistics
// over the bounded in-memory event history, not durable lifetime totals.
func (api *ManagementAPI) getGatewayRequestTelemetry(w http.ResponseWriter, r *http.Request) {
	since, err := telemetrySince(r)
	if err != nil {
		api.writeError(w, "since must be an RFC3339 timestamp", http.StatusBadRequest)
		return
	}
	api.writeJSON(w, api.gateway.RequestTelemetry(since))
}
