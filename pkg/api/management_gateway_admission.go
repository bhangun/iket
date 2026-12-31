package api

import "net/http"

// getGatewayAdmission returns a consistent aggregate snapshot of the runtime
// proxy admission gate. The endpoint is protected by gateway.read.
func (api *ManagementAPI) getGatewayAdmission(w http.ResponseWriter, r *http.Request) {
	if api.gateway == nil {
		api.writeError(w, "gateway runtime is unavailable", http.StatusServiceUnavailable)
		return
	}
	api.writeJSON(w, api.gateway.AdmissionDiagnostics())
}
