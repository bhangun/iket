package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

// The detailed legacy limiter/policy alert aggregators are not implemented by
// the phase-based runtime yet. These tests protect the explicit capability
// boundary: management must return 501 instead of fabricating empty results or
// attaching a legacy gateway to the phase-based ManagementAPI.
func TestGatewayAlertEndpointsReportUnavailableRuntimeCapabilities(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	gw := newRuntimeManagementTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	tests := []struct {
		name            string
		method          string
		path            string
		handler         http.HandlerFunc
		expectedMessage string
	}{
		{
			name:            "limit hits",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/limit-hits",
			handler:         api.getGatewayLimitHits,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "limit buckets",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/limit-buckets",
			handler:         api.getGatewayLimitBuckets,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "limit classes",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/limit-classes",
			handler:         api.getGatewayLimitClasses,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "limit class alerts",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/limit-class-alerts",
			handler:         api.getGatewayLimitClassAlerts,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "notify limit class alerts",
			method:          http.MethodPost,
			path:            "/api/v1/gateway/limit-class-alerts/notify",
			handler:         api.notifyGatewayLimitClassAlerts,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "limit alerts",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/limit-alerts",
			handler:         api.getGatewayLimitAlerts,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "notify limit alerts",
			method:          http.MethodPost,
			path:            "/api/v1/gateway/limit-alerts/notify",
			handler:         api.notifyGatewayLimitAlerts,
			expectedMessage: "rate-limit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "policy hits",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/policy-hits",
			handler:         api.getGatewayPolicyHits,
			expectedMessage: "policy-hit telemetry is not available in the phase-based runtime",
		},
		{
			name:            "policy alerts",
			method:          http.MethodGet,
			path:            "/api/v1/gateway/policy-alerts",
			handler:         api.getGatewayPolicyAlerts,
			expectedMessage: "policy alert aggregation is not available in the phase-based runtime",
		},
		{
			name:            "notify policy alerts",
			method:          http.MethodPost,
			path:            "/api/v1/gateway/policy-alerts/notify",
			handler:         api.notifyGatewayPolicyAlerts,
			expectedMessage: "policy alert aggregation is not available in the phase-based runtime",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			resp := httptest.NewRecorder()

			tt.handler(resp, req)

			if resp.Code != http.StatusNotImplemented {
				t.Fatalf("expected 501 Not Implemented, got %d: %s", resp.Code, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), tt.expectedMessage) {
				t.Fatalf("expected capability message %q, got %q", tt.expectedMessage, resp.Body.String())
			}
		})
	}
}
