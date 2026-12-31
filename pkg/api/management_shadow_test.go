package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func TestGatewayShadowEndpointsReportUnavailableRuntimeCapabilities(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	api := NewManagementAPI(newRuntimeManagementTestGateway(t, cfg), logging.NewLogger(false), nil)

	tests := []struct {
		name            string
		handler         http.HandlerFunc
		expectedMessage string
	}{
		{
			name:            "shadow report",
			handler:         api.getGatewayShadowReport,
			expectedMessage: "shadow route reporting is not available in the phase-based runtime",
		},
		{
			name:            "shadow evaluation",
			handler:         api.getGatewayShadowEvaluation,
			expectedMessage: "shadow route evaluation is not available in the phase-based runtime",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			tt.handler(response, httptest.NewRequest(http.MethodGet, "/api/v1/gateway/shadow", nil))
			if response.Code != http.StatusNotImplemented {
				t.Fatalf("expected 501 Not Implemented, got %d: %s", response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), tt.expectedMessage) {
				t.Fatalf("expected capability message %q, got %q", tt.expectedMessage, response.Body.String())
			}
		})
	}
}
