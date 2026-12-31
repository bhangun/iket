package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

func newTelemetryManagementTestAPI(t *testing.T) *ManagementAPI {
	t.Helper()
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	return NewManagementAPI(newRuntimeManagementTestGateway(t, cfg), logging.NewLogger(false), nil)
}

func TestGetGatewayRateLimitTelemetryUsesRuntimeEvents(t *testing.T) {
	api := newTelemetryManagementTestAPI(t)
	now := time.Now().UTC()
	events := []telemetry.Event{
		{At: now.Add(-time.Minute), Kind: telemetry.KindRateLimit, Service: "agent", Route: "chat", LimitType: "rate_limit", KeyType: "api_key"},
		{At: now.Add(-30 * time.Second), Kind: telemetry.KindRateLimit, Service: "agent", Route: "chat", LimitType: "concurrency_queue_full", KeyType: "jwt_sub", QueueWait: 120 * time.Millisecond},
	}
	for _, event := range events {
		if err := api.gateway.RecordTelemetryEvent(event); err != nil {
			t.Fatalf("record runtime event: %v", err)
		}
	}

	response := httptest.NewRecorder()
	api.getGatewayRateLimitTelemetry(response, httptest.NewRequest(http.MethodGet, "/api/v1/gateway/telemetry/rate-limits", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "\"total\":2") {
		t.Fatalf("expected two rate-limit events, got %s", response.Body.String())
	}
}

func TestGetGatewayPolicyTelemetryUsesRuntimeEvents(t *testing.T) {
	api := newTelemetryManagementTestAPI(t)
	now := time.Now().UTC()
	for _, event := range []telemetry.Event{
		{At: now.Add(-time.Minute), Kind: telemetry.KindPolicy, Service: "agent", Route: "chat", Reason: "request_content_policy"},
		{At: now.Add(-30 * time.Second), Kind: telemetry.KindPolicy, Service: "agent", Route: "chat", Reason: "request_content_policy"},
		{At: now.Add(-2 * time.Hour), Kind: telemetry.KindPolicy, Service: "agent", Route: "tools", Reason: "tool_allowlist"},
	} {
		if err := api.gateway.RecordTelemetryEvent(event); err != nil {
			t.Fatalf("record runtime event: %v", err)
		}
	}

	response := httptest.NewRecorder()
	api.getGatewayPolicyTelemetry(response, httptest.NewRequest(http.MethodGet, "/api/v1/gateway/telemetry/policies?since="+now.Add(-5*time.Minute).Format(time.RFC3339Nano), nil))
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "\"total\":2") || !strings.Contains(response.Body.String(), "request_content_policy") {
		t.Fatalf("expected two recent policy events, got %s", response.Body.String())
	}
}

func TestGatewayTelemetryRejectsInvalidSince(t *testing.T) {
	api := newTelemetryManagementTestAPI(t)
	response := httptest.NewRecorder()
	api.getGatewayRateLimitTelemetry(response, httptest.NewRequest(http.MethodGet, "/api/v1/gateway/telemetry/rate-limits?since=not-a-date", nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid since, got %d: %s", response.Code, response.Body.String())
	}
}
