package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

type stubBackendTelemetryProvider struct {
	since time.Time
	summary telemetry.BackendSummary
}

func (p *stubBackendTelemetryProvider) BackendTelemetry(since time.Time) telemetry.BackendSummary {
	p.since = since
	return p.summary
}

func TestGatewayBackendTelemetryUsesProviderAndSinceFilter(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	since := time.Date(2026, 12, 11, 10, 30, 0, 0, time.UTC)
	provider := &stubBackendTelemetryProvider{
		summary: telemetry.BackendSummary{Total: 2, Outcomes: []telemetry.CountByDimension{{Value: "success", Count: 2}}},
	}
	api.SetBackendTelemetryProvider(provider)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/?since="+since.Format(time.RFC3339Nano), nil)
	api.getGatewayBackendTelemetry(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !provider.since.Equal(since) {
		t.Fatalf("provider received since %s, want %s", provider.since, since)
	}
	if got := rec.Body.String(); got == "" || !containsBackendSummary(got) {
		t.Fatalf("response does not contain backend summary: %s", got)
	}
}

func TestGatewayBackendTelemetryUnavailableWithoutProvider(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	api.SetBackendTelemetryProvider(nil)

	rec := httptest.NewRecorder()
	api.getGatewayBackendTelemetry(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGatewayBackendTelemetryRejectsInvalidSince(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	rec := httptest.NewRecorder()
	api.getGatewayBackendTelemetry(rec, httptest.NewRequest(http.MethodGet, "/?since=invalid", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}

func containsBackendSummary(body string) bool {
	return len(body) > 0 && body[0] == '{' &&
		// The aggregate schema is deliberately small; raw events are not returned.
		containsString(body, "\"total\":2")
}

func containsString(value, part string) bool {
	for i := 0; i+len(part) <= len(value); i++ {
		if value[i:i+len(part)] == part {
			return true
		}
	}
	return false
}

func TestGatewayBackendTelemetryReadsPhaseRuntimeRecorder(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	if err := gateway.RecordTelemetryEvent(telemetry.Event{
		At: now, Kind: telemetry.KindBackend, Service: "inventory",
		Route: "route-items", Outcome: "failure", Reason: "upstream_status",
		StatusCode: http.StatusBadGateway, Duration: 25 * time.Millisecond,
	}); err != nil {
		t.Fatalf("record backend event: %v", err)
	}
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	rec := httptest.NewRecorder()
	api.getGatewayBackendTelemetry(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got telemetry.BackendSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 1 || len(got.Routes) != 1 || got.Routes[0].Service != "inventory" || got.Routes[0].Failures != 1 {
		t.Fatalf("unexpected runtime backend summary: %+v", got)
	}
}
