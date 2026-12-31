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

func TestGatewayTelemetryHandlersReturnAggregatesFromPhaseRuntime(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	events := []telemetry.Event{
		{At: now.Add(-2 * time.Minute), Kind: telemetry.KindRequest, Service: "agent", Route: "route-chat", Outcome: "success", StatusCode: 200, Duration: 40 * time.Millisecond},
		{At: now.Add(-time.Minute), Kind: telemetry.KindRequest, Service: "agent", Route: "route-chat", Outcome: "error", StatusCode: 503, Duration: 80 * time.Millisecond},
		{At: now.Add(-time.Minute), Kind: telemetry.KindRateLimit, Service: "agent", Route: "route-chat", LimitType: "rate_limit", KeyType: "api_key", BucketID: "opaque-bucket-1", BucketClass: "standard"},
		{At: now.Add(-time.Minute), Kind: telemetry.KindPolicy, Service: "agent", Route: "route-chat", Reason: "tool_allowlist"},
	}
	for _, event := range events { if err := gateway.RecordTelemetryEvent(event); err != nil { t.Fatalf("record telemetry event: %v", err) } }
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	tests := []struct { name string; handler http.HandlerFunc; decode func([]byte) error }{
		{name: "requests", handler: api.getGatewayRequestTelemetry, decode: func(body []byte) error {
			var got telemetry.RequestSummary; if err := json.Unmarshal(body, &got); err != nil { return err }
			if got.Total != 2 || len(got.Outcomes) != 2 || len(got.StatusCodes) != 2 || len(got.Routes) != 1 { t.Fatalf("unexpected request summary: %+v", got) }
			if got.Routes[0].Count != 2 || got.Routes[0].ErrorCount != 1 || got.AverageLatency != 60*time.Millisecond { t.Fatalf("unexpected request aggregates: %+v", got) }; return nil
		}},
		{name: "rate limits", handler: api.getGatewayRateLimitTelemetry, decode: func(body []byte) error {
			var got telemetry.RateLimitSummary; if err := json.Unmarshal(body, &got); err != nil { return err }
			if got.Total != 1 || len(got.Types) != 1 || len(got.Routes) != 1 || len(got.Buckets) != 1 { t.Fatalf("unexpected rate-limit summary: %+v", got) }
			if got.Buckets[0].BucketID != "opaque-bucket-1" || got.Buckets[0].Count != 1 { t.Fatalf("unexpected bucket aggregate: %+v", got.Buckets[0]) }; return nil
		}},
		{name: "policies", handler: api.getGatewayPolicyTelemetry, decode: func(body []byte) error {
			var got telemetry.PolicySummary; if err := json.Unmarshal(body, &got); err != nil { return err }
			if got.Total != 1 || len(got.Reasons) != 1 || got.Reasons[0].Value != "tool_allowlist" || len(got.Routes) != 1 { t.Fatalf("unexpected policy summary: %+v", got) }; return nil
		}},
	}
	for _, tc := range tests { t.Run(tc.name, func(t *testing.T) { rec := httptest.NewRecorder(); req := httptest.NewRequest(http.MethodGet, "/", nil); tc.handler(rec, req); if rec.Code != http.StatusOK { t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String()) }; if err := tc.decode(rec.Body.Bytes()); err != nil { t.Fatal(err) } }) }
}

func TestGatewayTelemetryHandlersFilterSince(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	old := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC); recent := old.Add(time.Minute)
	for _, event := range []telemetry.Event{{At: old, Kind: telemetry.KindRequest, Outcome: "success", StatusCode: 200}, {At: recent, Kind: telemetry.KindRequest, Outcome: "error", StatusCode: 503}} { if err := gateway.RecordTelemetryEvent(event); err != nil { t.Fatal(err) } }
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil); rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/?since="+recent.Format(time.RFC3339Nano), nil); api.getGatewayRequestTelemetry(rec, req)
	if rec.Code != http.StatusOK { t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String()) }
	var got telemetry.RequestSummary; if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil { t.Fatal(err) }
	if got.Total != 1 || len(got.Outcomes) != 1 || got.Outcomes[0].Value != "error" { t.Fatalf("since filter did not exclude older event: %+v", got) }
}

func TestGatewayTelemetryHandlersValidateSince(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}}); api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	handlers := []http.HandlerFunc{api.getGatewayRequestTelemetry, api.getGatewayRateLimitTelemetry, api.getGatewayPolicyTelemetry}
	for _, handler := range handlers { rec := httptest.NewRecorder(); req := httptest.NewRequest(http.MethodGet, "/?since=not-a-time", nil); handler(rec, req); if rec.Code != http.StatusBadRequest { t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String()) } }
}

func TestTelemetrySinceAcceptsRFC3339Nano(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?since=2026-12-10T10:30:00.123Z", nil); got, err := telemetrySince(req); if err != nil { t.Fatal(err) }
	if got.IsZero() || got.Nanosecond() != 123000000 { t.Fatalf("unexpected parsed timestamp: %s", got) }
}
