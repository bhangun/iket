package traffic

import (
	"context"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

func TestRateLimitPluginEmitsTypedTelemetryWithoutBucketSecrets(t *testing.T) {
	logger := logging.NewLogger(false)
	plugin := NewRateLimitPlugin(logger)
	defer func() { _ = plugin.Close() }()

	if err := plugin.Initialize(map[string]interface{}{
		"enabled": true,
		"requests_per_second": 0.01,
		"burst": 1,
		"strategy": string(StrategyPerRoute),
		"bucket_class": "payments",
	}); err != nil {
		t.Fatalf("initialize plugin: %v", err)
	}

	recorder := telemetry.NewRecorder(4)
	ctx := engine.NewExecutionContext(context.Background(), "request-id", "192.0.2.1", "billing:/v1/pay")
	ctx.Telemetry = recorder
	ctx.SetState("service_name", "billing")

	if err := plugin.Execute(ctx); err != nil {
		t.Fatalf("first request should be allowed: %v", err)
	}
	if err := plugin.Execute(ctx); err == nil {
		t.Fatal("second request should be rate limited")
	}

	snapshot := recorder.Snapshot(time.Time{})
	if snapshot.TotalEvents != 2 || len(snapshot.Events) != 2 {
		t.Fatalf("expected allowed and limited events, got %+v", snapshot)
	}
	allowed, limited := snapshot.Events[0], snapshot.Events[1]
	if allowed.Service != "billing" || limited.Service != "billing" {
		t.Fatalf("service metadata should be attached by the execution context: allowed=%+v limited=%+v", allowed, limited)
	}
	if allowed.Kind != telemetry.KindRateLimit || allowed.Outcome != "allowed" ||
		allowed.LimitType != "token_bucket" || allowed.KeyType != string(StrategyPerRoute) {
		t.Fatalf("unexpected allowed event: %+v", allowed)
	}
	if limited.Outcome != "limited" || limited.Reason != "retry_delay" ||
		limited.QueueWait <= 0 || limited.LimitType != "token_bucket" {
		t.Fatalf("unexpected limited event: %+v", limited)
	}
	if allowed.BucketID != "" || limited.BucketID != "" {
		t.Fatal("raw limiter keys must not be recorded as bucket identifiers")
	}
	if allowed.BucketClass != "payments" || limited.BucketClass != "payments" {
		t.Fatalf("configured bucket class should be attached to every event: allowed=%+v limited=%+v", allowed, limited)
	}
}

func TestRateLimitPluginRejectsUnsafeBucketClass(t *testing.T) {
	plugin := NewRateLimitPlugin(logging.NewLogger(false))
	defer func() { _ = plugin.Close() }()
	if err := plugin.Initialize(map[string]interface{}{
		"enabled": true,
		"bucket_class": "customer@example.com",
	}); err == nil {
		t.Fatal("expected unsafe bucket class to be rejected")
	}
}
