package upstream

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
)

func TestDiagnosticsExposeProbeAndCircuitIndependently(t *testing.T) {
	plugin := newBackendPoolTestPlugin(t)
	backend := testHealthCheckBackend()
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error { return nil })
	if err := checker.Register(backend); err != nil {
		t.Fatalf("Register: %v", err)
	}
	defer checker.Close()
	deadline := time.Now().Add(time.Second)
	for !checker.Healthy(backend.ID) && time.Now().Before(deadline) { time.Sleep(time.Millisecond) }
	if !checker.Healthy(backend.ID) { t.Fatal("active probe did not become healthy") }

	registry := backendpool.NewHealthRegistry(nil)
	policy := backendpool.HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute, HalfOpenMaxRequests: 1, RecoverySuccessThreshold: 1}
	if _, err := registry.RecordFailure(backend.ID, policy); err != nil { t.Fatalf("RecordFailure: %v", err) }
	plugin.activeHealth = checker
	plugin.backendHealth = registry

	diagnostics := plugin.Diagnostics()
	health, ok := diagnostics["backend_health"].(map[string]interface{})
	if !ok { t.Fatalf("backend health diagnostics missing: %#v", diagnostics) }
	probeCounts := health["probe_counts"].(map[string]int)
	circuitCounts := health["circuit_counts"].(map[string]int)
	if probeCounts["healthy"] != 1 || circuitCounts["open"] != 1 {
		t.Fatalf("probe and circuit signals were collapsed or incorrect: %#v %#v", probeCounts, circuitCounts)
	}
	encoded := strings.ToLower(strings.TrimSpace(strings.Join(diagnostics["warning_codes"].([]string), ",")))
	if !strings.Contains(encoded, "upstream_backend_circuits_open") {
		t.Fatalf("open circuit warning missing: %q", encoded)
	}
	backendItems := health["backends"].([]map[string]interface{})
	if len(backendItems) != 1 { t.Fatalf("unexpected backend diagnostics: %#v", backendItems) }
	if _, ok := backendItems[0]["circuit"]; !ok { t.Fatal("circuit details missing") }
}
