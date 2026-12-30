package runtime

import (
	"errors"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/compiler"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/bhangun/iket/pkg/logging"
)

type runtimeHealthReconciler struct {
	calls [][]backendpool.Backend
	err error
}

func (*runtimeHealthReconciler) Name() string { return "upstream_proxy" }
func (*runtimeHealthReconciler) Phase() engine.Phase { return engine.PhaseUpstream }
func (*runtimeHealthReconciler) Priority() int { return 10 }
func (*runtimeHealthReconciler) Execute(*engine.ExecutionContext) error { return nil }
func (*runtimeHealthReconciler) OnFailure() engine.FailureMode { return engine.FailureModeDeny }
func (*runtimeHealthReconciler) Timeout() time.Duration { return time.Second }
func (*runtimeHealthReconciler) Initialize(map[string]interface{}) error { return nil }
func (p *runtimeHealthReconciler) ReconcileBackendHealth(backends []backendpool.Backend) error {
	copy := append([]backendpool.Backend(nil), backends...)
	p.calls = append(p.calls, copy)
	return p.err
}

func TestGatewayReconcilesBackendHealthBeforeConfigurationPublication(t *testing.T) {
	registry := plugin.NewRegistry(nil)
	reconciler := &runtimeHealthReconciler{}
	if err := registry.Register(reconciler); err != nil {
		t.Fatalf("register upstream reconciler: %v", err)
	}
	gateway := &Gateway{registry: registry, logger: logging.NewLogger(false)}
	backend := backendpool.Backend{
		ID: "catalog-primary",
		Endpoint: "https://catalog.internal",
		HealthCheck: &backendpool.HealthCheckConfig{Path: "/readyz", Interval: 10 * time.Second, Timeout: 2 * time.Second},
	}
	nonProbedBackend := backendpool.Backend{ID: "catalog-secondary", Endpoint: "https://catalog-secondary.internal"}
	compiled := &compiler.CompiledConfig{
		Version: "v2",
		Routes: []*compiler.CompiledRoute{{Backends: []backendpool.Backend{backend, nonProbedBackend}}},
	}
	if err := gateway.applyConfig(compiled); err != nil {
		t.Fatalf("apply config: %v", err)
	}
	if gateway.getCurrentConfig() != compiled {
		t.Fatal("compiled configuration was not published")
	}
	if len(reconciler.calls) != 1 || len(reconciler.calls[0]) != 2 ||
		reconciler.calls[0][0].ID != backend.ID || reconciler.calls[0][1].ID != nonProbedBackend.ID {
		t.Fatalf("runtime must reconcile all compiled backends, including those without probes: %#v", reconciler.calls)
	}
}

func TestGatewayRejectsConfigurationWhenBackendHealthReconciliationFails(t *testing.T) {
	registry := plugin.NewRegistry(nil)
	reconciler := &runtimeHealthReconciler{err: errors.New("registry capacity exceeded")}
	if err := registry.Register(reconciler); err != nil {
		t.Fatalf("register upstream reconciler: %v", err)
	}
	gateway := &Gateway{registry: registry}
	previous := &compiler.CompiledConfig{Version: "v1"}
	gateway.current.Store(previous)
	candidate := &compiler.CompiledConfig{
		Version: "v2",
		Routes: []*compiler.CompiledRoute{{Backends: []backendpool.Backend{{
			ID: "catalog-primary", Endpoint: "https://catalog.internal",
			HealthCheck: &backendpool.HealthCheckConfig{Path: "/readyz", Interval: 10 * time.Second, Timeout: 2 * time.Second},
		}}}},
	}
	if err := gateway.applyConfig(candidate); err == nil {
		t.Fatal("expected reconciliation failure to reject configuration")
	}
	if gateway.getCurrentConfig() != previous {
		t.Fatal("failed reconciliation published the candidate configuration")
	}
}
