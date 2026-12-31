package upstream

import (
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/logging"
)

func TestReconcileBackendHealthTracksCircuitStateWithoutProbeConfiguration(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	defer func() { _ = plugin.Close() }()

	backend := backendpool.Backend{ID: "catalog", Endpoint: "http://catalog.internal"}
	if err := plugin.ReconcileBackendHealth([]backendpool.Backend{backend}); err != nil {
		t.Fatalf("reconcile initial backend: %v", err)
	}
	policy := backendpool.HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	oldPermit, _, err := plugin.backendHealth.AcquirePermitForBackend(backend, policy)
	if err != nil || oldPermit == nil {
		t.Fatalf("acquire initial permit: permit=%v err=%v", oldPermit, err)
	}

	if err := plugin.ReconcileBackendHealth(nil); err != nil {
		t.Fatalf("remove backend: %v", err)
	}
	if err := plugin.ReconcileBackendHealth([]backendpool.Backend{backend}); err != nil {
		t.Fatalf("re-add backend: %v", err)
	}
	newPermit, _, err := plugin.backendHealth.AcquirePermitForBackend(backend, policy)
	if err != nil || newPermit == nil {
		t.Fatalf("acquire replacement permit: permit=%v err=%v", newPermit, err)
	}
	if _, err := newPermit.Success(); err != nil {
		t.Fatal(err)
	}
	if _, err := oldPermit.Failure(); err != nil {
		t.Fatal(err)
	}

	state, err := plugin.backendHealth.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "closed" || state.ConsecutiveFailures != 0 {
		t.Fatalf("late request completion changed replacement circuit: %#v", state)
	}
}
