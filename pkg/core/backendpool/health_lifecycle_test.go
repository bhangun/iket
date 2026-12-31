package backendpool

import (
	"errors"
	"testing"
	"time"
)

func TestHealthRegistryReconcileFencesPermitAfterRemovalAndReaddition(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	backend := Backend{ID: "catalog", Endpoint: "http://catalog-a.internal"}

	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	oldPermit, _, err := registry.AcquirePermitForBackend(backend, policy)
	if err != nil || oldPermit == nil {
		t.Fatalf("acquire old permit: permit=%v err=%v", oldPermit, err)
	}
	if err := registry.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}

	newPermit, _, err := registry.AcquirePermitForBackend(backend, policy)
	if err != nil || newPermit == nil {
		t.Fatalf("acquire replacement permit: permit=%v err=%v", newPermit, err)
	}
	if _, err := newPermit.Success(); err != nil {
		t.Fatal(err)
	}
	if _, err := oldPermit.Failure(); err != nil {
		t.Fatal(err)
	}

	state, err := registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "closed" || state.ConsecutiveFailures != 0 {
		t.Fatalf("stale permit mutated replacement state: %#v", state)
	}
}

func TestHealthRegistryReconcileFencesPermitAfterEndpointRotation(t *testing.T) {
	registry := NewHealthRegistry(nil)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	oldBackend := Backend{ID: "catalog", Endpoint: "http://catalog-a.internal"}
	newBackend := Backend{ID: "catalog", Endpoint: "http://catalog-b.internal"}

	if err := registry.Reconcile([]Backend{oldBackend}); err != nil {
		t.Fatal(err)
	}
	oldPermit, _, err := registry.AcquirePermitForBackend(oldBackend, policy)
	if err != nil || oldPermit == nil {
		t.Fatalf("acquire old permit: permit=%v err=%v", oldPermit, err)
	}
	if err := registry.Reconcile([]Backend{newBackend}); err != nil {
		t.Fatal(err)
	}
	newPermit, _, err := registry.AcquirePermitForBackend(newBackend, policy)
	if err != nil || newPermit == nil {
		t.Fatalf("acquire rotated permit: permit=%v err=%v", newPermit, err)
	}

	if _, err := oldPermit.Failure(); err != nil {
		t.Fatal(err)
	}
	if _, err := newPermit.Success(); err != nil {
		t.Fatal(err)
	}
	state, err := registry.Snapshot(newBackend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "closed" || state.ConsecutiveFailures != 0 {
		t.Fatalf("old endpoint permit mutated rotated backend: %#v", state)
	}
}

func TestHealthRegistryReconcilePreservesUnchangedCircuitState(t *testing.T) {
	registry := NewHealthRegistry(nil)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	backend := Backend{ID: "catalog", Endpoint: "https://catalog.internal"}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	permit, _, err := registry.AcquirePermitForBackend(backend, policy)
	if err != nil || permit == nil {
		t.Fatalf("acquire backend permit: permit=%v err=%v", permit, err)
	}
	if _, err := permit.Failure(); err != nil {
		t.Fatal(err)
	}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	state, err := registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "open" {
		t.Fatalf("unchanged backend circuit state was not preserved: %#v", state)
	}
}

func TestHealthRegistryManagedSetRejectsRetiredAndMismatchedBackends(t *testing.T) {
	registry := NewHealthRegistry(nil)
	active := Backend{ID: "active", Endpoint: "http://active.internal"}
	if err := registry.Reconcile([]Backend{active}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := registry.AcquirePermitForBackend(Backend{ID: "retired", Endpoint: "http://retired.internal"}, HealthPolicy{}); !errors.Is(err, ErrBackendNotRegistered) {
		t.Fatalf("retired backend error = %v, want ErrBackendNotRegistered", err)
	}
	if _, _, err := registry.AcquirePermitForBackend(Backend{ID: "active", Endpoint: "http://stale.internal"}, HealthPolicy{}); !errors.Is(err, ErrBackendDefinitionMismatch) {
		t.Fatalf("stale endpoint error = %v, want ErrBackendDefinitionMismatch", err)
	}
}

func TestHealthRegistryReconcileRejectsConflictingIdentityWithoutMutation(t *testing.T) {
	registry := NewHealthRegistry(nil)
	original := Backend{ID: "catalog", Endpoint: "http://catalog-a.internal"}
	if err := registry.Reconcile([]Backend{original}); err != nil {
		t.Fatal(err)
	}
	_, _, err := registry.AcquirePermitForBackend(original, HealthPolicy{})
	if err != nil {
		t.Fatal(err)
	}

	err = registry.Reconcile([]Backend{
		original,
		{ID: "catalog", Endpoint: "http://catalog-b.internal"},
	})
	if err == nil {
		t.Fatal("expected conflicting backend definitions to be rejected")
	}
	if _, _, err := registry.AcquirePermitForBackend(original, HealthPolicy{}); err != nil {
		t.Fatalf("failed reconciliation mutated active backend membership: %v", err)
	}
}

func TestHealthRegistryReconcileFencesIDOnlyPermitWhenBindingEndpoint(t *testing.T) {
	registry := NewHealthRegistry(nil)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	backend := Backend{ID: "catalog", Endpoint: "http://catalog.internal"}
	oldPermit, _, err := registry.AcquirePermit(backend.ID, policy)
	if err != nil || oldPermit == nil {
		t.Fatalf("acquire ID-only permit: permit=%v err=%v", oldPermit, err)
	}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	newPermit, _, err := registry.AcquirePermitForBackend(backend, policy)
	if err != nil || newPermit == nil {
		t.Fatalf("acquire endpoint-bound permit: permit=%v err=%v", newPermit, err)
	}
	if _, err := newPermit.Success(); err != nil {
		t.Fatal(err)
	}
	if _, err := oldPermit.Failure(); err != nil {
		t.Fatal(err)
	}
	state, err := registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "closed" || state.ConsecutiveFailures != 0 {
		t.Fatalf("ID-only permit mutated endpoint-bound state: %#v", state)
	}
}

func TestHealthRegistryReconcilePreservesIDOnlyCircuitStateWhenBindingEndpoint(t *testing.T) {
	registry := NewHealthRegistry(nil)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	backend := Backend{ID: "catalog", Endpoint: "http://catalog.internal"}
	if _, err := registry.RecordFailure(backend.ID, policy); err != nil {
		t.Fatal(err)
	}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	state, err := registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "open" || state.ConsecutiveFailures != 1 {
		t.Fatalf("ID-only circuit state was not preserved during endpoint binding: %#v", state)
	}
}

func TestHealthRegistryRejectsIDOnlyOperationsAfterReconciliation(t *testing.T) {
	registry := NewHealthRegistry(nil)
	backend := Backend{ID: "catalog", Endpoint: "http://catalog.internal"}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}

	if _, _, err := registry.AcquirePermit(backend.ID, policy); !errors.Is(err, ErrBackendDefinitionRequired) {
		t.Fatalf("ID-only permit error = %v, want ErrBackendDefinitionRequired", err)
	}
	if _, _, err := registry.Acquire(backend.ID, policy); !errors.Is(err, ErrBackendDefinitionRequired) {
		t.Fatalf("ID-only acquire error = %v, want ErrBackendDefinitionRequired", err)
	}
	if _, err := registry.RecordFailure(backend.ID, policy); !errors.Is(err, ErrBackendDefinitionRequired) {
		t.Fatalf("ID-only failure error = %v, want ErrBackendDefinitionRequired", err)
	}
	if _, err := registry.RecordSuccess(backend.ID, policy); !errors.Is(err, ErrBackendDefinitionRequired) {
		t.Fatalf("ID-only success error = %v, want ErrBackendDefinitionRequired", err)
	}
}

func TestHealthRegistryEndpointBindingClearsRetiredHalfOpenPermits(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{
		FailureThreshold: 1,
		Cooldown: time.Second,
		HalfOpenMaxRequests: 1,
		RecoverySuccessThreshold: 1,
	}
	backend := Backend{ID: "catalog", Endpoint: "http://catalog.internal"}
	if _, err := registry.RecordFailure(backend.ID, policy); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	oldPermit, _, err := registry.AcquirePermit(backend.ID, policy)
	if err != nil || oldPermit == nil {
		t.Fatalf("acquire ID-only half-open permit: permit=%v err=%v", oldPermit, err)
	}
	if err := registry.Reconcile([]Backend{backend}); err != nil {
		t.Fatal(err)
	}

	newPermit, state, err := registry.AcquirePermitForBackend(backend, policy)
	if err != nil || newPermit == nil {
		t.Fatalf("acquire endpoint-bound half-open permit: permit=%v err=%v", newPermit, err)
	}
	if state.HalfOpenInFlight != 1 {
		t.Fatalf("new half-open in-flight count = %d, want 1", state.HalfOpenInFlight)
	}
	if _, err := oldPermit.Success(); err != nil {
		t.Fatal(err)
	}
	state, err = registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.HalfOpenInFlight != 1 {
		t.Fatalf("stale permit changed replacement half-open count to %d, want 1", state.HalfOpenInFlight)
	}
	if _, err := newPermit.Success(); err != nil {
		t.Fatal(err)
	}
	state, err = registry.Snapshot(backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Circuit != "closed" || state.HalfOpenInFlight != 0 {
		t.Fatalf("replacement circuit did not recover cleanly: %#v", state)
	}
}
