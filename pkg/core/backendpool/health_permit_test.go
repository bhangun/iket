package backendpool

import (
	"sync"
	"testing"
	"time"
)

func TestHealthPermitIgnoresLateClosedResultAfterCircuitOpens(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}

	first, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || first == nil { t.Fatalf("first permit = %v, %v", first, err) }
	second, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || second == nil { t.Fatalf("second permit = %v, %v", second, err) }
	state, err := first.Failure()
	if err != nil || state.Circuit != "open" { t.Fatalf("failure state = %#v, %v", state, err) }
	state, err = second.Success()
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" { t.Fatalf("late success changed circuit to %q; want open", state.Circuit) }
}

func TestHealthPermitReleaseReturnsHalfOpenSlot(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Second, HalfOpenMaxRequests: 1}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)

	permit, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || permit == nil { t.Fatalf("AcquirePermit() = %v, %v", permit, err) }
	if next, _, err := registry.AcquirePermit("backend-a", policy); err != nil || next != nil { t.Fatalf("second permit = %v, %v; want denied", next, err) }
	state, err := permit.Release()
	if err != nil { t.Fatal(err) }
	if state.Circuit != "half_open" || state.HalfOpenInFlight != 0 { t.Fatalf("after release = %#v", state) }
	if next, _, err := registry.AcquirePermit("backend-a", policy); err != nil || next == nil { t.Fatalf("permit after release = %v, %v", next, err) }
}

func TestHealthPermitFromOldHalfOpenGenerationCannotRecoverNewCircuit(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Second, HalfOpenMaxRequests: 2, RecoverySuccessThreshold: 1}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)

	oldPermit, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || oldPermit == nil { t.Fatalf("old permit = %v, %v", oldPermit, err) }
	failingPermit, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || failingPermit == nil { t.Fatalf("failing permit = %v, %v", failingPermit, err) }
	if _, err := failingPermit.Failure(); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)

	newPermit, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || newPermit == nil { t.Fatalf("new permit = %v, %v", newPermit, err) }
	state, err := oldPermit.Success()
	if err != nil { t.Fatal(err) }
	if state.Circuit != "half_open" { t.Fatalf("stale permit state = %#v, want half_open", state) }
	state, err = newPermit.Success()
	if err != nil { t.Fatal(err) }
	if state.Circuit != "closed" { t.Fatalf("new permit did not close circuit: %#v", state) }
}

func TestHealthPermitCompletionIsIdempotent(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 2, Cooldown: time.Second}
	permit, _, err := registry.AcquirePermit("backend-a", policy)
	if err != nil || permit == nil { t.Fatalf("AcquirePermit() = %v, %v", permit, err) }
	first, err := permit.Failure()
	if err != nil { t.Fatal(err) }
	second, err := permit.Failure()
	if err != nil { t.Fatal(err) }
	if first.ConsecutiveFailures != 1 || second.ConsecutiveFailures != 1 { t.Fatalf("completion applied more than once: first=%#v second=%#v", first, second) }
}

func TestHealthPermitHalfOpenLimitIsConcurrencySafe(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Second, HalfOpenMaxRequests: 3}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)

	var wg sync.WaitGroup
	var mu sync.Mutex
	permits := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			permit, _, err := registry.AcquirePermit("backend-a", policy)
			if err != nil { t.Errorf("AcquirePermit() error = %v", err); return }
			if permit != nil {
				mu.Lock()
				permits++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if permits != policy.HalfOpenMaxRequests { t.Fatalf("acquired %d permits, want %d", permits, policy.HalfOpenMaxRequests) }
}
