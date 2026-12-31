package backendpool

import (
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestHealthRegistryOpensAfterFailureThreshold(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 2, Cooldown: 10 * time.Second}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	state, err := registry.RecordFailure("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" || state.ConsecutiveFailures != 2 { t.Fatalf("state = %#v, want open after two failures", state) }
	allowed, _, err := registry.Acquire("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if allowed { t.Fatal("Acquire() allowed backend while circuit is open") }
}

func TestHealthRegistryLimitsConcurrentHalfOpenProbes(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Second, HalfOpenMaxRequests: 2, RecoverySuccessThreshold: 2}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, err := registry.Acquire("backend-a", policy)
			if err != nil { t.Errorf("Acquire() error = %v", err); return }
			if ok { mu.Lock(); allowed++; mu.Unlock() }
		}()
	}
	wg.Wait()
	if allowed != policy.HalfOpenMaxRequests { t.Fatalf("allowed %d probes, want %d", allowed, policy.HalfOpenMaxRequests) }
	state, err := registry.Snapshot("backend-a")
	if err != nil { t.Fatal(err) }
	if state.Circuit != "half_open" || state.HalfOpenInFlight != 2 { t.Fatalf("state = %#v, want two half-open probes", state) }
}

func TestHealthRegistryRequiresRecoverySuccessThreshold(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Second, RecoverySuccessThreshold: 2}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Second)
	if ok, _, err := registry.Acquire("backend-a", policy); err != nil || !ok { t.Fatalf("first Acquire() = %v, %v", ok, err) }
	state, err := registry.RecordSuccess("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if state.Circuit != "half_open" || state.ConsecutiveSuccesses != 1 { t.Fatalf("after first success = %#v", state) }
	if ok, _, err := registry.Acquire("backend-a", policy); err != nil || !ok { t.Fatalf("second Acquire() = %v, %v", ok, err) }
	state, err = registry.RecordSuccess("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if state.Circuit != "closed" || state.ConsecutiveFailures != 0 { t.Fatalf("after recovery = %#v, want closed", state) }
}

func TestHealthRegistryHalfOpenFailureReopensCircuit(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 3, Cooldown: 5 * time.Second}
	// Reach the configured threshold first so the cooldown actually starts.
	for i := 0; i < policy.FailureThreshold; i++ {
		if _, err := registry.RecordFailure("backend-a", policy); err != nil {
			t.Fatal(err)
		}
	}
	clock.Advance(policy.Cooldown)
	if ok, _, err := registry.Acquire("backend-a", policy); err != nil || !ok {
		t.Fatalf("Acquire() = %v, %v", ok, err)
	}
	state, err := registry.RecordFailure("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" || !state.OpenUntil.Equal(clock.Now().Add(policy.Cooldown)) { t.Fatalf("state = %#v, want reopened circuit", state) }
}

func TestHealthRegistryStateUsesStableBackendID(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute}
	if _, err := registry.RecordFailure("stable-backend-id", policy); err != nil { t.Fatal(err) }
	state, err := registry.Snapshot("stable-backend-id")
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" { t.Fatalf("state = %#v, want state retained under stable ID", state) }
	other, err := registry.Snapshot("different-backend-id")
	if err != nil { t.Fatal(err) }
	if other.Circuit != "closed" { t.Fatalf("other backend state = %#v, want independent closed state", other) }
}

func TestHealthRegistryRejectsInvalidPolicyAndIdentity(t *testing.T) {
	registry := NewHealthRegistry(nil)
	if _, _, err := registry.Acquire(" ", HealthPolicy{}); err == nil { t.Fatal("Acquire() accepted empty backend ID") }
	if _, _, err := registry.Acquire("backend-a", HealthPolicy{FailureThreshold: -1}); err != ErrInvalidHealthPolicy { t.Fatalf("Acquire() error = %v, want ErrInvalidHealthPolicy", err) }
}

func TestHealthRegistryIgnoresLateSuccessAfterHalfOpenFailure(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}
	registry := NewHealthRegistry(clock)
	policy := HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute, HalfOpenMaxRequests: 2}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	clock.Advance(time.Minute)
	for i := 0; i < 2; i++ {
		if ok, _, err := registry.Acquire("backend-a", policy); err != nil || !ok { t.Fatalf("Acquire() = %v, %v", ok, err) }
	}
	if _, err := registry.RecordFailure("backend-a", policy); err != nil { t.Fatal(err) }
	state, err := registry.RecordSuccess("backend-a", policy)
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" { t.Fatalf("late success changed circuit to %q; want open", state.Circuit) }
}
