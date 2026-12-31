package backendpool

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestOutlierRegistryExcludesAfterConsecutiveSlowResponsesAndRecovers(t *testing.T) {
	clock := &fakeClock{now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	registry := NewOutlierRegistry(clock)
	backend := Backend{ID:"catalog", Endpoint:"https://catalog.internal"}
	policy := OutlierPolicy{LatencyThreshold:100*time.Millisecond, ConsecutiveSlowResponses:2, Cooldown:time.Second}
	if err := registry.Reconcile([]Backend{backend}); err != nil { t.Fatal(err) }
	if _, err := registry.Observe(backend, 100*time.Millisecond, policy); err != nil { t.Fatal(err) }
	if excluded, err := registry.IsExcluded(backend); err != nil || excluded { t.Fatalf("excluded after one slow response = %v, err=%v", excluded, err) }
	snapshot, err := registry.Observe(backend, 150*time.Millisecond, policy)
	if err != nil { t.Fatal(err) }
	if !snapshot.Excluded { t.Fatalf("snapshot = %#v, want excluded", snapshot) }
	if excluded, err := registry.IsExcluded(backend); err != nil || !excluded { t.Fatalf("IsExcluded() = %v, err=%v", excluded, err) }
	clock.Advance(time.Second)
	if excluded, err := registry.IsExcluded(backend); err != nil || excluded { t.Fatalf("backend did not re-enter after cooldown: excluded=%v err=%v", excluded, err) }
	snapshot, err = registry.Observe(backend, 10*time.Millisecond, policy)
	if err != nil { t.Fatal(err) }
	if snapshot.Excluded || snapshot.ConsecutiveSlowResponses != 0 { t.Fatalf("recovered snapshot = %#v", snapshot) }
}

func TestOutlierRegistryReconcileResetsRotationAndRetiresRemovedBackend(t *testing.T) {
	registry := NewOutlierRegistry(nil)
	old := Backend{ID:"catalog", Endpoint:"https://old.internal"}
	rotated := Backend{ID:"catalog", Endpoint:"https://new.internal"}
	policy := OutlierPolicy{LatencyThreshold:time.Millisecond, ConsecutiveSlowResponses:1, Cooldown:time.Minute}
	if err := registry.Reconcile([]Backend{old}); err != nil { t.Fatal(err) }
	if _, err := registry.Observe(old, time.Second, policy); err != nil { t.Fatal(err) }
	if err := registry.Reconcile([]Backend{rotated}); err != nil { t.Fatal(err) }
	if excluded, err := registry.IsExcluded(rotated); err != nil || excluded { t.Fatalf("rotated backend inherited exclusion: %v, %v", excluded, err) }
	if _, err := registry.IsExcluded(old); !errors.Is(err, ErrBackendDefinitionMismatch) { t.Fatalf("old endpoint error = %v", err) }
	if err := registry.Reconcile(nil); err != nil { t.Fatal(err) }
	if len(registry.Snapshot()) != 0 { t.Fatal("removed backend state was retained") }
}

func TestOutlierRegistryRejectsInvalidPolicyAndStaleMembership(t *testing.T) {
	registry := NewOutlierRegistry(nil)
	backend := Backend{ID:"catalog", Endpoint:"https://catalog.internal"}
	if err := registry.Reconcile([]Backend{backend}); err != nil { t.Fatal(err) }
	if _, err := registry.Observe(backend, time.Second, OutlierPolicy{LatencyThreshold:-time.Second}); err == nil { t.Fatal("negative threshold accepted") }
	if _, err := registry.Observe(Backend{ID:"other", Endpoint:"https://other.internal"}, time.Second, OutlierPolicy{LatencyThreshold:time.Second}); !errors.Is(err, ErrBackendNotRegistered) { t.Fatalf("unregistered observe error = %v", err) }
	if _, err := registry.Observe(Backend{ID:backend.ID, Endpoint:"https://stale.internal"}, time.Second, OutlierPolicy{LatencyThreshold:time.Second}); !errors.Is(err, ErrBackendDefinitionMismatch) { t.Fatalf("stale endpoint error = %v", err) }
}

func TestOutlierRegistrySampleWindowIsBoundedAndConcurrentSafe(t *testing.T) {
	registry := NewOutlierRegistry(nil)
	backend := Backend{ID:"catalog", Endpoint:"https://catalog.internal"}
	policy := OutlierPolicy{LatencyThreshold:time.Hour, ConsecutiveSlowResponses:1, Cooldown:time.Minute}
	if err := registry.Reconcile([]Backend{backend}); err != nil { t.Fatal(err) }
	var wg sync.WaitGroup
	for i:=0; i<OutlierLatencySampleWindow*4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); if _, err := registry.Observe(backend, time.Millisecond, policy); err != nil { t.Errorf("Observe() error = %v", err) } }()
	}
	wg.Wait()
	snapshot := registry.Snapshot()
	if len(snapshot) != 1 || snapshot[0].Samples != OutlierLatencySampleWindow { t.Fatalf("snapshots = %#v, want one bounded full window", snapshot) }
}
