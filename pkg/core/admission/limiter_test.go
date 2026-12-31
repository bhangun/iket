package admission

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestLimiterRejectsAtCapacityAndReleasesOnce(t *testing.T) {
	limiter := NewLimiter(1)
	release, result := limiter.TryAcquire()
	if result != Accepted {
		t.Fatalf("first acquire = %v, want Accepted", result)
	}
	if _, result = limiter.TryAcquire(); result != RejectedCapacity {
		t.Fatalf("second acquire = %v, want RejectedCapacity", result)
	}
	release()
	release()
	if _, result = limiter.TryAcquire(); result != Accepted {
		t.Fatalf("acquire after release = %v, want Accepted", result)
	}
}

func TestLimiterBeginDrainRejectsNewWorkAndWaitsForActive(t *testing.T) {
	limiter := NewLimiter(2)
	release, result := limiter.TryAcquire()
	if result != Accepted {
		t.Fatal("expected initial acquire")
	}
	limiter.BeginDrain()
	if _, result := limiter.TryAcquire(); result != RejectedDraining {
		t.Fatalf("acquire while draining = %v, want RejectedDraining", result)
	}

	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(context.Background()) }()
	select {
	case err := <-waited:
		t.Fatalf("Wait returned before active work released: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	release()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("Wait returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not finish after release")
	}
}

func TestLimiterWaitHonorsDeadline(t *testing.T) {
	limiter := NewLimiter(1)
	release, _ := limiter.TryAcquire()
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := limiter.Wait(ctx); err != context.DeadlineExceeded {
		t.Fatalf("Wait error = %v, want deadline exceeded", err)
	}
}

func TestLimiterConcurrentAcquireNeverExceedsLimit(t *testing.T) {
	const limit = 8
	limiter := NewLimiter(limit)
	var active int
	var maxActive int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, result := limiter.TryAcquire()
			if result != Accepted {
				return
			}
			mu.Lock()
			active++
			if active > maxActive {
				maxActive = active
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
			release()
		}()
	}
	wg.Wait()
	if maxActive > limit {
		t.Fatalf("observed %d concurrent acquisitions, limit is %d", maxActive, limit)
	}
}

func TestLimiterSetLimitDoesNotInvalidateActiveLeases(t *testing.T) {
	limiter := NewLimiter(3)
	releases := make([]func(), 3)
	for i := range releases {
		releases[i], _ = limiter.TryAcquire()
	}
	limiter.SetLimit(1)
	if _, result := limiter.TryAcquire(); result != RejectedCapacity {
		t.Fatalf("acquire after reducing limit = %v, want RejectedCapacity", result)
	}
	for _, release := range releases {
		release()
	}
	if _, result := limiter.TryAcquire(); result != Accepted {
		t.Fatalf("acquire after draining old leases = %v, want Accepted", result)
	}
}


func TestLimiterDiagnosticsClassifyCapacityAndDrainRejections(t *testing.T) {
	limiter := NewLimiter(1)
	release, result := limiter.TryAcquire()
	if result != Accepted { t.Fatal("expected initial admission") }
	if _, result := limiter.TryAcquire(); result != RejectedCapacity { t.Fatal("expected capacity rejection") }

	snapshot := limiter.Diagnostics()
	if snapshot.Status != "saturated" || snapshot.Limit != 1 || snapshot.InFlight != 1 || snapshot.Available != 0 {
		t.Fatalf("unexpected saturated snapshot: %+v", snapshot)
	}
	if snapshot.AcceptedTotal != 1 || snapshot.RejectedCapacityTotal != 1 || snapshot.RejectedDrainingTotal != 0 {
		t.Fatalf("unexpected admission counters: %+v", snapshot)
	}
	release()
	limiter.BeginDrain()
	if _, result := limiter.TryAcquire(); result != RejectedDraining { t.Fatal("expected drain rejection") }
	snapshot = limiter.Diagnostics()
	if snapshot.Status != "draining" || !snapshot.Draining || snapshot.RejectedDrainingTotal != 1 {
		t.Fatalf("unexpected draining snapshot: %+v", snapshot)
	}
}

func TestLimiterDiagnosticsRemainConsistentAfterLimitReduction(t *testing.T) {
	limiter := NewLimiter(3)
	first, _ := limiter.TryAcquire()
	second, _ := limiter.TryAcquire()
	limiter.SetLimit(1)
	snapshot := limiter.Diagnostics()
	if snapshot.Status != "saturated" || snapshot.InFlight != 2 || snapshot.Available != 0 {
		t.Fatalf("unexpected over-limit snapshot after reload: %+v", snapshot)
	}
	first()
	second()
	snapshot = limiter.Diagnostics()
	if snapshot.Status != "healthy" || snapshot.Available != 1 {
		t.Fatalf("unexpected snapshot after release: %+v", snapshot)
	}
}

func TestNilLimiterDiagnosticsAreUnavailable(t *testing.T) {
	var limiter *Limiter
	if got := limiter.Diagnostics(); got.Status != "unavailable" {
		t.Fatalf("nil limiter status = %q, want unavailable", got.Status)
	}
}
