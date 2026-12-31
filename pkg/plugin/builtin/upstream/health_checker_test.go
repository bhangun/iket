package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
)

func testHealthCheckBackend() backendpool.Backend {
	return backendpool.Backend{
		ID: "catalog-primary",
		Endpoint: "http://catalog.internal",
		HealthCheck: &backendpool.HealthCheckConfig{
			Path: "/readyz", Interval: time.Minute, Timeout: time.Second,
		},
	}
}

func TestActiveHealthCheckerRequiresSuccessfulInitialProbe(t *testing.T) {
	completed := make(chan struct{}, 1)
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error {
		completed <- struct{}{}
		return nil
	})
	if err := checker.Register(testHealthCheckBackend()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if checker.Healthy("catalog-primary") {
		t.Fatal("backend must remain ineligible before its first successful probe")
	}
	select {
	case <-completed:
	case <-time.After(2 * time.Second):
		t.Fatal("initial probe did not execute")
	}
	deadline := time.Now().Add(time.Second)
	for !checker.Healthy("catalog-primary") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !checker.Healthy("catalog-primary") {
		t.Fatal("successful initial probe did not make backend eligible")
	}
	checker.Close()
}

func TestActiveHealthCheckerMarksProbeFailureUnhealthy(t *testing.T) {
	completed := make(chan struct{}, 1)
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error {
		completed <- struct{}{}
		return errors.New("probe failed")
	})
	if err := checker.Register(testHealthCheckBackend()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	select {
	case <-completed:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not execute")
	}
	deadline := time.Now().Add(time.Second)
	for {
		snapshots := checker.Snapshot()
		if len(snapshots) == 1 && snapshots[0].Known && !snapshots[0].Healthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("failed probe did not mark backend unhealthy: %#v", snapshots)
		}
		time.Sleep(time.Millisecond)
	}
	checker.Close()
}

func TestActiveHealthCheckerBoundsConcurrentProbes(t *testing.T) {
	var active atomic.Int32
	var maximum atomic.Int32
	started := make(chan struct{}, maxConcurrentBackendHealthChecks+1)
	release := make(chan struct{})
	checker := newActiveHealthChecker(func(ctx context.Context, _ backendpool.Backend) error {
		current := active.Add(1)
		for {
			observed := maximum.Load()
			if current <= observed || maximum.CompareAndSwap(observed, current) { break }
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		active.Add(-1)
		return nil
	})
	for i := 0; i < maxConcurrentBackendHealthChecks+1; i++ {
		backend := testHealthCheckBackend()
		backend.ID = fmt.Sprintf("backend-%d", i)
		if err := checker.Register(backend); err != nil {
			t.Fatalf("Register: %v", err)
		}
	}
	for i := 0; i < maxConcurrentBackendHealthChecks; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("bounded probe workers did not start")
		}
	}
	if got := maximum.Load(); got > maxConcurrentBackendHealthChecks {
		t.Fatalf("active probe count %d exceeds limit %d", got, maxConcurrentBackendHealthChecks)
	}
	close(release)
	checker.Close()
}

func TestActiveHealthCheckerCloseCancelsInFlightProbe(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	checker := newActiveHealthChecker(func(ctx context.Context, _ backendpool.Backend) error {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return ctx.Err()
	})
	if err := checker.Register(testHealthCheckBackend()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}
	done := make(chan struct{})
	go func() { checker.Close(); close(done) }()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel in-flight probe")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not wait for workers to exit")
	}
}


func TestProbeBackendUsesConfiguredPathAndRequiresSuccessStatus(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/readyz" {
			t.Errorf("unexpected health check path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	plugin := newRetryTestPlugin(t, 0)
	backend := testHealthCheckBackend()
	backend.Endpoint = server.URL
	if err := plugin.probeBackend(context.Background(), backend); err != nil {
		t.Fatalf("probeBackend: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one health check request, got %d", calls.Load())
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	backend.Endpoint = failing.URL
	if err := plugin.probeBackend(context.Background(), backend); err == nil {
		t.Fatal("expected non-2xx health check response to fail")
	}
}

func TestProbeBackendDoesNotFollowRedirects(t *testing.T) {
	var destinationCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		destinationCalls.Add(1)
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer redirect.Close()

	plugin := newRetryTestPlugin(t, 0)
	backend := testHealthCheckBackend()
	backend.Endpoint = redirect.URL
	if err := plugin.probeBackend(context.Background(), backend); err == nil {
		t.Fatal("expected redirect response to fail health check")
	}
	if destinationCalls.Load() != 0 {
		t.Fatalf("health check followed redirect to another origin: %d requests", destinationCalls.Load())
	}
}


func TestActiveHealthCheckerReconcileEvictsRemovedBackends(t *testing.T) {
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error { return nil })
	defer checker.Close()

	first := testHealthCheckBackend()
	if err := checker.Reconcile([]backendpool.Backend{first}); err != nil {
		t.Fatalf("Reconcile initial backend: %v", err)
	}
	waitForProbeState(t, checker, true)
	if got := len(checker.Snapshot()); got != 1 {
		t.Fatalf("expected one registered backend, got %d", got)
	}

	if err := checker.Reconcile(nil); err != nil {
		t.Fatalf("Reconcile empty configuration: %v", err)
	}
	if got := len(checker.Snapshot()); got != 0 {
		t.Fatalf("removed backend remained registered: %d entries", got)
	}
	if err := checker.Register(first); err == nil {
		t.Fatal("removed backend must not be lazily re-registered after managed reconciliation")
	}
}

func TestActiveHealthCheckerReconcileFencesOldProbeGeneration(t *testing.T) {
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	newStarted := make(chan struct{})
	checker := newActiveHealthChecker(func(ctx context.Context, backend backendpool.Backend) error {
		if backend.Endpoint == "http://catalog.internal" {
			close(oldStarted)
			select {
			case <-releaseOld:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		close(newStarted)
		return nil
	})
	defer checker.Close()

	oldBackend := testHealthCheckBackend()
	if err := checker.Reconcile([]backendpool.Backend{oldBackend}); err != nil {
		t.Fatalf("Reconcile old backend: %v", err)
	}
	select {
	case <-oldStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("old generation probe did not start")
	}

	newBackend := testHealthCheckBackend()
	newBackend.Endpoint = "http://catalog-rotated.internal"
	if err := checker.Reconcile([]backendpool.Backend{newBackend}); err != nil {
		t.Fatalf("Reconcile rotated backend: %v", err)
	}
	select {
	case <-newStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("new generation probe did not start")
	}
	waitForProbeState(t, checker, true)

	close(releaseOld)
	time.Sleep(10 * time.Millisecond)
	if !checker.Healthy(newBackend.ID) {
		t.Fatal("stale old-generation success overwrote the new generation's health")
	}
	snapshot := checker.Snapshot()
	if len(snapshot) != 1 || snapshot[0].LastSuccess.IsZero() {
		t.Fatalf("unexpected reconciled snapshot: %#v", snapshot)
	}
}

func TestActiveHealthCheckerReconcileRejectsInvalidSetWithoutMutation(t *testing.T) {
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error { return nil })
	defer checker.Close()
	backend := testHealthCheckBackend()
	if err := checker.Reconcile([]backendpool.Backend{backend}); err != nil {
		t.Fatalf("Reconcile valid backend: %v", err)
	}
	invalid := testHealthCheckBackend()
	invalid.HealthCheck.Timeout = invalid.HealthCheck.Interval
	if err := checker.Reconcile([]backendpool.Backend{invalid}); err == nil {
		t.Fatal("expected invalid desired set to be rejected")
	}
	if got := len(checker.Snapshot()); got != 1 {
		t.Fatalf("invalid reconciliation mutated active registrations: %d entries", got)
	}
}
