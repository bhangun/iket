package upstream

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
)

func TestActiveHealthCheckerSnapshotTracksProbeTransitions(t *testing.T) {
	results := make(chan error, 2)
	results <- nil
	results <- errors.New("private endpoint detail")
	checker := newActiveHealthChecker(func(context.Context, backendpool.Backend) error {
		return <-results
	})
	defer checker.Close()

	backend := testHealthCheckBackend()
	backend.HealthCheck.Interval = time.Minute
	if err := checker.Register(backend); err != nil {
		t.Fatalf("Register initial backend: %v", err)
	}
	waitForProbeState(t, checker, true)
	first := checker.Snapshot()[0]
	if first.LastSuccess.IsZero() || first.LastTransition.IsZero() || first.ConsecutiveSuccesses != 1 {
		t.Fatalf("initial success transition not recorded: %#v", first)
	}

	// Endpoint rotation creates a new probe generation and requires a fresh
	// success before the backend becomes eligible again.
	backend.Endpoint = "http://catalog-rotated.internal"
	if err := checker.Register(backend); err != nil {
		t.Fatalf("Register rotated backend: %v", err)
	}
	waitForProbeState(t, checker, false)
	second := checker.Snapshot()[0]
	if second.LastFailure.IsZero() || second.LastTransition.IsZero() ||
		second.ConsecutiveFailures != 1 || second.ConsecutiveSuccesses != 0 {
		t.Fatalf("failure transition not recorded: %#v", second)
	}
	if second.LastTransition.Before(first.LastTransition) {
		t.Fatalf("transition timestamp moved backwards: first=%s second=%s", first.LastTransition, second.LastTransition)
	}
	if second.LastError != "probe_failed" {
		t.Fatalf("raw probe error leaked or stable error code missing: %q", second.LastError)
	}
}

func waitForProbeState(t *testing.T, checker *activeHealthChecker, healthy bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := checker.Snapshot()
		if len(snapshot) == 1 && snapshot[0].Known && snapshot[0].Healthy == healthy && !snapshot[0].InFlight {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("probe state did not reach healthy=%t: %#v", healthy, checker.Snapshot())
}
