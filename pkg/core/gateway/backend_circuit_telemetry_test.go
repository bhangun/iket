package gateway

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/core/telemetry"
)

func newCircuitTelemetryGateway(t *testing.T) *Gateway {
	t.Helper()
	gw, err := NewGateway(Dependencies{
		Config: &config.Config{Server: config.ServerConfig{Port: 8080}},
		Logger: logging.NewLogger(false),
	}, "test")
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	return gw
}

func circuitTelemetryFixture() (config.RouterConfig, config.Backend, string) {
	route := config.RouterConfig{
		ServiceName: "identity",
		Path:        "/auth",
		Backends: []config.Backend{{
			Host:                     "https://private.internal",
			URLPattern:               "/v1",
			FailureThreshold:         1,
			Cooldown:                 "1m",
			RecoverySuccessThreshold: 1,
		}},
	}
	backend := route.Backends[0]
	return route, backend, backend.Host
}

func circuitTransitionReasons(events []telemetry.Event) []string {
	reasons := make([]string, 0)
	for _, event := range events {
		if event.Kind == telemetry.KindBackend && event.Outcome == "circuit_transition" {
			reasons = append(reasons, event.Reason)
		}
	}
	return reasons
}

func TestBackendCircuitTransitionsEmitClosedOpenHalfOpenClosed(t *testing.T) {
	gw := newCircuitTelemetryGateway(t)
	route, backend, destination := circuitTelemetryFixture()
	now := time.Now().UTC()

	gw.recordBackendFailureWithStatus(route, backend, destination, http.StatusBadGateway, context.DeadlineExceeded, now)
	key := gw.backendStateKey(route, backend, destination)
	gw.backendStateMu.Lock()
	state := gw.backendState[key]
	state.UnhealthyUntil = now.Add(-time.Second)
	gw.backendState[key] = state
	gw.backendStateMu.Unlock()
	_, selectedDestination := gw.selectRouteBackend(route, "client")
	if selectedDestination != destination {
		t.Fatalf("expected half-open reservation, got %q", selectedDestination)
	}
	gw.recordBackendSuccessWithStatus(route, backend, destination, http.StatusOK, 10*time.Millisecond, time.Now().UTC())

	reasons := circuitTransitionReasons(gw.BackendTelemetrySnapshot(time.Time{}).Events)
	want := []string{"closed_to_open", "open_to_half_open", "half_open_to_closed"}
	if len(reasons) != len(want) {
		t.Fatalf("expected transitions %v, got %v", want, reasons)
	}
	for i := range want {
		if reasons[i] != want[i] {
			t.Fatalf("transition %d: expected %q, got %q", i, want[i], reasons[i])
		}
	}
}

func TestBackendCircuitTransitionDoesNotExposeDestinationOrError(t *testing.T) {
	gw := newCircuitTelemetryGateway(t)
	route, backend, destination := circuitTelemetryFixture()
	gw.recordBackendFailureWithStatus(route, backend, destination, http.StatusBadGateway, context.DeadlineExceeded, time.Now().UTC())

	events := gw.BackendTelemetrySnapshot(time.Time{}).Events
	if len(events) != 1 {
		t.Fatalf("expected one transition event, got %d", len(events))
	}
	event := events[0]
	if event.Service != route.ServiceName || event.Route != route.Path || event.Reason != "closed_to_open" {
		t.Fatalf("unexpected transition dimensions: %+v", event)
	}
	if event.Service == destination || event.Route == destination || event.Reason == context.DeadlineExceeded.Error() {
		t.Fatalf("sensitive backend details leaked into event: %+v", event)
	}
}

func TestBackendCircuitTransitionIsNotEmittedWhenStateDoesNotChange(t *testing.T) {
	gw := newCircuitTelemetryGateway(t)
	route, backend, destination := circuitTelemetryFixture()
	now := time.Now().UTC()
	gw.recordBackendFailureWithStatus(route, backend, destination, http.StatusBadGateway, context.DeadlineExceeded, now)
	gw.recordBackendFailureWithStatus(route, backend, destination, http.StatusBadGateway, context.DeadlineExceeded, now.Add(time.Second))

	reasons := circuitTransitionReasons(gw.BackendTelemetrySnapshot(time.Time{}).Events)
	if len(reasons) != 1 || reasons[0] != "closed_to_open" {
		t.Fatalf("expected only initial open transition, got %v", reasons)
	}
}
