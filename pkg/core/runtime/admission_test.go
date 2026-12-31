package runtime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/plugin"
	"testing"

	"github.com/bhangun/iket/pkg/core/admission"
	"github.com/bhangun/iket/pkg/core/compiler"
)

func TestGatewayRejectsProxyRequestWhenAdmissionLimitIsReached(t *testing.T) {
	limiter := admission.NewLimiter(1)
	release, result := limiter.TryAcquire()
	if result != admission.Accepted {
		t.Fatal("failed to reserve admission slot for saturation test")
	}
	defer release()

	gateway := &Gateway{admission: limiter}
	gateway.current.Store(&compiler.CompiledConfig{
		Routes: []*compiler.CompiledRoute{{
			ID: "route-1", Path: "/proxy", Methods: []string{http.MethodGet}, Enabled: true,
		}},
	})
	response := httptest.NewRecorder()
	gateway.handleRequest(response, httptest.NewRequest(http.MethodGet, "/proxy", nil))

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if response.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", response.Header().Get("Retry-After"))
	}
	if !strings.Contains(response.Body.String(), "Gateway is at capacity") {
		t.Fatalf("unexpected overload response: %s", response.Body.String())
	}
}

func TestGatewayRejectsProxyRequestAfterDrainBegins(t *testing.T) {
	limiter := admission.NewLimiter(10)
	limiter.BeginDrain()
	gateway := &Gateway{admission: limiter}
	gateway.current.Store(&compiler.CompiledConfig{
		Routes: []*compiler.CompiledRoute{{
			ID: "route-1", Path: "/proxy", Methods: []string{http.MethodGet}, Enabled: true,
		}},
	})
	response := httptest.NewRecorder()
	gateway.handleRequest(response, httptest.NewRequest(http.MethodGet, "/proxy", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "shutting down") {
		t.Fatalf("expected draining rejection, got status=%d body=%s", response.Code, response.Body.String())
	}
}


func TestGatewayAdmissionDiagnosticsExposeRuntimeLimiter(t *testing.T) {
	limiter := admission.NewLimiter(1)
	release, result := limiter.TryAcquire()
	if result != admission.Accepted { t.Fatal("expected admission") }
	if _, result := limiter.TryAcquire(); result != admission.RejectedCapacity { t.Fatal("expected capacity rejection") }
	gateway := &Gateway{admission: limiter}
	snapshot := gateway.AdmissionDiagnostics()
	if snapshot.Status != "saturated" || snapshot.Limit != 1 || snapshot.InFlight != 1 || snapshot.RejectedCapacityTotal != 1 {
		t.Fatalf("unexpected gateway admission diagnostics: %+v", snapshot)
	}
	release()
}


type runtimeCloseablePlugin struct {
	closeCalls int
}

func (*runtimeCloseablePlugin) Name() string { return "runtime-closeable" }
func (*runtimeCloseablePlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (*runtimeCloseablePlugin) Priority() int { return 0 }
func (*runtimeCloseablePlugin) Execute(*engine.ExecutionContext) error { return nil }
func (*runtimeCloseablePlugin) OnFailure() engine.FailureMode { return engine.FailureModeDeny }
func (*runtimeCloseablePlugin) Initialize(map[string]interface{}) error { return nil }
func (*runtimeCloseablePlugin) Timeout() time.Duration { return 0 }
func (p *runtimeCloseablePlugin) Close() error { p.closeCalls++; return nil }

func TestGatewayShutdownClosesPluginsWhenServerWasNeverStarted(t *testing.T) {
	registry := plugin.NewRegistry(nil)
	instance := &runtimeCloseablePlugin{}
	if err := registry.Register(instance); err != nil {
		t.Fatalf("register plugin: %v", err)
	}
	gateway := &Gateway{registry: registry, shutdown: make(chan struct{})}
	gateway.Shutdown()
	if instance.closeCalls != 1 {
		t.Fatalf("plugin Close calls = %d, want 1", instance.closeCalls)
	}
	if !registry.Closed() {
		t.Fatal("plugin registry should be closed")
	}
}
