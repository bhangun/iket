package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

func newBackendPoolTestPlugin(t *testing.T) *UpstreamProxyPlugin {
	t.Helper()
	plugin := newRetryTestPlugin(t, 0)
	plugin.healthPolicy = backendpool.HealthPolicy{
		FailureThreshold: 1,
		Cooldown: time.Minute,
		HalfOpenMaxRequests: 1,
		RecoverySuccessThreshold: 1,
	}
	return plugin
}

func TestProxyBackendCandidatesFailOverFromFailedBackend(t *testing.T) {
	var firstCalls, secondCalls atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		firstCalls.Add(1)
		http.Error(w, "first backend failed", http.StatusServiceUnavailable)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("served by second"))
	}))
	defer second.Close()

	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-failover", "", "route")
	writer := httptest.NewRecorder()
	backends := []backendpool.Backend{
		{ID: "backend-a", Endpoint: first.URL, Weight: 1},
		{ID: "backend-b", Endpoint: second.URL, Weight: 1},
	}

	selected, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), backends)
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != second.URL { t.Fatalf("selected endpoint = %q, want second backend %q", selected, second.URL) }
	if writer.Code != http.StatusOK || writer.Body.String() != "served by second" {
		t.Fatalf("client response = %d %q, want second backend response", writer.Code, writer.Body.String())
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("backend attempts = first:%d second:%d, want 1 each", firstCalls.Load(), secondCalls.Load())
	}
	if got, _ := ctx.GetState("upstream_backend_id"); got != "backend-b" {
		t.Fatalf("selected backend state = %v, want backend-b", got)
	}
	state, err := plugin.backendHealth.Snapshot("backend-a")
	if err != nil { t.Fatal(err) }
	if state.Circuit != "open" { t.Fatalf("failed backend circuit = %q, want open", state.Circuit) }
}

func TestProxyBackendCandidatesSkipOpenCircuit(t *testing.T) {
	var openCalls, healthyCalls atomic.Int32
	openBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		openCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer openBackend.Close()
	healthyBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		healthyCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer healthyBackend.Close()

	plugin := newBackendPoolTestPlugin(t)
	if _, err := plugin.backendHealth.RecordFailure("backend-open", plugin.healthPolicy); err != nil { t.Fatal(err) }
	ctx := engine.NewExecutionContext(context.Background(), "backend-open", "", "route")
	writer := httptest.NewRecorder()
	backends := []backendpool.Backend{
		{ID: "backend-open", Endpoint: openBackend.URL, Weight: 100},
		{ID: "backend-healthy", Endpoint: healthyBackend.URL, Weight: 1},
	}

	if _, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), backends); err != nil {
		t.Fatalf("proxyBackendCandidates: %v", err)
	}
	if openCalls.Load() != 0 || healthyCalls.Load() != 1 {
		t.Fatalf("calls open:%d healthy:%d, want 0 and 1", openCalls.Load(), healthyCalls.Load())
	}
	if writer.Code != http.StatusOK { t.Fatalf("status = %d, want 200", writer.Code) }
}

func TestProxyBackendCandidatesReturn503WhenAllCircuitsOpen(t *testing.T) {
	plugin := newBackendPoolTestPlugin(t)
	for _, id := range []string{"backend-a", "backend-b"} {
		if _, err := plugin.backendHealth.RecordFailure(id, plugin.healthPolicy); err != nil { t.Fatal(err) }
	}
	ctx := engine.NewExecutionContext(context.Background(), "backend-none-healthy", "", "route")
	writer := httptest.NewRecorder()
	backends := []backendpool.Backend{
		{ID: "backend-a", Endpoint: "http://127.0.0.1:1", Weight: 1},
		{ID: "backend-b", Endpoint: "http://127.0.0.1:2", Weight: 1},
	}

	selected, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), backends)
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != "" { t.Fatalf("selected endpoint = %q, want none", selected) }
	if writer.Code != http.StatusServiceUnavailable { t.Fatalf("status = %d, want 503", writer.Code) }
	if writer.Header().Get("Retry-After") != "1" { t.Fatalf("Retry-After = %q, want 1", writer.Header().Get("Retry-After")) }
	if got, _ := ctx.GetState("upstream_health_unavailable"); got != true { t.Fatalf("health unavailable state = %v, want true", got) }
}

func TestProxyBackendCandidatesPreserveSingleCandidateRouting(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()
	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-single", "", "route")
	writer := httptest.NewRecorder()

	selected, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), []backendpool.Backend{
		{ID: "only-backend", Endpoint: upstream.URL, Weight: 1},
	})
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != upstream.URL || writer.Code != http.StatusCreated {
		t.Fatalf("selected=%q status=%d, want %q and 201", selected, writer.Code, upstream.URL)
	}
}

func TestUpstreamBackendsFromContextCopiesCandidates(t *testing.T) {
	ctx := engine.NewExecutionContext(context.Background(), "backend-copy", "", "route")
	configured := []backendpool.Backend{{ID: "backend-a", Endpoint: "http://a.internal", Weight: 1}}
	ctx.SetState("upstream_backends", configured)
	got, ok, err := upstreamBackendsFromContext(ctx)
	if err != nil { t.Fatal(err) }
	if !ok || len(got) != 1 { t.Fatalf("candidates = %#v, present=%v", got, ok) }
	got[0].Endpoint = "http://mutated.internal"
	if configured[0].Endpoint != "http://a.internal" { t.Fatal("context candidates were not defensively copied") }
}


func TestExecuteUsesCompiledBackendCandidates(t *testing.T) {
	var firstCalls, secondCalls atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		firstCalls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("candidate selected"))
	}))
	defer second.Close()

	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{"enabled": true}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	defer func() { _ = plugin.Close() }()
	plugin.healthPolicy = backendpool.HealthPolicy{FailureThreshold: 1, Cooldown: time.Minute, HalfOpenMaxRequests: 1, RecoverySuccessThreshold: 1}

	ctx := engine.NewExecutionContext(context.Background(), "execute-backend-candidates", "", "route")
	ctx.SetState("http_request", httptest.NewRequest(http.MethodGet, "/items", nil))
	writer := httptest.NewRecorder()
	ctx.SetState("http_response", http.ResponseWriter(writer))
	ctx.SetState("compiled_route", struct{ Upstream string }{Upstream: "http://unused.internal"})
	ctx.SetState("upstream_url", "http://unused.internal")
	ctx.SetState("upstream_backends", []backendpool.Backend{
		{ID: "first", Endpoint: first.URL, Weight: 1},
		{ID: "second", Endpoint: second.URL, Weight: 1},
	})

	if err := plugin.Execute(ctx); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("backend calls first=%d second=%d, want one each", firstCalls.Load(), secondCalls.Load())
	}
	if writer.Code != http.StatusOK || writer.Body.String() != "candidate selected" {
		t.Fatalf("response = %d %q, want selected backend response", writer.Code, writer.Body.String())
	}
	if got, _ := ctx.GetState("upstream_backend_id"); got != "second" {
		t.Fatalf("selected backend ID = %v, want second", got)
	}
}

func TestInitializeConfiguresBackendHealthPolicy(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	defer func() { _ = plugin.Close() }()
	err := plugin.Initialize(map[string]interface{}{
		"backend_health_failure_threshold": float64(5),
		"backend_health_cooldown": "45s",
		"backend_health_half_open_max_requests": float64(2),
		"backend_health_recovery_success_threshold": float64(3),
	})
	if err != nil { t.Fatalf("Initialize: %v", err) }
	if plugin.healthPolicy.FailureThreshold != 5 ||
		plugin.healthPolicy.Cooldown != 45*time.Second ||
		plugin.healthPolicy.HalfOpenMaxRequests != 2 ||
		plugin.healthPolicy.RecoverySuccessThreshold != 3 {
		t.Fatalf("unexpected backend health policy: %#v", plugin.healthPolicy)
	}
}

func TestInitializeRejectsInvalidBackendHealthPolicy(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	defer func() { _ = plugin.Close() }()
	if err := plugin.Initialize(map[string]interface{}{"backend_health_failure_threshold": float64(0)}); err == nil {
		t.Fatal("expected invalid backend health threshold to be rejected")
	}
}

func TestProxyBackendCandidatesDoNotFailOverNonIdempotentRequests(t *testing.T) {
	var firstCalls, secondCalls atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		firstCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-post-no-failover", "", "route")
	writer := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader("side effect"))
	request.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("side effect")), nil
	}
	backends := []backendpool.Backend{
		{ID: "backend-a", Endpoint: first.URL, Weight: 1},
		{ID: "backend-b", Endpoint: second.URL, Weight: 1},
	}

	selected, err := plugin.proxyBackendCandidates(ctx, writer, request, backends)
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != first.URL { t.Fatalf("selected endpoint = %q, want first backend %q", selected, first.URL) }
	if firstCalls.Load() != 1 || secondCalls.Load() != 0 {
		t.Fatalf("backend calls first=%d second=%d, non-idempotent POST must not fail over", firstCalls.Load(), secondCalls.Load())
	}
	if writer.Code != http.StatusServiceUnavailable {
		t.Fatalf("response status = %d, want 503 from first backend", writer.Code)
	}
}

func TestProxyBackendCandidatesRejectDuplicateStableIDs(t *testing.T) {
	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-duplicate-id", "", "route")
	writer := httptest.NewRecorder()
	_, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), []backendpool.Backend{
		{ID: "same", Endpoint: "http://127.0.0.1:1", Weight: 1},
		{ID: " same ", Endpoint: "http://127.0.0.1:2", Weight: 1},
	})
	if err == nil { t.Fatal("expected duplicate stable backend IDs to be rejected") }
	if writer.Code != http.StatusOK || writer.Body.Len() != 0 {
		t.Fatalf("invalid candidate config must fail before writing response: status=%d body=%q", writer.Code, writer.Body.String())
	}
}

func TestProxyBackendCandidatesFailOverOnTransportFailure(t *testing.T) {
	unreachable := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	unreachableURL := unreachable.URL
	unreachable.Close()
	var healthyCalls atomic.Int32
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		healthyCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("transport failover recovered"))
	}))
	defer healthy.Close()

	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-transport-failover", "", "route")
	writer := httptest.NewRecorder()
	selected, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), []backendpool.Backend{
		{ID: "unreachable", Endpoint: unreachableURL, Weight: 1},
		{ID: "healthy", Endpoint: healthy.URL, Weight: 1},
	})
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != healthy.URL { t.Fatalf("selected endpoint = %q, want healthy backend %q", selected, healthy.URL) }
	if healthyCalls.Load() != 1 { t.Fatalf("healthy backend calls = %d, want 1", healthyCalls.Load()) }
	if writer.Code != http.StatusOK || writer.Body.String() != "transport failover recovered" {
		t.Fatalf("response = %d %q, want recovered backend response", writer.Code, writer.Body.String())
	}
}

func TestProxyBackendCandidatesDoNotFailOverAfterResponseStreamingStarts(t *testing.T) {
	var firstCalls, secondCalls atomic.Int32
	payload := strings.Repeat("x", maxBackendFailoverResponseBufferBytes+128)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		firstCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(payload))
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	plugin := newBackendPoolTestPlugin(t)
	ctx := engine.NewExecutionContext(context.Background(), "backend-stream-no-failover", "", "route")
	writer := httptest.NewRecorder()
	_, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), []backendpool.Backend{
		{ID: "backend-a", Endpoint: first.URL, Weight: 1},
		{ID: "backend-b", Endpoint: second.URL, Weight: 1},
	})
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if firstCalls.Load() != 1 || secondCalls.Load() != 0 {
		t.Fatalf("backend calls first=%d second=%d; committed response must disable failover", firstCalls.Load(), secondCalls.Load())
	}
	if writer.Code != http.StatusServiceUnavailable || writer.Body.String() != payload {
		t.Fatalf("streamed response was changed: status=%d bytes=%d", writer.Code, writer.Body.Len())
	}
}

func TestBackendHealthPolicyAppliesOnlyExplicitOverrides(t *testing.T) {
	defaults := backendpool.HealthPolicy{
		FailureThreshold: 3, Cooldown: 15 * time.Second,
		HalfOpenMaxRequests: 1, RecoverySuccessThreshold: 2,
	}
	threshold := 8
	cooldown := 40 * time.Second
	got := backendHealthPolicy(defaults, &backendpool.HealthPolicyOverride{
		FailureThreshold: &threshold, Cooldown: &cooldown,
	})
	if got.FailureThreshold != 8 || got.Cooldown != cooldown ||
		got.HalfOpenMaxRequests != defaults.HalfOpenMaxRequests ||
		got.RecoverySuccessThreshold != defaults.RecoverySuccessThreshold {
		t.Fatalf("unexpected merged policy: %#v", got)
	}
	if inherited := backendHealthPolicy(defaults, nil); inherited != defaults {
		t.Fatalf("nil override changed defaults: %#v", inherited)
	}
}

func TestProxyBackendCandidatesWaitForInitialActiveHealthProbe(t *testing.T) {
	var dataPlaneCalls atomic.Int32
	backendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		dataPlaneCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	defer backendServer.Close()

	plugin := newBackendPoolTestPlugin(t)
	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	plugin.activeHealth.probe = func(ctx context.Context, _ backendpool.Backend) error {
		close(probeStarted)
		select {
		case <-releaseProbe:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	backends := []backendpool.Backend{{
		ID: "probe-gated", Endpoint: backendServer.URL, Weight: 1,
		HealthCheck: &backendpool.HealthCheckConfig{Path: "/readyz", Interval: time.Minute, Timeout: time.Second},
	}}

	firstContext := engine.NewExecutionContext(context.Background(), "probe-gated-first", "", "route")
	firstWriter := httptest.NewRecorder()
	if _, err := plugin.proxyBackendCandidates(firstContext, firstWriter, httptest.NewRequest(http.MethodGet, "/items", nil), backends); err != nil {
		t.Fatalf("first proxyBackendCandidates: %v", err)
	}
	if firstWriter.Code != http.StatusServiceUnavailable || dataPlaneCalls.Load() != 0 {
		t.Fatalf("backend was used before its first successful probe: status=%d calls=%d", firstWriter.Code, dataPlaneCalls.Load())
	}
	select {
	case <-probeStarted:
	case <-time.After(time.Second):
		t.Fatal("initial probe did not start")
	}
	close(releaseProbe)
	deadline := time.Now().Add(time.Second)
	for !plugin.activeHealth.Healthy("probe-gated") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !plugin.activeHealth.Healthy("probe-gated") {
		t.Fatal("successful probe did not make backend eligible")
	}

	secondContext := engine.NewExecutionContext(context.Background(), "probe-gated-second", "", "route")
	secondWriter := httptest.NewRecorder()
	if _, err := plugin.proxyBackendCandidates(secondContext, secondWriter, httptest.NewRequest(http.MethodGet, "/items", nil), backends); err != nil {
		t.Fatalf("second proxyBackendCandidates: %v", err)
	}
	if secondWriter.Code != http.StatusOK || dataPlaneCalls.Load() != 1 {
		t.Fatalf("healthy backend was not selected: status=%d calls=%d", secondWriter.Code, dataPlaneCalls.Load())
	}
}


func TestProxyBackendCandidatesSkipsLatencyOutlier(t *testing.T) {
	var excludedCalls, healthyCalls atomic.Int32
	excluded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		excludedCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer excluded.Close()
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		healthyCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()

	plugin := newBackendPoolTestPlugin(t)
	policy := backendpool.OutlierPolicy{LatencyThreshold: 10*time.Millisecond, ConsecutiveSlowResponses: 1, Cooldown: time.Minute}
	plugin.outlierPolicy = policy
	backends := []backendpool.Backend{
		{ID:"slow-backend", Endpoint:excluded.URL, Weight:100},
		{ID:"healthy-backend", Endpoint:healthy.URL, Weight:1},
	}
	if err := plugin.backendOutliers.Reconcile(backends); err != nil { t.Fatal(err) }
	if _, err := plugin.backendOutliers.Observe(backends[0], 20*time.Millisecond, policy); err != nil { t.Fatal(err) }

	ctx := engine.NewExecutionContext(context.Background(), "outlier-skip", "", "route")
	writer := httptest.NewRecorder()
	selected, err := plugin.proxyBackendCandidates(ctx, writer, httptest.NewRequest(http.MethodGet, "/items", nil), backends)
	if err != nil { t.Fatalf("proxyBackendCandidates: %v", err) }
	if selected != healthy.URL || excludedCalls.Load() != 0 || healthyCalls.Load() != 1 {
		t.Fatalf("selected=%q excluded_calls=%d healthy_calls=%d", selected, excludedCalls.Load(), healthyCalls.Load())
	}
}

func TestInitializeConfiguresLatencyOutlierPolicy(t *testing.T) {
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	defer func() { _ = plugin.Close() }()
	if err := plugin.Initialize(map[string]interface{}{
		"outlier_latency_threshold":"250ms",
		"outlier_consecutive_slow_responses":float64(4),
		"outlier_cooldown":"20s",
	}); err != nil { t.Fatalf("Initialize: %v", err) }
	if plugin.outlierPolicy.LatencyThreshold != 250*time.Millisecond ||
		plugin.outlierPolicy.ConsecutiveSlowResponses != 4 ||
		plugin.outlierPolicy.Cooldown != 20*time.Second {
		t.Fatalf("unexpected outlier policy: %#v", plugin.outlierPolicy)
	}
}

func TestInitializeRejectsInvalidLatencyOutlierPolicy(t *testing.T) {
	for _, config := range []map[string]interface{}{
		{"outlier_latency_threshold":"-1s"},
		{"outlier_consecutive_slow_responses":float64(0)},
		{"outlier_cooldown":"0s"},
	} {
		plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
		err := plugin.Initialize(config)
		_ = plugin.Close()
		if err == nil { t.Fatalf("Initialize(%#v) accepted invalid outlier policy", config) }
	}
}
