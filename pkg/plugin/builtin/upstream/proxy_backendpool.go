package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/engine"
)

// upstreamBackendsFromContext reads the typed backend handoff published by
// runtime middleware. Missing state preserves single-host routing; malformed
// or empty published state is rejected rather than silently bypassing the pool.
const maxBackendFailoverResponseBufferBytes = 64 << 10

func upstreamBackendsFromContext(ctx *engine.ExecutionContext) ([]backendpool.Backend, bool, error) {
	if ctx == nil {
		return nil, false, nil
	}
	value, ok := ctx.GetState("upstream_backends")
	if !ok {
		return nil, false, nil
	}
	backends, ok := value.([]backendpool.Backend)
	if !ok || len(backends) == 0 {
		return nil, true, fmt.Errorf("compiled upstream backend candidates have an invalid execution-state value")
	}
	return append([]backendpool.Backend(nil), backends...), true, nil
}

// proxyBackendCandidates tries eligible backends in selector order. Each
// backend attempt is buffered so a failed response can be discarded before
// failover; protocol upgrades still pass through the response-writer Hijacker.
func (p *UpstreamProxyPlugin) proxyBackendCandidates(
	ctx *engine.ExecutionContext,
	w http.ResponseWriter,
	request *http.Request,
	backends []backendpool.Backend,
) (string, error) {
	if ctx == nil || request == nil || w == nil {
		return "", fmt.Errorf("backend proxy requires execution context, request, and response writer")
	}
	if len(backends) == 0 {
		return "", backendpool.ErrNoBackends
	}
	if len(backends) > backendpool.MaxBackendCandidates {
		return "", fmt.Errorf("%w: candidate count %d exceeds maximum %d", backendpool.ErrInvalidBackend, len(backends), backendpool.MaxBackendCandidates)
	}

	// Validate every configured endpoint before acquiring health permits. A
	// malformed candidate is a configuration error, not a backend failure.
	remaining := append([]backendpool.Backend(nil), backends...)
	allowFailover := retrySafeMethod(request.Method) &&
		(request.Body == nil || request.Body == http.NoBody || request.GetBody != nil)
	endpoints := make(map[string]*url.URL, len(remaining))
	seenIDs := make(map[string]struct{}, len(remaining))
	for i := range remaining {
		backend := &remaining[i]
		backend.ID = strings.TrimSpace(backend.ID)
		backend.Endpoint = strings.TrimSpace(backend.Endpoint)
		if backend.ID == "" || backend.Weight < 0 {
			return "", fmt.Errorf("%w: backend ID is required and weight must not be negative", backendpool.ErrInvalidBackend)
		}
		if _, exists := seenIDs[backend.ID]; exists {
			return "", fmt.Errorf("%w: duplicate backend ID %q", backendpool.ErrInvalidBackend, backend.ID)
		}
		seenIDs[backend.ID] = struct{}{}
		parsed, err := url.Parse(backend.Endpoint)
		if err != nil || parsed == nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return "", fmt.Errorf("backend %q has invalid HTTP endpoint %q", backend.ID, backend.Endpoint)
		}
		endpoints[backend.ID] = parsed
	}
	p.mu.RLock()
	selector := p.backendSelector
	registry := p.backendHealth
	checker := p.activeHealth
	policy := p.healthPolicy
	outliers := p.backendOutliers
	outlierPolicy := p.outlierPolicy
	p.mu.RUnlock()
	if selector == nil || registry == nil || outliers == nil {
		return "", fmt.Errorf("backend selector and health registry must be initialized")
	}
	for _, backend := range remaining {
		if backend.HealthCheck == nil {
			continue
		}
		if checker == nil {
			return "", fmt.Errorf("active health checker is not initialized for backend %q", backend.ID)
		}
		if err := checker.Register(backend); err != nil {
			return "", fmt.Errorf("register active health check for backend %q: %w", backend.ID, err)
		}
	}

	var lastWriter *retryResponseWriter
	var lastBackend string
	lastTransportFailure := false
	attempted := false

	// Upgrades hijack the underlying connection and cannot be buffered for
	// response-based failover. Select one healthy backend and preserve the
	// existing WebSocket/HTTP upgrade path.
	if request.Header.Get("Upgrade") != "" {
		selected, permit, err := p.acquireSelectedBackend(remaining, selector, registry, policy)
		if err != nil {
			return "", err
		}
		if permit == nil {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "no healthy upstream backend is available", http.StatusServiceUnavailable)
			ctx.SetState("upstream_status", http.StatusServiceUnavailable)
			ctx.SetState("upstream_health_unavailable", true)
			return "", nil
		}
		requestContext := ctx.Context
		if requestContext == nil { requestContext = request.Context() }
		attemptContext := &engine.ExecutionContext{Context: requestContext, RequestID: ctx.RequestID, RouteID: ctx.RouteID}
		attemptStarted := time.Now()
		err = p.proxyRequest(attemptContext, w, request, endpoints[selected.ID])
		statusValue, _ := attemptContext.GetState("upstream_status")
		status, _ := statusValue.(int)
		transportFailed, _ := attemptContext.GetState("upstream_transport_error")
		admissionRejected, _ := attemptContext.GetState("upstream_admission_rejected")
		p.observeBackendLatency(selected, time.Since(attemptStarted), err, transportFailed == true, admissionRejected == true, outliers, outlierPolicy)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			_, _ = permit.Release()
		} else if err != nil || transportFailed == true || status >= http.StatusInternalServerError {
			_, _ = permit.Failure()
		} else {
			_, _ = permit.Success()
		}
		ctx.SetState("upstream_status", status)
		ctx.SetState("upstream_transport_error", transportFailed == true || err != nil)
		ctx.SetState("upstream_backend_id", selected.ID)
		return selected.Endpoint, err
	}

	for len(remaining) > 0 {
		selected, selectedPermit, err := p.acquireSelectedBackend(remaining, selector, registry, policy)
		if err != nil {
			return "", err
		}
		if selectedPermit == nil {
			if !attempted {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "no healthy upstream backend is available", http.StatusServiceUnavailable)
				ctx.SetState("upstream_status", http.StatusServiceUnavailable)
				ctx.SetState("upstream_health_unavailable", true)
				return "", nil
			}
			break
		}
		remaining = removeBackend(remaining, selected.ID)
		attempted = true
		lastBackend = selected.ID

		requestContext := ctx.Context
		if requestContext == nil { requestContext = request.Context() }
		attemptContext := &engine.ExecutionContext{
			Context: requestContext,
			RequestID: ctx.RequestID,
			RouteID: ctx.RouteID,
		}
		buffered := newRetryResponseWriterWithLimit(w, maxBackendFailoverResponseBufferBytes)
		attemptStarted := time.Now()
		proxyErr := p.proxyRequest(attemptContext, buffered, request, endpoints[selected.ID])
		statusValue, _ := attemptContext.GetState("upstream_status")
		status, _ := statusValue.(int)
		transportFailed, _ := attemptContext.GetState("upstream_transport_error")
		admissionRejected, _ := attemptContext.GetState("upstream_admission_rejected")
		p.observeBackendLatency(selected, time.Since(attemptStarted), proxyErr, transportFailed == true, admissionRejected == true, outliers, outlierPolicy)
		if proxyErr != nil && status == 0 {
			http.Error(buffered, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			status = http.StatusBadGateway
			transportFailed = true
		}

		if proxyErr != nil && (errors.Is(proxyErr, context.Canceled) || errors.Is(proxyErr, context.DeadlineExceeded)) {
			_, _ = selectedPermit.Release()
			return selected.Endpoint, proxyErr
		}
		if admissionRejected == true {
			_, _ = selectedPermit.Release()
		} else if proxyErr != nil || transportFailed == true || status >= http.StatusInternalServerError {
			_, _ = selectedPermit.Failure()
		} else {
			_, _ = selectedPermit.Success()
		}

		failed := proxyErr != nil || transportFailed == true || admissionRejected == true || status >= http.StatusInternalServerError
		if failed && allowFailover && len(remaining) > 0 && !buffered.overflow && !buffered.committed {
			lastWriter = buffered
			lastTransportFailure = transportFailed == true || proxyErr != nil
			continue
		}

		if buffered.responseStatus() != http.StatusSwitchingProtocols {
			if err := buffered.commit(); err != nil {
				return selected.Endpoint, fmt.Errorf("commit backend response: %w", err)
			}
		}
		ctx.SetState("upstream_status", buffered.responseStatus())
		ctx.SetState("upstream_transport_error", transportFailed == true || proxyErr != nil)
		ctx.SetState("upstream_backend_id", selected.ID)
		ctx.SetState("upstream_health_unavailable", false)
		return selected.Endpoint, proxyErr
	}

	// All candidates that were actually attempted failed. Return the last
	// backend response rather than replacing its useful status/body with 503.
	if lastWriter != nil {
		if lastWriter.responseStatus() != http.StatusSwitchingProtocols {
			if err := lastWriter.commit(); err != nil {
				return lastBackend, fmt.Errorf("commit final backend response: %w", err)
			}
		}
		ctx.SetState("upstream_status", lastWriter.responseStatus())
		ctx.SetState("upstream_backend_id", lastBackend)
		ctx.SetState("upstream_transport_error", lastTransportFailure)
		return lastBackend, nil
	}

	w.Header().Set("Retry-After", "1")
	http.Error(w, "no healthy upstream backend is available", http.StatusServiceUnavailable)
	ctx.SetState("upstream_status", http.StatusServiceUnavailable)
	ctx.SetState("upstream_health_unavailable", true)
	return "", nil
}

func removeBackend(backends []backendpool.Backend, backendID string) []backendpool.Backend {
	remaining := make([]backendpool.Backend, 0, len(backends)-1)
	for _, backend := range backends {
		if backend.ID != backendID {
			remaining = append(remaining, backend)
		}
	}
	return remaining
}

// acquireSelectedBackend acquires permits for every eligible candidate, lets
// the configured selector choose among them, and releases all unused permits.
func (p *UpstreamProxyPlugin) acquireSelectedBackend(
	backends []backendpool.Backend,
	selector backendpool.Selector,
	registry *backendpool.HealthRegistry,
	policy backendpool.HealthPolicy,
) (backendpool.Backend, *backendpool.HealthPermit, error) {
	eligible := make([]backendpool.Backend, 0, len(backends))
	permits := make(map[string]*backendpool.HealthPermit, len(backends))
	p.mu.RLock()
	checker := p.activeHealth
	outliers := p.backendOutliers
	p.mu.RUnlock()
	for _, backend := range backends {
		if outliers != nil {
			excluded, err := outliers.IsExcluded(backend)
			if err != nil { for _, acquired := range permits { _, _ = acquired.Release() }; return backendpool.Backend{}, nil, fmt.Errorf("check latency outlier state for backend %q: %w", backend.ID, err) }
			if excluded { continue }
		}
		if checker != nil && !checker.Healthy(backend.ID) {
			continue
		}
		effectivePolicy := backendHealthPolicy(policy, backend.HealthPolicy)
		permit, _, err := registry.AcquirePermitForBackend(backend, effectivePolicy)
		if err != nil {
			for _, acquired := range permits { _, _ = acquired.Release() }
			return backendpool.Backend{}, nil, fmt.Errorf("acquire health permit for backend %q: %w", backend.ID, err)
		}
		if permit != nil {
			eligible = append(eligible, backend)
			permits[backend.ID] = permit
		}
	}
	if len(eligible) == 0 {
		return backendpool.Backend{}, nil, nil
	}
	selected, err := selector.Select(eligible)
	if err != nil {
		for _, permit := range permits { _, _ = permit.Release() }
		return backendpool.Backend{}, nil, fmt.Errorf("select upstream backend: %w", err)
	}
	for id, permit := range permits {
		if id != selected.ID { _, _ = permit.Release() }
	}
	return selected, permits[selected.ID], nil
}


// backendHealthPolicy applies only explicitly configured fields. This preserves
// plugin defaults for omitted values and allows each backend to tune its own
// circuit without changing shared registry semantics.
func backendHealthPolicy(defaults backendpool.HealthPolicy, override *backendpool.HealthPolicyOverride) backendpool.HealthPolicy {
	if override == nil {
		return defaults
	}
	if override.FailureThreshold != nil {
		defaults.FailureThreshold = *override.FailureThreshold
	}
	if override.Cooldown != nil {
		defaults.Cooldown = *override.Cooldown
	}
	if override.HalfOpenMaxRequests != nil {
		defaults.HalfOpenMaxRequests = *override.HalfOpenMaxRequests
	}
	if override.RecoverySuccessThreshold != nil {
		defaults.RecoverySuccessThreshold = *override.RecoverySuccessThreshold
	}
	return defaults
}


// observeBackendLatency records only completed upstream responses. Canceled
// requests, transport failures, and local admission rejections are excluded.
func (p *UpstreamProxyPlugin) observeBackendLatency(
	backend backendpool.Backend,
	duration time.Duration,
	requestErr error,
	transportFailed bool,
	admissionRejected bool,
	registry *backendpool.OutlierRegistry,
	policy backendpool.OutlierPolicy,
) {
	if registry == nil || policy.LatencyThreshold <= 0 || requestErr != nil || transportFailed || admissionRejected {
		return
	}
	if _, err := registry.Observe(backend, duration, policy); err != nil {
		p.logger.Warn("Unable to record upstream backend latency observation",
			logging.String("backend_id", backend.ID),
			logging.String("error_code", "outlier_observation_rejected"),
		)
	}
}
