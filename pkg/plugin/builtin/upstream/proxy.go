package upstream

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
)

// UpstreamProxyPlugin handles proxying requests to upstream services
type UpstreamProxyPlugin struct {
	// Base plugin properties
	name     string
	priority int
	requestTimeout        time.Duration
	connectTimeout        time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	failure  engine.FailureMode

	// Proxy configuration
	enabled             bool
	preserveHost        bool
	stripPath           bool
	addForwardedHeaders bool

	// Connection pooling
	maxIdleConns        int
	maxIdleConnsPerHost int
	maxConnsPerHost     int
	maxInFlightPerHost  int
	hostAdmission       *hostAdmission
	idleConnTimeout     time.Duration

	// Retries
	maxRetries        int
	retryableStatuses map[int]bool

	// Transport
	transport      *http.Transport
	transportStats *proxyTransportStats

	// Backend selection and health are owned by this plugin instance. Stable
	// backend IDs keep circuit state independent from endpoint rotation.
	backendSelector backendpool.Selector
	backendHealth   *backendpool.HealthRegistry
	backendOutliers *backendpool.OutlierRegistry
	outlierPolicy backendpool.OutlierPolicy
	activeHealth    *activeHealthChecker
	healthPolicy    backendpool.HealthPolicy

	logger *logging.Logger
	mu     sync.RWMutex
}

// NewUpstreamProxyPlugin creates a new upstream proxy plugin
func NewUpstreamProxyPlugin(logger *logging.Logger) *UpstreamProxyPlugin {
	plugin := &UpstreamProxyPlugin{
		name:                "upstream_proxy",
		priority:            10, // Low priority, runs in upstream phase
		requestTimeout:        30 * time.Second,
		connectTimeout:        10 * time.Second,
		tlsHandshakeTimeout:   10 * time.Second,
		responseHeaderTimeout: 30 * time.Second,
		failure:             engine.FailureModeDeny,
		preserveHost:        false,
		stripPath:           false,
		addForwardedHeaders: true,
		maxIdleConns:        100,
		maxIdleConnsPerHost: 10,
		maxConnsPerHost:     100,
		maxInFlightPerHost:  100,
		hostAdmission:       newHostAdmission(100, maxTrackedUpstreamHosts),
		idleConnTimeout:     90 * time.Second,
		maxRetries:          0,
		retryableStatuses: map[int]bool{
			502: true,
			503: true,
			504: true,
		},
		logger:         logger,
		transportStats: &proxyTransportStats{},
		backendSelector: &backendpool.WeightedRoundRobinSelector{},
		backendHealth:   backendpool.NewHealthRegistry(nil),
		backendOutliers: backendpool.NewOutlierRegistry(nil),
		outlierPolicy: backendpool.OutlierPolicy{ConsecutiveSlowResponses: 3, Cooldown: 30 * time.Second},
		healthPolicy: backendpool.HealthPolicy{
			FailureThreshold: 3, Cooldown: 15 * time.Second,
			HalfOpenMaxRequests: 1, RecoverySuccessThreshold: 2,
		},
	}

	plugin.activeHealth = newActiveHealthChecker(plugin.probeBackend)
	plugin.initializeTransport()

	return plugin
}

// Plugin interface implementation

func (p *UpstreamProxyPlugin) Name() string {
	return p.name
}

func (p *UpstreamProxyPlugin) Phase() engine.Phase {
	return engine.PhaseUpstream
}

func (p *UpstreamProxyPlugin) Priority() int {
	return p.priority
}

func (p *UpstreamProxyPlugin) Timeout() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.requestTimeout
}

func (p *UpstreamProxyPlugin) OnFailure() engine.FailureMode {
	return p.failure
}

func (p *UpstreamProxyPlugin) Initialize(config map[string]interface{}) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	requestTimeout := p.requestTimeout
	connectTimeout := p.connectTimeout
	tlsHandshakeTimeout := p.tlsHandshakeTimeout
	responseHeaderTimeout := p.responseHeaderTimeout

	// Preserve the legacy timeout setting as an alias for both the total
	// plugin request budget and response-header wait. Explicit settings below
	// take precedence when both old and new keys are supplied.
	if value, ok := config["timeout"]; ok {
		parsed, err := parseProxyDuration(value, true)
		if err != nil {
			return fmt.Errorf("invalid upstream proxy timeout: %w", err)
		}
		requestTimeout = parsed
		responseHeaderTimeout = parsed
	}
	for _, setting := range []struct {
		key string
		target *time.Duration
	}{
		{key: "request_timeout", target: &requestTimeout},
		{key: "connect_timeout", target: &connectTimeout},
		{key: "tls_handshake_timeout", target: &tlsHandshakeTimeout},
		{key: "response_header_timeout", target: &responseHeaderTimeout},
	} {
		if value, ok := config[setting.key]; ok {
			parsed, err := parseProxyDuration(value, false)
			if err != nil {
				return fmt.Errorf("invalid upstream proxy %s: %w", setting.key, err)
			}
			*setting.target = parsed
		}
	}
	p.requestTimeout = requestTimeout
	p.connectTimeout = connectTimeout
	p.tlsHandshakeTimeout = tlsHandshakeTimeout
	p.responseHeaderTimeout = responseHeaderTimeout

	// Enabled flag
	if enabled, ok := config["enabled"].(bool); ok {
		p.enabled = enabled
	} else {
		p.enabled = true // Default to enabled
	}

	// Preserve host header
	if preserveHost, ok := config["preserve_host"].(bool); ok {
		p.preserveHost = preserveHost
	}

	// Strip path prefix
	if stripPath, ok := config["strip_path"].(bool); ok {
		p.stripPath = stripPath
	}

	// Add X-Forwarded-* headers
	if addHeaders, ok := config["add_forwarded_headers"].(bool); ok {
		p.addForwardedHeaders = addHeaders
	}

	// Connection pool settings are parsed before assignment so invalid
	// limits cannot partially replace the active pool configuration.
	maxIdleConns, err := configuredPoolLimit(config, "max_idle_conns", p.maxIdleConns, 1, 10000)
	if err != nil {
		return err
	}
	maxIdleConnsPerHost, err := configuredPoolLimit(config, "max_idle_conns_per_host", p.maxIdleConnsPerHost, 1, 1000)
	if err != nil {
		return err
	}
	maxConnsPerHost, err := configuredPoolLimit(config, "max_conns_per_host", p.maxConnsPerHost, 1, 10000)
	if err != nil {
		return err
	}
	maxInFlightPerHost, err := configuredPoolLimit(config, "max_in_flight_per_host", p.maxInFlightPerHost, 1, 10000)
	if err != nil {
		return err
	}
	backendFailureThreshold, err := configuredPoolLimit(config, "backend_health_failure_threshold", p.healthPolicy.FailureThreshold, 1, 1000)
	if err != nil { return err }
	backendHalfOpenMax, err := configuredPoolLimit(config, "backend_health_half_open_max_requests", p.healthPolicy.HalfOpenMaxRequests, 1, 1000)
	if err != nil { return err }
	backendRecoveryThreshold, err := configuredPoolLimit(config, "backend_health_recovery_success_threshold", p.healthPolicy.RecoverySuccessThreshold, 1, 1000)
	if err != nil { return err }
	backendCooldown := p.healthPolicy.Cooldown
	outlierThreshold := p.outlierPolicy.LatencyThreshold
	if value, ok := config["outlier_latency_threshold"]; ok {
		outlierThreshold, err = parseProxyDuration(value, true)
		if err != nil { return fmt.Errorf("invalid upstream proxy outlier_latency_threshold: %w", err) }
	}
	outlierConsecutive, err := configuredPoolLimit(config, "outlier_consecutive_slow_responses", p.outlierPolicy.ConsecutiveSlowResponses, 1, 1000)
	if err != nil { return err }
	outlierCooldown := p.outlierPolicy.Cooldown
	if value, ok := config["outlier_cooldown"]; ok {
		outlierCooldown, err = parseProxyDuration(value, false)
		if err != nil || outlierCooldown <= 0 { return fmt.Errorf("invalid upstream proxy outlier_cooldown: must be a positive duration") }
	}
	if value, ok := config["backend_health_cooldown"]; ok {
		backendCooldown, err = parseProxyDuration(value, false)
		if err != nil || backendCooldown <= 0 {
			return fmt.Errorf("invalid upstream proxy backend_health_cooldown: must be a positive duration")
		}
	}
	idleConnTimeout := p.idleConnTimeout
	if value, ok := config["idle_conn_timeout"]; ok {
		idleConnTimeout, err = parseProxyDuration(value, true)
		if err != nil {
			return fmt.Errorf("invalid upstream proxy idle_conn_timeout: %w", err)
		}
	}
	p.outlierPolicy = backendpool.OutlierPolicy{LatencyThreshold: outlierThreshold, ConsecutiveSlowResponses: outlierConsecutive, Cooldown: outlierCooldown}
	p.healthPolicy = backendpool.HealthPolicy{
		FailureThreshold: backendFailureThreshold,
		Cooldown: backendCooldown,
		HalfOpenMaxRequests: backendHalfOpenMax,
		RecoverySuccessThreshold: backendRecoveryThreshold,
	}
	p.maxIdleConns = maxIdleConns
	p.maxIdleConnsPerHost = maxIdleConnsPerHost
	p.maxConnsPerHost = maxConnsPerHost
	p.maxInFlightPerHost = maxInFlightPerHost
	if p.hostAdmission == nil {
		p.hostAdmission = newHostAdmission(maxInFlightPerHost, maxTrackedUpstreamHosts)
	} else {
		p.hostAdmission.SetLimit(maxInFlightPerHost)
	}
	p.idleConnTimeout = idleConnTimeout

	// Retry configuration
	if maxRetries, ok := config["max_retries"].(float64); ok {
		p.maxRetries = int(maxRetries)
	}

	// Reinitialize transport with new settings
	p.initializeTransport()

	p.logger.Info("Upstream proxy plugin initialized",
		logging.Bool("preserve_host", p.preserveHost),
		logging.Bool("strip_path", p.stripPath),
		logging.Int("max_idle_conns", p.maxIdleConns),
		logging.Int("max_idle_conns_per_host", p.maxIdleConnsPerHost),
		logging.Int("max_conns_per_host", p.maxConnsPerHost),
		logging.Int("max_in_flight_per_host", p.maxInFlightPerHost),
		logging.Duration("idle_conn_timeout", p.idleConnTimeout),
		logging.Duration("request_timeout", p.requestTimeout),
		logging.Duration("connect_timeout", p.connectTimeout),
		logging.Duration("tls_handshake_timeout", p.tlsHandshakeTimeout),
		logging.Duration("response_header_timeout", p.responseHeaderTimeout),
		logging.Duration("outlier_latency_threshold", p.outlierPolicy.LatencyThreshold),
		logging.Int("outlier_consecutive_slow_responses", p.outlierPolicy.ConsecutiveSlowResponses),
		logging.Duration("outlier_cooldown", p.outlierPolicy.Cooldown),
	)

	return nil
}

func (p *UpstreamProxyPlugin) Execute(ctx *engine.ExecutionContext) error {
	p.mu.RLock()
	enabled := p.enabled
	p.mu.RUnlock()
	if !enabled {
		return nil
	}

	// Get HTTP request and response from context
	req, ok := ctx.GetState("http_request")
	if !ok {
		return fmt.Errorf("http request not found in context")
	}
	httpReq := req.(*http.Request)

	resp, ok := ctx.GetState("http_response")
	if !ok {
		return fmt.Errorf("http response not found in context")
	}
	w := resp.(http.ResponseWriter)

	// Get compiled route from context
	route, ok := ctx.GetState("compiled_route")
	if !ok {
		return fmt.Errorf("compiled route not found in context")
	}

	// Prefer route-scoped candidates when the compiler published them. Routes
	// without candidates retain the established single-upstream behavior.
	startTime := time.Now()
	var upstream string
	var err error
	if candidates, present, candidatesErr := upstreamBackendsFromContext(ctx); candidatesErr != nil {
		err = candidatesErr
	} else if present {
		upstream, err = p.proxyBackendCandidates(ctx, w, httpReq, candidates)
	} else {
		upstream = upstreamURLFromContext(ctx, route)
		if upstream == "" {
			return fmt.Errorf("no upstream configured for route")
		}
		var upstreamURL *url.URL
		upstreamURL, err = url.Parse(upstream)
		if err == nil {
			err = p.proxyRequest(ctx, w, httpReq, upstreamURL)
		} else {
			err = fmt.Errorf("invalid upstream URL: %w", err)
		}
	}
	duration := time.Since(startTime)

	// Store upstream response info in context
	ctx.SetState("upstream_duration", duration)
	if upstream != "" {
		ctx.SetState("upstream_url", upstream)
	}
	p.recordBackendTelemetry(ctx, duration, err)
	if rejected, _ := ctx.GetState("upstream_admission_rejected"); rejected == true {
		p.logger.Info("Upstream proxy admission rejected",
			logging.String("request_id", ctx.RequestID),
			logging.Duration("duration", duration),
		)
		return nil
	}

	if err != nil {
		p.logger.Error("Upstream proxy failed",
			err,
			logging.String("request_id", ctx.RequestID),
			logging.Duration("duration", duration),
		)
		return err
	}

	p.logger.Debug("Upstream proxy successful",
		logging.String("request_id", ctx.RequestID),
		logging.Duration("duration", duration),
	)

	return nil
}

// proxyRequest delegates attempt isolation and response commitment to the retry helper.
func (p *UpstreamProxyPlugin) proxyRequest(ctx *engine.ExecutionContext, w http.ResponseWriter, r *http.Request, upstream *url.URL) error {
	if upstream == nil || upstream.Host == "" {
		return fmt.Errorf("upstream URL requires a host")
	}
	p.mu.RLock()
	admission := p.hostAdmission
	p.mu.RUnlock()
	if admission != nil {
		release, accepted := admission.TryAcquire(upstreamAuthorityKey(upstream))
		if !accepted {
			if ctx != nil {
				ctx.SetState("upstream_admission_rejected", true)
				ctx.SetState("upstream_status", http.StatusServiceUnavailable)
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "upstream is at capacity", http.StatusServiceUnavailable)
			return nil
		}
		defer release()
	}
	return p.executeProxyAttempts(ctx, w, r, upstream)
}

// createReverseProxy creates a configured reverse proxy
func (p *UpstreamProxyPlugin) createReverseProxy(upstream *url.URL, requestID string, upgradeProtocols ...string) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	p.mu.RLock()
	proxy.Transport = p.transport
	p.mu.RUnlock()

	upgradeProtocol := ""
	if len(upgradeProtocols) > 0 {
		upgradeProtocol = upgradeProtocols[0]
	}

	// ReverseProxy removes hop-by-hop headers before invoking Director. Restore
	// the negotiated Upgrade headers here, after that sanitization, so protocol
	// upgrades reach the upstream while ordinary requests remain sanitized.
	defaultDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		defaultDirector(req)

		if upgradeProtocol != "" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", upgradeProtocol)
		}

		// Add custom headers
		req.Header.Set("X-Gateway", "Iket")
		if requestID != "" {
			req.Header.Set("X-Gateway-Request-ID", requestID)
		}
	}

	// Modify response
	proxy.ModifyResponse = func(resp *http.Response) error {
		// Add response headers
		resp.Header.Set("X-Gateway", "Iket")

		// A 101 response is the protocol-upgrade handshake. ReverseProxy
		// validates and forwards its Connection/Upgrade headers after
		// ModifyResponse returns, so preserve those two headers while still
		// stripping unrelated hop-by-hop response headers.
		if resp.StatusCode == http.StatusSwitchingProtocols {
			p.removeHopByHopHeadersExceptUpgrade(resp.Header)
		} else {
			p.removeHopByHopHeaders(resp.Header)
		}

		return nil
	}

	return proxy
}

// prepareRequest prepares the request for proxying
func (p *UpstreamProxyPlugin) prepareRequest(r *http.Request, upstream *url.URL) {
	// Set scheme and host
	r.URL.Scheme = upstream.Scheme
	r.URL.Host = upstream.Host

	p.mu.RLock()
	preserveHost := p.preserveHost
	stripPath := p.stripPath
	addForwardedHeaders := p.addForwardedHeaders
	p.mu.RUnlock()

	// Preserve or override host header
	if !preserveHost {
		r.Host = upstream.Host
	}

	// Strip path prefix if configured
	if stripPath {
		// This would need the route path prefix to strip
		// For now, we'll keep the original path
	}

	// Add X-Forwarded-* headers
	if addForwardedHeaders {
		p.addForwardedHeadersToRequest(r)
	}

	// Remove hop-by-hop headers
	p.removeHopByHopHeaders(r.Header)
}

// addForwardedHeaders adds X-Forwarded-* headers
func (p *UpstreamProxyPlugin) addForwardedHeadersToRequest(r *http.Request) {
	// X-Forwarded-For
	if clientIP, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if prior := r.Header.Get("X-Forwarded-For"); prior != "" {
			clientIP = prior + ", " + clientIP
		}
		r.Header.Set("X-Forwarded-For", clientIP)
	}

	// X-Forwarded-Proto
	if r.TLS != nil {
		r.Header.Set("X-Forwarded-Proto", "https")
	} else {
		r.Header.Set("X-Forwarded-Proto", "http")
	}

	// X-Forwarded-Host
	if r.Host != "" {
		r.Header.Set("X-Forwarded-Host", r.Host)
	}
}

// removeHopByHopHeaders removes headers that shouldn't be forwarded
func (p *UpstreamProxyPlugin) removeHopByHopHeaders(h http.Header) {
	hopByHopHeaders := []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	}

	for _, header := range hopByHopHeaders {
		h.Del(header)
	}
}

// removeHopByHopHeadersExceptUpgrade removes hop-by-hop response headers while
// retaining the two headers required to complete a 101 protocol upgrade.
func (p *UpstreamProxyPlugin) removeHopByHopHeadersExceptUpgrade(h http.Header) {
	for _, header := range []string{
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
	} {
		h.Del(header)
	}
}

// shouldRetry determines if a request should be retried
func (p *UpstreamProxyPlugin) shouldRetry(statusCode int, attempt int) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if attempt >= p.maxRetries {
		return false
	}

	return p.retryableStatuses[statusCode]
}

// recordUpstreamSuccess records a successful upstream response
func (p *UpstreamProxyPlugin) recordUpstreamSuccess(ctx *engine.ExecutionContext) {
	// If circuit breaker is in context, record success
	if _, ok := ctx.GetState("circuit"); ok {
		// This would call the circuit breaker's record success method
		// For now, we'll just set a state
		ctx.SetState("upstream_success", true)
	}
}

// recordUpstreamFailure records a failed upstream response
func (p *UpstreamProxyPlugin) recordUpstreamFailure(ctx *engine.ExecutionContext) {
	// If circuit breaker is in context, record failure
	if _, ok := ctx.GetState("circuit"); ok {
		// This would call the circuit breaker's record failure method
		ctx.SetState("upstream_failure", true)
	}
}

// getUpstreamURL extracts the upstream URL from the route
func (p *UpstreamProxyPlugin) getUpstreamURL(route interface{}) string {
	// This would need to be adapted based on your CompiledRoute structure
	if routeMap, ok := route.(map[string]interface{}); ok {
		if upstream, ok := routeMap["upstream"].(string); ok {
			return upstream
		}
	}
	return ""
}

// initializeTransport sets up the HTTP transport
func (p *UpstreamProxyPlugin) initializeTransport() {
	previous := p.transport
	p.transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   p.connectTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          p.maxIdleConns,
		MaxIdleConnsPerHost:   p.maxIdleConnsPerHost,
		MaxConnsPerHost:       p.maxConnsPerHost,
		IdleConnTimeout:       p.idleConnTimeout,
		TLSHandshakeTimeout:   p.tlsHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: p.responseHeaderTimeout,
	}
	// Close only idle connections on the retired transport. Requests that
	// already captured it may complete using their active connections.
	if previous != nil {
		previous.CloseIdleConnections()
	}
}

// Health check
func (p *UpstreamProxyPlugin) Health() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.enabled {
		return fmt.Errorf("upstream proxy plugin is disabled")
	}

	if p.transport == nil {
		return fmt.Errorf("transport not initialized")
	}

	return nil
}

// Close cleans up resources
func (p *UpstreamProxyPlugin) Close() error {
	p.mu.RLock()
	transport := p.transport
	checker := p.activeHealth
	p.mu.RUnlock()
	if checker != nil {
		checker.Close()
	}
	if transport != nil {
		transport.CloseIdleConnections()
	}
	return nil
}

// GetStats returns statistics about the proxy
func (p *UpstreamProxyPlugin) GetStats() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"max_idle_conns":          p.maxIdleConns,
		"max_idle_conns_per_host": p.maxIdleConnsPerHost,
		"max_conns_per_host":     p.maxConnsPerHost,
		"max_in_flight_per_host": p.maxInFlightPerHost,
		"idle_conn_timeout":       p.idleConnTimeout.String(),
		"max_retries":             p.maxRetries,
		"backend_health_failure_threshold": p.healthPolicy.FailureThreshold,
		"backend_health_cooldown": p.healthPolicy.Cooldown.String(),
		"backend_health_half_open_max_requests": p.healthPolicy.HalfOpenMaxRequests,
		"backend_health_recovery_success_threshold": p.healthPolicy.RecoverySuccessThreshold,
		"outlier_latency_threshold": p.outlierPolicy.LatencyThreshold.String(),
		"outlier_consecutive_slow_responses": p.outlierPolicy.ConsecutiveSlowResponses,
		"outlier_cooldown": p.outlierPolicy.Cooldown.String(),
		"request_timeout":         p.requestTimeout.String(),
		"connect_timeout":         p.connectTimeout.String(),
		"tls_handshake_timeout":   p.tlsHandshakeTimeout.String(),
		"response_header_timeout": p.responseHeaderTimeout.String(),
		"preserve_host":           p.preserveHost,
		"strip_path":              p.stripPath,
		"upstream_admission":      p.hostAdmission.Snapshot(),
		"transport_observations":  p.transportStats.snapshot(),
		"backend_health_checks":   p.activeHealth.Snapshot(),
	}
}


// recordBackendTelemetry emits only stable route/service dimensions and bounded
// outcome labels. The upstream URL and transport error are intentionally omitted.
func (p *UpstreamProxyPlugin) recordBackendTelemetry(ctx *engine.ExecutionContext, duration time.Duration, proxyErr error) {
	if ctx == nil {
		return
	}
	statusCode, _ := ctx.GetState("upstream_status")
	status, _ := statusCode.(int)
	outcome := "success"
	reason := ""
	if rejected, _ := ctx.GetState("upstream_admission_rejected"); rejected == true {
		outcome = "failure"
		reason = "upstream_capacity"
	} else if proxyErr != nil {
		outcome = "failure"
		reason = "transport_error"
	} else if transportFailure, _ := ctx.GetState("upstream_transport_error"); transportFailure == true {
		outcome = "failure"
		reason = "transport_error"
	} else if status >= http.StatusInternalServerError {
		outcome = "failure"
		reason = "upstream_status"
	}
	ctx.RecordTelemetryEvent(telemetry.Event{
		Kind:       telemetry.KindBackend,
		Outcome:    outcome,
		Reason:     reason,
		StatusCode: status,
		Duration:   duration,
	})
}


// probeBackend performs a bounded GET against the configured origin-relative
// health path. It uses the plugin transport but deliberately bypasses request
// admission so a saturated data plane cannot starve its own health checks.
func (p *UpstreamProxyPlugin) probeBackend(ctx context.Context, backend backendpool.Backend) error {
	if backend.HealthCheck == nil {
		return fmt.Errorf("backend %q has no active health check configuration", backend.ID)
	}
	endpoint, err := url.Parse(backend.Endpoint)
	if err != nil || endpoint == nil || endpoint.Host == "" {
		return fmt.Errorf("backend %q has an invalid health check endpoint", backend.ID)
	}
	endpoint.Path = backend.HealthCheck.Path
	endpoint.RawPath = ""
	endpoint.RawQuery = ""
	endpoint.Fragment = ""

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("create health check request for backend %q: %w", backend.ID, err)
	}
	p.mu.RLock()
	transport := p.transport
	p.mu.RUnlock()
	if transport == nil {
		return fmt.Errorf("upstream transport is not initialized")
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("backend %q health check failed: %w", backend.ID, err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("backend %q health check returned HTTP %d", backend.ID, response.StatusCode)
	}
	return nil
}
