package runtime

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"\n\t"github.com/bhangun/iket/pkg/core/clientip"
	"github.com/bhangun/iket/pkg/core/compiler"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/core/telemetry"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/google/uuid"
)

// HTTPMiddleware handles HTTP request/response integration with the engine
type HTTPMiddleware struct {
	engine   *engine.Engine
	compiler *compiler.Compiler
	logger    *logging.Logger
	telemetry *telemetry.Recorder\n\ttrustedProxyCIDRs []string
}

// NewHTTPMiddleware creates a new HTTP middleware
func NewHTTPMiddleware(eng *engine.Engine, comp *compiler.Compiler, logger *logging.Logger, recorders ...*telemetry.Recorder) *HTTPMiddleware {
	middleware := &HTTPMiddleware{
		engine:   eng,
		compiler: comp,
		logger:   logger,
	}
	if len(recorders) > 0 {
		middleware.telemetry = recorders[0]
	}
	return middleware
}

// HandleRequest processes an HTTP request through the engine pipeline
func (m *HTTPMiddleware) HandleRequest(w http.ResponseWriter, r *http.Request, route *compiler.CompiledRoute) error {
	// Extract or generate request ID
	requestID := r.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = uuid.New().String()
	}

	// Get client IP
	clientIP := extractClientIP(r, m.trustedProxyCIDRs)

	// Create execution context
	execCtx := engine.NewExecutionContext(
		r.Context(),
		requestID,
		clientIP,
		route.ID,
	)

	if m.telemetry != nil {
		execCtx.Telemetry = m.telemetry
	}

	// Store HTTP request and response in context
	execCtx.SetState("http_request", r)
	execCtx.SetState("http_response", w)
	execCtx.SetState("compiled_route", route)
	// Publish the upstream as a narrow execution-state contract. The proxy
	// plugin must not depend on compiler route types or their package graph.
	execCtx.SetState("upstream_url", route.Upstream)
	if len(route.Backends) > 0 {
		// Keep the execution contract narrow: plugins receive backendpool descriptors,
		// not compiler or configuration package types.
		execCtx.SetState("upstream_backends", append([]backendpool.Backend(nil), route.Backends...))
	}
	if service, ok := route.Metadata["service"].(string); ok {
		execCtx.SetState("service_name", service)
	}

	// Store request metadata
	execCtx.SetState("request_method", r.Method)
	execCtx.SetState("request_path", r.URL.Path)
	execCtx.SetState("request_host", r.Host)

	// Set response headers
	w.Header().Set("X-Request-ID", requestID)

	// Execute pipeline
	if err := m.engine.Execute(execCtx, route.Pipeline); err != nil {
		m.logger.Error("Pipeline execution failed",
			err,
			logging.String("request_id", requestID),
			logging.String("route", route.ID),
		)

		return m.handleError(w, err, execCtx)
	}

	// Check if response was already written by upstream plugin
	if _, ok := execCtx.GetState("response_written"); !ok {
		// If upstream didn't write response, return success
		w.WriteHeader(http.StatusOK)
	}

	// Log execution stats
	stats := execCtx.GetStats()
	m.logger.Info("Request completed",
		logging.String("request_id", requestID),
		logging.Duration("total_duration", stats.TotalDuration),
		logging.Int("phases", stats.PhaseCount),
		logging.Int("plugins", stats.PluginCount),
		logging.String("slowest_phase", string(stats.SlowestPhase)),
	)

	return nil
}

// handleError handles pipeline execution errors
func (m *HTTPMiddleware) handleError(w http.ResponseWriter, err error, ctx *engine.ExecutionContext) error {
	// Check if it's a rate limit error
	if rateLimited, ok := ctx.GetState("rate_limited"); ok && rateLimited.(bool) {
		retryAfter, _ := ctx.GetState("rate_limit_retry_after")

		w.Header().Set("Content-Type", "application/json")
		if retryAfter != nil {
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", retryAfter.(float64)))
		}
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error":"rate_limit_exceeded","message":"Rate limit exceeded"}`))
		return nil
	}

	// Check if it's a circuit breaker error
	if circuitOpen, ok := ctx.GetState("circuit_open"); ok && circuitOpen.(bool) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"error":"circuit_open","message":"Service temporarily unavailable"}`))
		return nil
	}

	// Check if it's an auth error
	if _, ok := ctx.GetState("jwt_validated"); !ok {
		if strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "auth") {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized","message":"Authentication required"}`))
			return nil
		}
	}

	// Check if it's a policy error
	if strings.Contains(err.Error(), "policy") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"forbidden","message":"Access denied by policy"}`))
		return nil
	}

	// Default error response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	w.Write([]byte(fmt.Sprintf(`{"error":"gateway_error","message":"%s"}`, sanitizeErrorMessage(err.Error()))))

	return nil
}

// SetTrustedProxyCIDRs configures the proxy ranges allowed to supply X-Forwarded-For.
func (m *HTTPMiddleware) SetTrustedProxyCIDRs(cidrs []string) {
	m.trustedProxyCIDRs = append([]string(nil), cidrs...)
}

// trustedProxyCIDRs returns the active proxy trust configuration. It is read
// from the current snapshot so configuration reloads take effect immediately.
func (g *Gateway) trustedProxyCIDRs() []string {
	if g == nil {
		return nil
	}
	cfg := g.GetConfig()
	if cfg == nil {
		return nil
	}
	return append([]string(nil), cfg.Security.TrustedProxyCIDRs...)
}

// extractClientIP resolves the direct peer unless its address is in the
// configured trusted proxy ranges. Other forwarding headers are ignored.
func extractClientIP(r *http.Request, trustedProxyCIDRs []string) string {
	if r == nil {
		return ""
	}
	networks, err := clientip.ParseCIDRs(trustedProxyCIDRs)
	if err != nil {
		return clientip.DirectPeerIP(r.RemoteAddr)
	}
	return clientip.Resolve(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), networks)
}

