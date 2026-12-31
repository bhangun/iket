package upstream

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
)

// executeProxyAttempts buffers each attempt only up to a fixed limit so a
// retryable response is never committed before the retry decision.
func (p *UpstreamProxyPlugin) executeProxyAttempts(ctx *engine.ExecutionContext, w http.ResponseWriter, request *http.Request, upstream *url.URL) error {
	if ctx == nil || request == nil || w == nil || upstream == nil {
		return fmt.Errorf("proxy request requires execution context, request, response writer, and upstream")
	}

	p.mu.RLock()
	configuredRetries := p.maxRetries
	retryStatuses := make(map[int]bool, len(p.retryableStatuses))
	for status, enabled := range p.retryableStatuses {
		retryStatuses[status] = enabled
	}
	p.mu.RUnlock()
	retries, err := boundedRetryCount(configuredRetries)
	if err != nil {
		return err
	}
	if !retrySafeMethod(request.Method) {
		retries = 0
	}

	requestContext := request.Context()
	if ctx.Context != nil {
		// The execution context carries the plugin-level total request deadline.
		// Use it for upstream I/O so the engine timeout actually cancels transport work.
		requestContext = ctx.Context
	}
	baseRequest := request.Clone(requestContext)
	baseRequest.Header = request.Header.Clone()
	baseRequest.URL = cloneURL(request.URL)
	upgradeProtocol := baseRequest.Header.Get("Upgrade")
	p.prepareRequest(baseRequest, upstream)
	// prepareRequest removes hop-by-hop headers. Preserve the protocol token
	// so ReverseProxy can reconstruct Connection: Upgrade and run its upgrade
	// handshake path; the response writer must then support http.Hijacker.
	if upgradeProtocol != "" {
		// ReverseProxy detects protocol upgrades from both headers. Restoring
		// Upgrade alone is insufficient after hop-by-hop header sanitization:
		// without Connection: Upgrade the request is sent as ordinary HTTP.
		baseRequest.Header.Set("Connection", "Upgrade")
		baseRequest.Header.Set("Upgrade", upgradeProtocol)
	}

	proxy := p.createReverseProxy(upstream, ctx.RequestID, upgradeProtocol)
	maxAttempts := retries + 1
	if request.Body != nil && request.Body != http.NoBody && request.GetBody == nil {
		// Incoming server request bodies are normally one-shot. Never replay
		// them unless the HTTP server supplied an explicit replay function.
		maxAttempts = 1
	}

	var final *retryResponseWriter
	transportError := false
	for attempt := 0; attempt < maxAttempts; attempt++ {
		transportError = false
		if err := requestContext.Err(); err != nil {
			return err
		}
		attemptRequest, err := cloneAttemptRequest(baseRequest)
		if err != nil {
			return fmt.Errorf("prepare upstream retry request: %w", err)
		}
		if p.transportStats != nil {
			traceContext := httptrace.WithClientTrace(attemptRequest.Context(), p.transportStats.trace())
			attemptRequest = attemptRequest.WithContext(traceContext)
		}

		recorder := newRetryResponseWriter(w)
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) {
			transportError = true
			http.Error(rw, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		}
		proxy.ServeHTTP(recorder, attemptRequest)
		// A canceled client request must not turn the reverse proxy's synthetic
		// transport-error response into a committed 502. Cancellation is an
		// execution outcome, not an upstream response to retry or forward.
		if err := requestContext.Err(); err != nil {
			return err
		}
		final = recorder

		if recorder.overflow || !shouldRetryWithConfig(recorder.responseStatus(), attempt, configuredRetries, retryStatuses) || attempt+1 >= maxAttempts {
			break
		}
		if err := waitRetryBackoff(requestContext, attempt); err != nil {
			return err
		}
	}

	if final == nil {
		return fmt.Errorf("upstream proxy produced no response")
	}
	if err := final.commit(); err != nil {
		return fmt.Errorf("write upstream response: %w", err)
	}
	ctx.SetState("upstream_status", final.responseStatus())
	ctx.SetState("upstream_transport_error", transportError)
	if final.responseStatus() >= http.StatusInternalServerError {
		p.recordUpstreamFailure(ctx)
	} else {
		p.recordUpstreamSuccess(ctx)
	}
	// Transport errors are translated by ReverseProxy's ErrorHandler into a
	// gateway-owned 502 response. Once that response is committed successfully,
	// execution itself succeeded; the HTTP status and telemetry carry the failure.
	return nil
}

func cloneAttemptRequest(base *http.Request) (*http.Request, error) {
	attempt := base.Clone(base.Context())
	attempt.Header = base.Header.Clone()
	attempt.URL = cloneURL(base.URL)
	attempt.RequestURI = ""
	if base.Body != nil && base.GetBody != nil {
		body, err := base.GetBody()
		if err != nil {
			return nil, err
		}
		attempt.Body = body
	}
	return attempt, nil
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return nil
	}
	cloned := *source
	return &cloned
}

func waitRetryBackoff(ctx context.Context, attempt int) error {
	if attempt < 0 {
		return fmt.Errorf("retry attempt cannot be negative")
	}
	delay := time.Duration(1<<uint(attempt)) * 100 * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func shouldRetryWithConfig(statusCode, attempt, maxRetries int, retryableStatuses map[int]bool) bool {
	return attempt < maxRetries && retryableStatuses[statusCode]
}
