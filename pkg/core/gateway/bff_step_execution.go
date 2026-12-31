package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func (g *Gateway) executeBFFStep(ctx context.Context, r *http.Request, route config.RouterConfig, step config.BFFStepConfig, previous map[string]bffStepResult) (result bffStepResult) {
	start := time.Now()
	result = newBFFStepResult(step)
	defer func() {
		result = g.completeBFFStepResult(r, route, step, result, start)
	}()

	conditionsMatch, err := bffStepConditionsMatch(r, previous, step)
	if err != nil {
		result.err = err
		return result
	}
	if !conditionsMatch {
		result.skipped = true
		return result
	}

	rawURL, err := resolveBFFTemplateStringValue(r, previous, step.URL)
	if err != nil {
		result.err = err
		return result
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		result.err = err
		return result
	}
	if err := enforceAllowedUpstreamHost(r, parsedURL, route); err != nil {
		result.err = err
		return result
	}
	result.upstreamHost = parsedURL.Host
	result.upstreamPath = parsedURL.EscapedPath()
	query := parsedURL.Query()
	for key, value := range step.QueryParams {
		if strings.TrimSpace(key) == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, previous, value)
		if err != nil {
			result.err = err
			return result
		}
		query.Set(key, resolved)
	}
	parsedURL.RawQuery = query.Encode()
	cacheTTL := bffStepCacheTTL(step)
	staleIfError := bffStepStaleIfError(step)
	cacheKey := ""
	cacheable := cacheTTL > 0 && bffStepCacheAllowedForMethod(step, result.method)
	if cacheable {
		cacheKey, err = bffStepCacheKey(r, previous, route, step, parsedURL)
		if err != nil {
			result.err = err
			return result
		}
		if cached, ok := g.getBFFCacheEntry(cacheKey, time.Now()); ok {
			cached.name = result.name
			cached.method = result.method
			cached.upstreamHost = result.upstreamHost
			cached.upstreamPath = result.upstreamPath
			return cached
		}
	}

	fetch := func() bffStepResult {
		if cacheable {
			if cached, ok := g.getBFFCacheEntry(cacheKey, time.Now()); ok {
				cached.name = result.name
				cached.method = result.method
				cached.upstreamHost = result.upstreamHost
				cached.upstreamPath = result.upstreamPath
				return cached
			}
		}
		return g.fetchBFFStep(ctx, r, route, step, previous, result, parsedURL, cacheTTL, staleIfError, cacheKey, cacheable)
	}
	if cacheable {
		return g.coalesceBFFStep(cacheKey, fetch)
	}
	return fetch()
}

func newBFFStepResult(step config.BFFStepConfig) bffStepResult {
	return bffStepResult{name: step.Name, method: strings.ToUpper(step.EffectiveMethod()), header: make(http.Header)}
}

func (g *Gateway) syntheticBFFStepResult(r *http.Request, route config.RouterConfig, step config.BFFStepConfig, mutate func(bffStepResult) bffStepResult) bffStepResult {
	start := time.Now()
	result := newBFFStepResult(step)
	if mutate != nil {
		result = mutate(result)
	}
	return g.completeBFFStepResult(r, route, step, result, start)
}

func (g *Gateway) completeBFFStepResult(r *http.Request, route config.RouterConfig, step config.BFFStepConfig, result bffStepResult, start time.Time) bffStepResult {
	duration := time.Since(start)
	result.durationMillis = duration.Milliseconds()
	if result.statusCode > 0 {
		result.successful = bffStepStatusSuccessful(step, result.statusCode)
	}
	outcome := bffStepOutcome(result)
	if g.metrics != nil {
		g.metrics.RecordBFFStep(route.Path, step.Name, result.statusCode, step.IsRequired(), outcome, duration.Seconds())
	}
	g.logBFFStepResult(r, route, step, result, outcome, duration)
	return result
}

func bffStepConditionsMatch(r *http.Request, previous map[string]bffStepResult, step config.BFFStepConfig) (bool, error) {
	if strings.TrimSpace(step.When) != "" {
		matches, err := bffConditionExpressionMatches(r, previous, step.When)
		if err != nil {
			return false, err
		}
		if !matches {
			return false, nil
		}
	}
	for key, expected := range step.WhenHeaders {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, previous, expected)
		if err != nil {
			return false, err
		}
		if r.Header.Get(key) != resolved {
			return false, nil
		}
	}
	for key, expected := range step.WhenQueryParams {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, previous, expected)
		if err != nil {
			return false, err
		}
		if r.URL.Query().Get(key) != resolved {
			return false, nil
		}
	}
	return true, nil
}

func bffConditionExpressionMatches(r *http.Request, previous map[string]bffStepResult, raw string) (bool, error) {
	resolvedValue, err := resolveBFFTemplateStringValue(r, previous, raw)
	if err != nil {
		return false, err
	}
	resolved := strings.TrimSpace(resolvedValue)
	if resolved == "" {
		return false, nil
	}
	if left, right, ok := strings.Cut(resolved, "=="); ok {
		return strings.TrimSpace(left) == strings.TrimSpace(right), nil
	}
	if left, right, ok := strings.Cut(resolved, "!="); ok {
		return strings.TrimSpace(left) != strings.TrimSpace(right), nil
	}
	return bffConditionTruthy(resolved), nil
}

func bffConditionTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false", "f", "no", "n", "off", "null", "nil", "none", "empty":
		return false
	default:
		return true
	}
}

func (g *Gateway) fetchBFFStep(ctx context.Context, r *http.Request, route config.RouterConfig, step config.BFFStepConfig, previous map[string]bffStepResult, result bffStepResult, parsedURL *url.URL, cacheTTL time.Duration, staleIfError time.Duration, cacheKey string, cacheable bool) bffStepResult {
	stepCtx := ctx
	if timeout := bffTimeout(step.Timeout); timeout > 0 {
		var cancel context.CancelFunc
		stepCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	} else if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		stepCtx, cancel = context.WithTimeout(ctx, defaultBFFStepTimeout)
		defer cancel()
	}

	body, contentType, err := bffStepBody(r, previous, step)
	if err != nil {
		result.err = err
		return result
	}
	req, err := http.NewRequestWithContext(stepCtx, result.method, parsedURL.String(), bytes.NewReader(body))
	if err != nil {
		result.err = err
		return result
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
	}
	applyBFFUpstreamHeaders(r, req, route)
	for key, value := range step.Headers {
		if strings.TrimSpace(key) == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, previous, value)
		if err != nil {
			result.err = err
			return result
		}
		req.Header.Set(key, resolved)
	}

	resp, attempts, err := roundTripBFFStep(req, body, step)
	result.attempts = attempts
	if err != nil {
		result.err = err
		if stale, ok := g.bffStaleFallback(cacheKey, result, time.Now()); ok {
			return stale
		}
		if fallback, ok := buildBFFStepFallback(r, previous, step, result); ok {
			return fallback
		}
		return result
	}
	defer resp.Body.Close()
	result.statusCode = resp.StatusCode
	result.header = resp.Header.Clone()
	result.body, err = readBFFStepResponseBody(resp, route, step)
	if err != nil {
		result.err = err
		if stale, ok := g.bffStaleFallback(cacheKey, result, time.Now()); ok {
			return stale
		}
		if fallback, ok := buildBFFStepFallback(r, previous, step, result); ok {
			return fallback
		}
		return result
	}
	result.jsonBody, err = parseBFFStepJSONBody(result.body, step)
	if err != nil {
		result.err = err
		if stale, ok := g.bffStaleFallback(cacheKey, result, time.Now()); ok {
			return stale
		}
		if fallback, ok := buildBFFStepFallback(r, previous, step, result); ok {
			return fallback
		}
		return result
	}
	if cacheable && result.err == nil && bffStepCacheStatusAllowed(step, result.statusCode) {
		g.setBFFCacheEntry(cacheKey, cacheTTL, staleIfError, result, time.Now())
	}
	if cacheable && staleIfError > 0 && !bffStepStatusSuccessful(step, result.statusCode) {
		if stale, ok := g.bffStaleFallback(cacheKey, result, time.Now()); ok {
			return stale
		}
	}
	if !bffStepStatusSuccessful(step, result.statusCode) {
		if fallback, ok := buildBFFStepFallback(r, previous, step, result); ok {
			return fallback
		}
	}
	return result
}

func parseBFFStepJSONBody(body []byte, step config.BFFStepConfig) (interface{}, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if step.RequireJSON || len(step.RequiredJSONPaths) > 0 {
			return nil, fmt.Errorf("BFF step response body must contain valid JSON")
		}
		return nil, nil
	}
	var parsed interface{}
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		if step.RequireJSON || len(step.RequiredJSONPaths) > 0 {
			return nil, fmt.Errorf("BFF step response body must contain valid JSON: %w", err)
		}
		return nil, nil
	}
	for _, path := range step.RequiredJSONPaths {
		if _, ok := bffJSONPathValue(parsed, path); !ok {
			return nil, fmt.Errorf("BFF step response body is missing required JSON path %q", path)
		}
	}
	return parsed, nil
}

func readBFFStepResponseBody(resp *http.Response, route config.RouterConfig, step config.BFFStepConfig) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	limit := bffStepMaxResponseBodyBytes(route, step)
	if limit <= 0 {
		return io.ReadAll(resp.Body)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("BFF step response body exceeds configured limit of %d bytes", limit)
	}
	readLimit := limit + 1
	if readLimit <= 0 {
		readLimit = limit
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("BFF step response body exceeds configured limit of %d bytes", limit)
	}
	return body, nil
}

func bffStepMaxResponseBodyBytes(route config.RouterConfig, step config.BFFStepConfig) int64 {
	if step.MaxResponseBodyBytes > 0 {
		return step.MaxResponseBodyBytes
	}
	if route.BFF != nil && route.BFF.MaxStepResponseBodyBytes > 0 {
		return route.BFF.MaxStepResponseBodyBytes
	}
	return 0
}

func buildBFFStepFallback(r *http.Request, previous map[string]bffStepResult, step config.BFFStepConfig, failed bffStepResult) (bffStepResult, bool) {
	if step.Fallback == nil {
		return bffStepResult{}, false
	}
	fallback := failed
	fallback.err = nil
	fallback.fallback = true
	fallback.cacheHit = false
	fallback.cacheStale = false
	fallback.coalesced = false
	fallback.statusCode = step.Fallback.Status
	if fallback.statusCode == 0 {
		fallback.statusCode = http.StatusOK
	}
	fallback.header = make(http.Header)
	for key, value := range step.Fallback.Headers {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, previous, value)
		if err != nil {
			return bffStepResult{}, false
		}
		fallback.header.Set(key, resolved)
	}

	body, parsed, contentType, err := bffFallbackBody(r, previous, step.Fallback.Body)
	if err != nil {
		return bffStepResult{}, false
	}
	fallback.body = body
	fallback.jsonBody = parsed
	if contentType != "" && fallback.header.Get("Content-Type") == "" {
		fallback.header.Set("Content-Type", contentType)
	}
	return fallback, true
}

func bffFallbackBody(r *http.Request, previous map[string]bffStepResult, raw string) ([]byte, interface{}, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil, "", nil
	}
	contentType := "application/json"
	if strings.HasPrefix(trimmed, "json:") {
		resolvedValue, err := resolveBFFTemplateStringValue(r, previous, raw)
		if err != nil {
			return nil, nil, "", err
		}
		resolved := strings.TrimSpace(strings.TrimPrefix(resolvedValue, "json:"))
		var parsed interface{}
		if err := json.Unmarshal([]byte(resolved), &parsed); err == nil {
			return []byte(resolved), parsed, contentType, nil
		}
		return []byte(resolved), nil, contentType, nil
	}
	resolved, err := resolveBFFTemplateStringValue(r, previous, raw)
	if err != nil {
		return nil, nil, "", err
	}
	var parsed interface{}
	if err := json.Unmarshal([]byte(resolved), &parsed); err == nil {
		return []byte(resolved), parsed, contentType, nil
	}
	return []byte(resolved), nil, "", nil
}

func (g *Gateway) bffStaleFallback(cacheKey string, failed bffStepResult, now time.Time) (bffStepResult, bool) {
	stale, ok := g.getBFFStaleCacheEntry(cacheKey, now)
	if !ok {
		return bffStepResult{}, false
	}
	stale.name = failed.name
	stale.method = failed.method
	stale.upstreamHost = failed.upstreamHost
	stale.upstreamPath = failed.upstreamPath
	stale.attempts = failed.attempts
	return stale, true
}

func roundTripBFFStep(req *http.Request, body []byte, step config.BFFStepConfig) (*http.Response, int, error) {
	base := cloneDefaultTransport()
	attempts := bffStepRetryAttempts(step)
	retryStatuses := bffStepRetryStatusSet(step)
	backoff := bffStepRetryBackoff(step)
	jitter := bffStepRetryJitter(step)

	var lastResp *http.Response
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		attemptReq := req.Clone(req.Context())
		if len(body) > 0 {
			attemptReq.Body = io.NopCloser(bytes.NewReader(body))
			attemptReq.ContentLength = int64(len(body))
			attemptReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(body)), nil
			}
		}

		resp, roundTripErr := base.RoundTrip(attemptReq)
		if roundTripErr == nil && !retryStatuses[resp.StatusCode] {
			return resp, attempt + 1, nil
		}
		if !bffStepRetryAllowedForMethod(step, req.Method) {
			if resp != nil {
				return resp, attempt + 1, nil
			}
			return nil, attempt + 1, roundTripErr
		}
		if roundTripErr == nil {
			lastResp = resp
		} else {
			lastErr = roundTripErr
		}
		if attempt == attempts-1 {
			break
		}
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		delay := backoff + retryJitterOffset(jitter)
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-req.Context().Done():
				timer.Stop()
				if lastErr != nil {
					return nil, attempt + 1, lastErr
				}
				if lastResp != nil {
					return lastResp, attempt + 1, nil
				}
				return nil, attempt + 1, req.Context().Err()
			case <-timer.C:
			}
		}
	}

	if lastResp != nil {
		return lastResp, attempts, nil
	}
	return nil, attempts, lastErr
}

func bffStepRetryAttempts(step config.BFFStepConfig) int {
	if step.RetryCount <= 0 {
		return 1
	}
	return step.RetryCount + 1
}

func bffStepRetryBackoff(step config.BFFStepConfig) time.Duration {
	if strings.TrimSpace(step.RetryBackoff) == "" {
		return 0
	}
	backoff, err := time.ParseDuration(strings.TrimSpace(step.RetryBackoff))
	if err != nil || backoff < 0 {
		return 0
	}
	return backoff
}

func bffStepRetryJitter(step config.BFFStepConfig) time.Duration {
	if strings.TrimSpace(step.RetryJitter) == "" {
		return 0
	}
	jitter, err := time.ParseDuration(strings.TrimSpace(step.RetryJitter))
	if err != nil || jitter < 0 {
		return 0
	}
	return jitter
}

func bffStepRetryStatusSet(step config.BFFStepConfig) map[int]bool {
	if len(step.RetryStatuses) == 0 {
		return map[int]bool{
			http.StatusBadGateway:         true,
			http.StatusServiceUnavailable: true,
			http.StatusGatewayTimeout:     true,
			http.StatusTooManyRequests:    true,
		}
	}
	statuses := make(map[int]bool, len(step.RetryStatuses))
	for _, statusCode := range step.RetryStatuses {
		statuses[statusCode] = true
	}
	return statuses
}

func bffStepRetryAllowedForMethod(step config.BFFStepConfig, method string) bool {
	if step.RetryUnsafe {
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func bffStepStatusSuccessful(step config.BFFStepConfig, statusCode int) bool {
	if statusCode <= 0 {
		return false
	}
	if len(step.SuccessStatuses) == 0 {
		return statusCode >= http.StatusOK && statusCode < http.StatusBadRequest
	}
	for _, candidate := range step.SuccessStatuses {
		if candidate == statusCode {
			return true
		}
	}
	return false
}

func bffStepOutcome(result bffStepResult) string {
	if result.skipped {
		return "skipped"
	}
	if result.cacheStale {
		return "cache_stale"
	}
	if result.cacheHit {
		return "cache_hit"
	}
	if result.fallback {
		return "fallback"
	}
	if result.err != nil {
		return "error"
	}
	if result.statusCode > 0 && !result.successful {
		return "failure"
	}
	if result.coalesced {
		return "coalesced"
	}
	if result.statusCode > 0 {
		return "success"
	}
	return "unknown"
}

func (g *Gateway) logBFFStepResult(r *http.Request, route config.RouterConfig, step config.BFFStepConfig, result bffStepResult, outcome string, duration time.Duration) {
	if result.err != nil {
		g.logger.Warn("BFF upstream step failed",
			logging.String("route_path", route.Path),
			logging.String("service_name", route.ServiceName),
			logging.String("step", step.Name),
			logging.String("method", result.method),
			logging.String("upstream_host", result.upstreamHost),
			logging.String("upstream_path", result.upstreamPath),
			logging.Bool("required", step.IsRequired()),
			logging.String("outcome", outcome),
			logging.Int("attempts", result.attempts),
			logging.Bool("cache_hit", result.cacheHit),
			logging.Bool("cache_stale", result.cacheStale),
			logging.Bool("coalesced", result.coalesced),
			logging.Bool("fallback", result.fallback),
			logging.Bool("skipped", result.skipped),
			logging.Bool("successful", result.successful),
			logging.Int("status_code", result.statusCode),
			logging.Int64("duration_ms", duration.Milliseconds()),
			logging.String("request_id", GetRequestID(r)),
			logging.Error(result.err),
		)
		return
	}
	if result.statusCode > 0 && !result.successful {
		g.logger.Warn("BFF upstream step returned failure status",
			logging.String("route_path", route.Path),
			logging.String("service_name", route.ServiceName),
			logging.String("step", step.Name),
			logging.String("method", result.method),
			logging.String("upstream_host", result.upstreamHost),
			logging.String("upstream_path", result.upstreamPath),
			logging.Bool("required", step.IsRequired()),
			logging.String("outcome", outcome),
			logging.Int("attempts", result.attempts),
			logging.Bool("cache_hit", result.cacheHit),
			logging.Bool("cache_stale", result.cacheStale),
			logging.Bool("coalesced", result.coalesced),
			logging.Bool("fallback", result.fallback),
			logging.Bool("skipped", result.skipped),
			logging.Bool("successful", result.successful),
			logging.Int("status_code", result.statusCode),
			logging.Int64("duration_ms", duration.Milliseconds()),
			logging.String("request_id", GetRequestID(r)),
		)
		return
	}
	g.logger.Info("BFF upstream step completed",
		logging.String("route_path", route.Path),
		logging.String("service_name", route.ServiceName),
		logging.String("step", step.Name),
		logging.String("method", result.method),
		logging.String("upstream_host", result.upstreamHost),
		logging.String("upstream_path", result.upstreamPath),
		logging.Bool("required", step.IsRequired()),
		logging.String("outcome", outcome),
		logging.Int("attempts", result.attempts),
		logging.Bool("cache_hit", result.cacheHit),
		logging.Bool("cache_stale", result.cacheStale),
		logging.Bool("coalesced", result.coalesced),
		logging.Bool("fallback", result.fallback),
		logging.Bool("skipped", result.skipped),
		logging.Bool("successful", result.successful),
		logging.Int("status_code", result.statusCode),
		logging.Int64("duration_ms", duration.Milliseconds()),
		logging.String("request_id", GetRequestID(r)),
	)
}
