package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func (g *Gateway) handleBFFRoute(w http.ResponseWriter, r *http.Request, route config.RouterConfig) {
	if route.BFF == nil || !route.BFF.IsEnabled() {
		http.NotFound(w, r)
		return
	}
	if err := enforceRouteProtocol(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusBadRequest, "protocol", err.Error())
		return
	}
	if err := enforceRequiredRequestHeaders(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusBadRequest, "required_header", err.Error())
		return
	}
	applyQueryTransforms(r, route)
	if err := enforceRequestBodyLimit(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusRequestEntityTooLarge, "request_body_size", err.Error())
		return
	}
	if err := enforceAllowedModels(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusForbidden, "model_allowlist", err.Error())
		return
	}
	if err := enforceAllowedTools(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusForbidden, "tool_allowlist", err.Error())
		return
	}
	if err := enforceTokenBudgets(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusForbidden, "token_budget", err.Error())
		return
	}
	if err := enforceConversationBudgets(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusForbidden, "conversation_budget", err.Error())
		return
	}
	if err := enforceRequestBodyPatterns(r, route); err != nil {
		writePolicyError(g, route, w, http.StatusForbidden, "request_content_policy", err.Error())
		return
	}

	ctx := r.Context()
	if timeout := bffTimeout(route.BFF.Timeout); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	bffRequest := withBFFRequestBodyCache(r.WithContext(ctx))
	if err := validateBFFRequestJSON(bffRequest, route); err != nil {
		writeBFFError(w, bffRequest, route, http.StatusBadRequest, "BFF request validation failed", err.Error())
		return
	}

	results := g.executeBFFSteps(ctx, bffRequest, route)
	for _, step := range route.BFF.Steps {
		result := results[step.Name]
		if result.err != nil && step.IsRequired() && !route.BFF.AllowPartialResponse {
			g.logger.Warn("BFF required upstream failed",
				logging.String("route_path", route.Path),
				logging.String("step", step.Name),
				logging.Error(result.err),
			)
			writeBFFError(w, r, route, http.StatusBadGateway, "BFF upstream failed", result.err.Error())
			return
		}
		if result.statusCode > 0 && !result.successful && step.IsRequired() && !route.BFF.AllowPartialResponse {
			message := bffStepErrorMessage(step.Name, result)
			writeBFFError(w, r, route, http.StatusBadGateway, "BFF upstream failed", message)
			return
		}
	}

	payload, err := buildBFFResponsePayload(bffRequest, route, results)
	if err != nil {
		g.logger.Warn("Failed to build BFF response", logging.String("route_path", route.Path), logging.Error(err))
		writeBFFError(w, bffRequest, route, http.StatusInternalServerError, "BFF response mapping failed", err.Error())
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		writeBFFError(w, bffRequest, route, http.StatusInternalServerError, "BFF response encoding failed", err.Error())
		return
	}
	statusCode, err := bffResponseStatus(bffRequest, route, results)
	if err != nil {
		g.logger.Warn("Failed to resolve BFF response status", logging.String("route_path", route.Path), logging.Error(err))
		writeBFFError(w, bffRequest, route, http.StatusInternalServerError, "BFF response status mapping failed", err.Error())
		return
	}
	if err := applyBFFResponseHeaders(w, bffRequest, route, results); err != nil {
		g.logger.Warn("Failed to resolve BFF response headers", logging.String("route_path", route.Path), logging.Error(err))
		writeBFFError(w, bffRequest, route, http.StatusInternalServerError, "BFF response header mapping failed", err.Error())
		return
	}
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
}

func (g *Gateway) executeBFFSteps(ctx context.Context, r *http.Request, route config.RouterConfig) map[string]bffStepResult {
	results := make(map[string]bffStepResult, len(route.BFF.Steps))
	if strings.EqualFold(strings.TrimSpace(route.BFF.Mode), "sequential") {
		for _, step := range route.BFF.Steps {
			result := g.executeBFFStep(ctx, r, route, step, results)
			results[step.Name] = result
			if result.err != nil && step.IsRequired() && !route.BFF.AllowPartialResponse {
				break
			}
		}
		return results
	}
	if bffStepsHaveDependencies(route.BFF.Steps) {
		return g.executeBFFStepsWithDependencies(ctx, r, route)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, step := range route.BFF.Steps {
		step := step
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := g.executeBFFStep(ctx, r, route, step, nil)
			mu.Lock()
			results[step.Name] = result
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results
}
