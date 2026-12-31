package compiler

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/provider"
)

// compileBackends converts route configuration into immutable runtime-neutral
// descriptors. Multi-backend routes require explicit IDs and endpoints so
// health state and selection state never depend on endpoint strings or order.
func compileBackends(service provider.Service, route config.RouterConfig, routeID string) ([]backendpool.Backend, error) {
	if len(route.Backends) == 0 {
		return nil, nil
	}
	if len(route.Backends) > backendpool.MaxBackendCandidates {
		return nil, fmt.Errorf("route %q has %d backends; maximum is %d", routeID, len(route.Backends), backendpool.MaxBackendCandidates)
	}

	compiled := make([]backendpool.Backend, 0, len(route.Backends))
	seen := make(map[string]struct{}, len(route.Backends))
	for i, configured := range route.Backends {
		id := strings.TrimSpace(configured.ID)
		endpoint := strings.TrimSpace(configured.Host)
		if endpoint == "" && len(route.Backends) == 1 {
			endpoint = strings.TrimSpace(service.Host)
		}
		if id == "" && len(route.Backends) == 1 {
			id = fmt.Sprintf("%s:backend:%d", routeID, i)
		}
		if id == "" {
			return nil, fmt.Errorf("route %q backend %d requires an explicit stable ID", routeID, i)
		}
		if endpoint == "" {
			return nil, fmt.Errorf("route %q backend %q requires a host endpoint", routeID, id)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("route %q has duplicate backend ID %q", routeID, id)
		}
		seen[id] = struct{}{}
		weight := configured.Weight
		if weight < 0 {
			return nil, fmt.Errorf("route %q backend %q weight must not be negative", routeID, id)
		}
		if weight == 0 {
			weight = 1
		}
		policy, err := compileBackendHealthPolicy(configured)
		if err != nil {
			return nil, fmt.Errorf("route %q backend %q health policy: %w", routeID, id, err)
		}
		healthCheck, err := compileBackendHealthCheck(configured)
		if err != nil {
			return nil, fmt.Errorf("route %q backend %q health check: %w", routeID, id, err)
		}
		compiled = append(compiled, backendpool.Backend{
			ID: id, Endpoint: endpoint, Weight: weight,
			HealthPolicy: policy, HealthCheck: healthCheck,
		})
	}
	return compiled, nil
}


// compileBackendHealthPolicy converts explicitly configured per-backend circuit
// settings into optional overrides. Zero values inherit plugin-level defaults.
func compileBackendHealthPolicy(configured config.Backend) (*backendpool.HealthPolicyOverride, error) {
	override := &backendpool.HealthPolicyOverride{}
	hasOverride := false
	if configured.FailureThreshold < 0 || configured.HalfOpenMaxRequests < 0 || configured.RecoverySuccessThreshold < 0 {
		return nil, fmt.Errorf("health policy integer values must not be negative")
	}
	if configured.FailureThreshold > 0 {
		value := configured.FailureThreshold
		override.FailureThreshold = &value
		hasOverride = true
	}
	if configured.HalfOpenMaxRequests > 0 {
		value := configured.HalfOpenMaxRequests
		override.HalfOpenMaxRequests = &value
		hasOverride = true
	}
	if configured.RecoverySuccessThreshold > 0 {
		value := configured.RecoverySuccessThreshold
		override.RecoverySuccessThreshold = &value
		hasOverride = true
	}
	if strings.TrimSpace(configured.Cooldown) != "" {
		value, err := time.ParseDuration(configured.Cooldown)
		if err != nil || value <= 0 {
			return nil, fmt.Errorf("cooldown must be a positive duration")
		}
		override.Cooldown = &value
		hasOverride = true
	}
	if !hasOverride {
		return nil, nil
	}
	return override, nil
}


// compileBackendHealthCheck validates and compiles an optional active HTTP probe.
// A path enables probing; omitted interval and timeout use conservative defaults.
func compileBackendHealthCheck(configured config.Backend) (*backendpool.HealthCheckConfig, error) {
	path := strings.TrimSpace(configured.HealthCheckPath)
	intervalText := strings.TrimSpace(configured.HealthInterval)
	timeoutText := strings.TrimSpace(configured.HealthTimeout)
	if path == "" {
		if intervalText != "" || timeoutText != "" {
			return nil, fmt.Errorf("healthCheckPath is required when healthInterval or healthTimeout is configured")
		}
		return nil, nil
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return nil, fmt.Errorf("healthCheckPath must be an absolute path on the backend origin")
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed == nil || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("healthCheckPath must be a path without scheme, host, query, or fragment")
	}
	interval := 10 * time.Second
	if intervalText != "" {
		interval, err = time.ParseDuration(intervalText)
		if err != nil || interval < time.Second {
			return nil, fmt.Errorf("healthInterval must be at least 1s")
		}
	}
	timeout := 2 * time.Second
	if timeoutText != "" {
		timeout, err = time.ParseDuration(timeoutText)
		if err != nil || timeout <= 0 {
			return nil, fmt.Errorf("healthTimeout must be a positive duration")
		}
	}
	if timeout >= interval {
		return nil, fmt.Errorf("healthTimeout must be shorter than healthInterval")
	}
	return &backendpool.HealthCheckConfig{Path: path, Interval: interval, Timeout: timeout}, nil
}
