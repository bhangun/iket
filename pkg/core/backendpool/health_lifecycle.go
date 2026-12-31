package backendpool

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const MaxTrackedBackendHealthStates = 4096

var (
	ErrBackendNotRegistered      = errors.New("backend is not in the active configuration")
	ErrBackendDefinitionMismatch = errors.New("backend definition does not match the active configuration")
	ErrBackendDefinitionRequired = errors.New("endpoint-aware backend definition is required after reconciliation")
)

func normalizeBackendDefinition(backend Backend) (string, string, error) {
	id := strings.TrimSpace(backend.ID)
	endpoint := strings.TrimSpace(backend.Endpoint)
	if id == "" || endpoint == "" {
		return "", "", fmt.Errorf("%w: backend ID and endpoint are required", ErrInvalidBackend)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed == nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", "", fmt.Errorf("%w: backend %q has an invalid HTTP endpoint", ErrInvalidBackend, id)
	}
	return id, endpoint, nil
}

func normalizedBackendSet(backends []Backend) (map[string]string, error) {
	capacity := len(backends)
	if capacity > MaxTrackedBackendHealthStates {
		capacity = MaxTrackedBackendHealthStates
	}
	desired := make(map[string]string, capacity)
	for _, backend := range backends {
		id, endpoint, err := normalizeBackendDefinition(backend)
		if err != nil {
			return nil, err
		}
		if existing, ok := desired[id]; ok && existing != endpoint {
			return nil, fmt.Errorf("%w: conflicting endpoints for backend %q", ErrInvalidBackend, id)
		}
		desired[id] = endpoint
		if len(desired) > MaxTrackedBackendHealthStates {
			return nil, fmt.Errorf("backend health registry exceeds its limit of %d unique backends", MaxTrackedBackendHealthStates)
		}
	}
	return desired, nil
}

// ValidateReconcile checks a complete compiled backend set without changing
// registry state. Call before reconciling other health subsystems.
func (r *HealthRegistry) ValidateReconcile(backends []Backend) error {
	if r == nil {
		return fmt.Errorf("backend health registry is not initialized")
	}
	_, err := normalizedBackendSet(backends)
	return err
}

// Reconcile replaces the complete circuit registry membership set. State is
// preserved only for IDs whose endpoint definition is unchanged. Removed and
// rotated entries are retired; registry-wide generations fence late permits
// even if a retired ID is subsequently re-added.
func (r *HealthRegistry) Reconcile(backends []Backend) error {
	if r == nil {
		return fmt.Errorf("backend health registry is not initialized")
	}
	desired, err := normalizedBackendSet(backends)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for id := range r.states {
		if _, keep := desired[id]; !keep {
			delete(r.states, id)
		}
	}
	for id, endpoint := range desired {
		entry, exists := r.states[id]
		if !exists {
			r.states[id] = healthEntry{generation: r.nextGenerationLocked(), endpoint: endpoint}
			continue
		}
		if entry.endpoint != "" && entry.endpoint != endpoint {
			r.states[id] = healthEntry{generation: r.nextGenerationLocked(), endpoint: endpoint}
			continue
		}
		if entry.endpoint == "" {
			// Bind the endpoint while preserving the stable-ID circuit state.
			// Advance the generation to fence permits issued before that binding.
			entry.generation = r.nextGenerationLocked()
			entry.endpoint = endpoint
			entry.inFlight = 0
		}
		if entry.generation == 0 {
			entry.generation = r.nextGenerationLocked()
		}
		r.states[id] = entry
	}
	r.desired = desired
	r.managed = true
	return nil
}
