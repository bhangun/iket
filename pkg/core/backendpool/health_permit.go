package backendpool

import (
	"fmt"
	"strings"
	"sync"
)

// HealthPermit ties one request outcome to the exact circuit generation that
// admitted it. Complete each permit exactly once with Success, Failure, or Release.
type HealthPermit struct {
	registry   *HealthRegistry
	backendID  string
	generation uint64
	halfOpen   bool
	policy     HealthPolicy
	once       sync.Once
	state      HealthState
	err        error
}

// AcquirePermit admits a request and returns an outcome token. A nil permit
// means the circuit is open or its half-open concurrency limit is exhausted.
// This ID-only form is rejected after managed reconciliation; use
// AcquirePermitForBackend for compiled route requests.
func (r *HealthRegistry) AcquirePermit(backendID string, policy HealthPolicy) (*HealthPermit, HealthState, error) {
	return r.acquirePermit(backendID, "", policy, false)
}

// AcquirePermitForBackend admits only the exact backend definition supplied by
// the compiled route. It prevents stale route snapshots from using a retired
// or endpoint-rotated backend after configuration reconciliation.
func (r *HealthRegistry) AcquirePermitForBackend(backend Backend, policy HealthPolicy) (*HealthPermit, HealthState, error) {
	return r.acquirePermit(backend.ID, backend.Endpoint, policy, true)
}

func (r *HealthRegistry) acquirePermit(backendID, endpoint string, policy HealthPolicy, requireEndpoint bool) (*HealthPermit, HealthState, error) {
	id, normalized, err := normalizeHealthInput(backendID, policy)
	if err != nil {
		return nil, HealthState{}, err
	}
	endpoint = strings.TrimSpace(endpoint)
	if requireEndpoint {
		normalizedID, normalizedEndpoint, err := normalizeBackendDefinition(Backend{ID: id, Endpoint: endpoint})
		if err != nil {
			return nil, HealthState{}, err
		}
		id = normalizedID
		endpoint = normalizedEndpoint
	}
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.managed {
		if !requireEndpoint {
			return nil, HealthState{}, ErrBackendDefinitionRequired
		}
		desiredEndpoint, exists := r.desired[id]
		if !exists {
			return nil, HealthState{}, fmt.Errorf("%w: %s", ErrBackendNotRegistered, id)
		}
		if desiredEndpoint != endpoint {
			return nil, HealthState{}, fmt.Errorf("%w: %s", ErrBackendDefinitionMismatch, id)
		}
	}
	entry := r.ensureEntryLocked(id, endpoint)
	if requireEndpoint && entry.endpoint != "" && entry.endpoint != endpoint {
		if r.managed {
			return nil, HealthState{}, fmt.Errorf("%w: %s", ErrBackendDefinitionMismatch, id)
		}
		entry = healthEntry{generation: r.nextGenerationLocked(), endpoint: endpoint}
		r.states[id] = entry
	}
	circuit := circuitFor(entry, now)
	if circuit == "open" {
		return nil, snapshotHealth(id, entry, now), nil
	}
	halfOpen := circuit == "half_open"
	if halfOpen {
		if entry.inFlight >= normalized.HalfOpenMaxRequests {
			return nil, snapshotHealth(id, entry, now), nil
		}
		entry.inFlight++
		r.states[id] = entry
	}
	permit := &HealthPermit{
		registry:   r,
		backendID:  id,
		generation: entry.generation,
		halfOpen:   halfOpen,
		policy:     normalized,
	}
	return permit, snapshotHealth(id, entry, now), nil
}

// Success records a successful outcome. A stale result from an older circuit
// generation is ignored and cannot close a circuit opened by a newer failure.
func (p *HealthPermit) Success() (HealthState, error) {
	return p.finish(permitSuccess)
}

// Failure records a failed outcome. A half-open failure immediately reopens
// the circuit; closed circuits open after FailureThreshold failures.
func (p *HealthPermit) Failure() (HealthState, error) {
	return p.finish(permitFailure)
}

// Release returns a half-open slot without counting success or failure. Use it
// when the request is cancelled before an upstream outcome can be established.
func (p *HealthPermit) Release() (HealthState, error) {
	return p.finish(permitRelease)
}

type permitOutcome uint8

const (
	permitSuccess permitOutcome = iota
	permitFailure
	permitRelease
)

func (p *HealthPermit) finish(outcome permitOutcome) (HealthState, error) {
	if p == nil || p.registry == nil {
		return HealthState{}, ErrInvalidHealthPolicy
	}
	p.once.Do(func() {
		r := p.registry
		now := r.clock.Now()
		r.mu.Lock()
		defer r.mu.Unlock()

		entry, exists := r.states[p.backendID]
		if !exists || entry.generation != p.generation {
			p.state = snapshotHealth(p.backendID, entry, now)
			return
		}
		if circuitFor(entry, now) == "open" || (p.halfOpen && circuitFor(entry, now) != "half_open") {
			p.state = snapshotHealth(p.backendID, entry, now)
			return
		}
		if p.halfOpen && entry.inFlight > 0 {
			entry.inFlight--
		}
		switch outcome {
		case permitSuccess:
			entry.failures = 0
			if p.halfOpen {
				entry.successes++
				if entry.successes >= p.policy.RecoverySuccessThreshold {
					generation, endpoint := entry.generation, entry.endpoint
					entry = healthEntry{generation: generation, endpoint: endpoint}
				}
			} else {
				entry.successes = 0
			}
		case permitFailure:
			entry.failures++
			entry.successes = 0
			if p.halfOpen || entry.failures >= p.policy.FailureThreshold {
				entry.openUntil = now.Add(p.policy.Cooldown)
				entry.generation = r.nextGenerationLocked()
				entry.inFlight = 0
			}
		case permitRelease:
			// The half-open slot was released above; no health signal is recorded.
		}
		r.states[p.backendID] = entry
		p.state = snapshotHealth(p.backendID, entry, now)
	})
	return p.state, p.err
}
