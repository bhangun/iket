package backendpool

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var ErrInvalidHealthPolicy = errors.New("invalid backend health policy")

// Clock supplies time to the registry. Tests can inject a deterministic clock.
type Clock interface {
	Now() time.Time
}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// HealthPolicy controls failure detection and recovery for one backend.
type HealthPolicy struct {
	FailureThreshold         int
	Cooldown                 time.Duration
	HalfOpenMaxRequests      int
	RecoverySuccessThreshold int
}

// HealthState is the externally observable circuit state for one backend.
type HealthState struct {
	BackendID            string
	Circuit              string
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	HalfOpenInFlight     int
	OpenUntil            time.Time
}

// HealthRegistry owns independent circuit state keyed by stable backend ID.
// Reconciliation is optional until a runtime publishes its first complete set.
type HealthRegistry struct {
	mu             sync.Mutex
	clock          Clock
	states         map[string]healthEntry
	desired        map[string]string
	managed        bool
	nextGeneration uint64
}

type healthEntry struct {
	failures   int
	successes  int
	inFlight   int
	openUntil  time.Time
	generation uint64
	endpoint   string
}

func NewHealthRegistry(clock Clock) *HealthRegistry {
	if clock == nil {
		clock = wallClock{}
	}
	return &HealthRegistry{
		clock:   clock,
		states:  make(map[string]healthEntry),
		desired: make(map[string]string),
	}
}

func (r *HealthRegistry) nextGenerationLocked() uint64 {
	r.nextGeneration++
	return r.nextGeneration
}

func (r *HealthRegistry) ensureEntryLocked(id, endpoint string) healthEntry {
	entry, exists := r.states[id]
	if !exists {
		entry = healthEntry{generation: r.nextGenerationLocked(), endpoint: endpoint}
	} else if entry.generation == 0 {
		entry.generation = r.nextGenerationLocked()
	}
	if exists && endpoint != "" && entry.endpoint == "" {
		// The prior ID-only state cannot be proven to describe this endpoint.
		// Reset it and fence any permit issued before the definition was bound.
		entry = healthEntry{generation: r.nextGenerationLocked(), endpoint: endpoint}
	}
	r.states[id] = entry
	return entry
}

// Deprecated: use AcquirePermit so each request outcome is tied to its admission.
// Acquire reports whether a request/probe may use backendID. During half-open,
// no more than HalfOpenMaxRequests concurrent probes are admitted.
func (r *HealthRegistry) Acquire(backendID string, policy HealthPolicy) (bool, HealthState, error) {
	id, normalized, err := normalizeHealthInput(backendID, policy)
	if err != nil {
		return false, HealthState{}, err
	}
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.managed {
		if _, ok := r.desired[id]; !ok {
			return false, HealthState{}, fmt.Errorf("%w: %s", ErrBackendNotRegistered, id)
		}
	}
	entry := r.ensureEntryLocked(id, "")
	circuit := circuitFor(entry, now)
	if circuit == "open" {
		return false, snapshotHealth(id, entry, now), nil
	}
	if circuit == "half_open" {
		if entry.inFlight >= normalized.HalfOpenMaxRequests {
			return false, snapshotHealth(id, entry, now), nil
		}
		entry.inFlight++
		r.states[id] = entry
	}
	return true, snapshotHealth(id, entry, now), nil
}

// Deprecated: use AcquirePermit and complete its permit with Failure.
// RecordFailure records a failed request or health probe. Any half-open failure
// immediately reopens the circuit; closed circuits open at FailureThreshold.
func (r *HealthRegistry) RecordFailure(backendID string, policy HealthPolicy) (HealthState, error) {
	id, normalized, err := normalizeHealthInput(backendID, policy)
	if err != nil {
		return HealthState{}, err
	}
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.managed {
		if _, ok := r.desired[id]; !ok {
			return HealthState{}, fmt.Errorf("%w: %s", ErrBackendNotRegistered, id)
		}
	}
	entry := r.ensureEntryLocked(id, "")
	if circuitFor(entry, now) == "open" {
		return snapshotHealth(id, entry, now), nil
	}
	wasHalfOpen := circuitFor(entry, now) == "half_open"
	if entry.inFlight > 0 {
		entry.inFlight--
	}
	entry.failures++
	entry.successes = 0
	if wasHalfOpen || entry.failures >= normalized.FailureThreshold {
		entry.openUntil = now.Add(normalized.Cooldown)
		entry.generation = r.nextGenerationLocked()
		entry.inFlight = 0
	}
	r.states[id] = entry
	return snapshotHealth(id, entry, now), nil
}

// Deprecated: use AcquirePermit and complete its permit with Success.
// RecordSuccess records a successful request or health probe. A half-open
// circuit closes only after RecoverySuccessThreshold consecutive successes.
func (r *HealthRegistry) RecordSuccess(backendID string, policy HealthPolicy) (HealthState, error) {
	id, normalized, err := normalizeHealthInput(backendID, policy)
	if err != nil {
		return HealthState{}, err
	}
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.managed {
		if _, ok := r.desired[id]; !ok {
			return HealthState{}, fmt.Errorf("%w: %s", ErrBackendNotRegistered, id)
		}
	}
	entry := r.ensureEntryLocked(id, "")
	if circuitFor(entry, now) == "open" {
		return snapshotHealth(id, entry, now), nil
	}
	wasHalfOpen := circuitFor(entry, now) == "half_open"
	if wasHalfOpen && entry.inFlight > 0 {
		entry.inFlight--
	}
	entry.failures = 0
	if wasHalfOpen {
		entry.successes++
		if entry.successes >= normalized.RecoverySuccessThreshold {
			generation, endpoint := entry.generation, entry.endpoint
			entry = healthEntry{generation: generation, endpoint: endpoint}
		}
	} else {
		entry.successes = 0
	}
	r.states[id] = entry
	return snapshotHealth(id, entry, now), nil
}

// Snapshot returns the current state without acquiring a half-open permit.
func (r *HealthRegistry) Snapshot(backendID string) (HealthState, error) {
	id := strings.TrimSpace(backendID)
	if id == "" {
		return HealthState{}, fmt.Errorf("%w: backend ID is required", ErrInvalidBackend)
	}
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.states[id]
	return snapshotHealth(id, entry, now), nil
}

func normalizeHealthInput(backendID string, policy HealthPolicy) (string, HealthPolicy, error) {
	id := strings.TrimSpace(backendID)
	if id == "" {
		return "", HealthPolicy{}, fmt.Errorf("%w: backend ID is required", ErrInvalidBackend)
	}
	if policy.FailureThreshold < 0 || policy.Cooldown < 0 ||
		policy.HalfOpenMaxRequests < 0 || policy.RecoverySuccessThreshold < 0 {
		return "", HealthPolicy{}, ErrInvalidHealthPolicy
	}
	if policy.FailureThreshold == 0 {
		policy.FailureThreshold = 1
	}
	if policy.Cooldown == 0 {
		policy.Cooldown = 30 * time.Second
	}
	if policy.HalfOpenMaxRequests == 0 {
		policy.HalfOpenMaxRequests = 1
	}
	if policy.RecoverySuccessThreshold == 0 {
		policy.RecoverySuccessThreshold = 1
	}
	return id, policy, nil
}

func circuitFor(entry healthEntry, now time.Time) string {
	if entry.openUntil.IsZero() {
		return "closed"
	}
	if now.Before(entry.openUntil) {
		return "open"
	}
	return "half_open"
}

func snapshotHealth(id string, entry healthEntry, now time.Time) HealthState {
	return HealthState{
		BackendID:            id,
		Circuit:              circuitFor(entry, now),
		ConsecutiveFailures:  entry.failures,
		ConsecutiveSuccesses: entry.successes,
		HalfOpenInFlight:     entry.inFlight,
		OpenUntil:            entry.openUntil,
	}
}
