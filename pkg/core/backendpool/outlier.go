package backendpool

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// MaxTrackedBackendOutlierStates bounds per-backend latency state.
	MaxTrackedBackendOutlierStates = MaxTrackedBackendHealthStates
	// OutlierLatencySampleWindow bounds retained observations per backend.
	OutlierLatencySampleWindow = 32
)

// OutlierPolicy controls latency-based temporary backend exclusion. A zero
// LatencyThreshold disables detection. A response is slow when its duration
// is greater than or equal to the threshold.
type OutlierPolicy struct {
	LatencyThreshold time.Duration
	ConsecutiveSlowResponses int
	Cooldown time.Duration
}

// OutlierSnapshot is a bounded, non-secret view of a backend's latency state.
type OutlierSnapshot struct {
	BackendID string
	Samples int
	LastLatency time.Duration
	AverageLatency time.Duration
	ConsecutiveSlowResponses int
	Excluded bool
	ExcludedUntil time.Time
}

// OutlierRegistry tracks latency outliers independently of circuit breakers
// and active probes. Membership must be reconciled from the complete compiled
// backend set before request selection.
type OutlierRegistry struct {
	mu sync.Mutex
	clock Clock
	states map[string]outlierEntry
	desired map[string]string
	managed bool
	nextGeneration uint64
}

type outlierEntry struct {
	endpoint string
	generation uint64
	samples [OutlierLatencySampleWindow]time.Duration
	sampleCount int
	nextSample int
	lastLatency time.Duration
	consecutiveSlow int
	excludedUntil time.Time
}

func NewOutlierRegistry(clock Clock) *OutlierRegistry {
	if clock == nil { clock = wallClock{} }
	return &OutlierRegistry{clock: clock, states: make(map[string]outlierEntry), desired: make(map[string]string)}
}

// ValidateReconcile validates a complete membership set without mutation.
func (r *OutlierRegistry) ValidateReconcile(backends []Backend) error {
	if r == nil { return fmt.Errorf("backend outlier registry is not initialized") }
	desired, err := normalizedBackendSet(backends)
	if err != nil { return err }
	if len(desired) > MaxTrackedBackendOutlierStates {
		return fmt.Errorf("backend outlier registry exceeds its limit of %d unique backends", MaxTrackedBackendOutlierStates)
	}
	return nil
}

// Reconcile atomically replaces membership, preserving state only when both
// stable ID and endpoint are unchanged. Endpoint rotations reset observations.
func (r *OutlierRegistry) Reconcile(backends []Backend) error {
	if r == nil { return fmt.Errorf("backend outlier registry is not initialized") }
	desired, err := normalizedBackendSet(backends)
	if err != nil { return err }
	if len(desired) > MaxTrackedBackendOutlierStates {
		return fmt.Errorf("backend outlier registry exceeds its limit of %d unique backends", MaxTrackedBackendOutlierStates)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.states {
		if _, ok := desired[id]; !ok { delete(r.states, id) }
	}
	for id, endpoint := range desired {
		entry, ok := r.states[id]
		if !ok || entry.endpoint != endpoint {
			r.nextGeneration++
			r.states[id] = outlierEntry{endpoint: endpoint, generation: r.nextGeneration}
		}
	}
	r.desired, r.managed = desired, true
	return nil
}

// Observe records a completed upstream response. Callers should omit canceled
// requests, transport failures, and admission rejections; those are not
// latency observations. Disabled policies are a no-op.
func (r *OutlierRegistry) Observe(backend Backend, duration time.Duration, policy OutlierPolicy) (OutlierSnapshot, error) {
	if r == nil { return OutlierSnapshot{}, fmt.Errorf("backend outlier registry is not initialized") }
	if duration < 0 { return OutlierSnapshot{}, fmt.Errorf("latency duration must not be negative") }
	policy, err := normalizeOutlierPolicy(policy)
	if err != nil { return OutlierSnapshot{}, err }
	id, endpoint, err := normalizeBackendDefinition(backend)
	if err != nil { return OutlierSnapshot{}, err }
	if policy.LatencyThreshold == 0 { return OutlierSnapshot{BackendID:id}, nil }
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.states[id]
	if r.managed {
		active, exists := r.desired[id]
		if !exists { return OutlierSnapshot{}, ErrBackendNotRegistered }
		if active != endpoint { return OutlierSnapshot{}, ErrBackendDefinitionMismatch }
	} else if ok && entry.endpoint != "" && entry.endpoint != endpoint {
		return OutlierSnapshot{}, ErrBackendDefinitionMismatch
	}
	if !ok {
		if len(r.states) >= MaxTrackedBackendOutlierStates {
			return OutlierSnapshot{}, fmt.Errorf("backend outlier registry capacity %d reached", MaxTrackedBackendOutlierStates)
		}
		r.nextGeneration++
		entry = outlierEntry{endpoint:endpoint, generation:r.nextGeneration}
	}
	if !entry.excludedUntil.IsZero() && !now.Before(entry.excludedUntil) {
		entry.excludedUntil = time.Time{}
		entry.consecutiveSlow = 0
	}
	entry.lastLatency = duration
	entry.samples[entry.nextSample] = duration
	entry.nextSample = (entry.nextSample + 1) % OutlierLatencySampleWindow
	if entry.sampleCount < OutlierLatencySampleWindow { entry.sampleCount++ }
	if duration >= policy.LatencyThreshold {
		entry.consecutiveSlow++
		if entry.consecutiveSlow >= policy.ConsecutiveSlowResponses {
			entry.excludedUntil = now.Add(policy.Cooldown)
			entry.consecutiveSlow = 0
		}
	} else {
		entry.consecutiveSlow = 0
	}
	r.states[id] = entry
	return snapshotOutlier(id, entry, now), nil
}

// IsExcluded reports whether the backend is in its latency cooldown. Expired
// exclusions are cleared lazily and do not require a background goroutine.
func (r *OutlierRegistry) IsExcluded(backend Backend) (bool, error) {
	if r == nil { return false, fmt.Errorf("backend outlier registry is not initialized") }
	id, endpoint, err := normalizeBackendDefinition(backend)
	if err != nil { return false, err }
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.states[id]
	if r.managed {
		active, exists := r.desired[id]
		if !exists { return false, ErrBackendNotRegistered }
		if active != endpoint { return false, ErrBackendDefinitionMismatch }
	}
	if !ok { return false, nil }
	if entry.endpoint != "" && entry.endpoint != endpoint { return false, ErrBackendDefinitionMismatch }
	if entry.excludedUntil.IsZero() { return false, nil }
	if !now.Before(entry.excludedUntil) {
		entry.excludedUntil = time.Time{}
		entry.consecutiveSlow = 0
		r.states[id] = entry
		return false, nil
	}
	return true, nil
}

// Snapshot returns snapshots ordered by stable backend ID.
func (r *OutlierRegistry) Snapshot() []OutlierSnapshot {
	if r == nil { return nil }
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.states))
	for id := range r.states { ids = append(ids, id) }
	sort.Strings(ids)
	result := make([]OutlierSnapshot, 0, len(ids))
	for _, id := range ids {
		entry := r.states[id]
		if !entry.excludedUntil.IsZero() && !now.Before(entry.excludedUntil) {
			entry.excludedUntil = time.Time{}
			entry.consecutiveSlow = 0
			r.states[id] = entry
		}
		result = append(result, snapshotOutlier(id, entry, now))
	}
	return result
}

func normalizeOutlierPolicy(policy OutlierPolicy) (OutlierPolicy, error) {
	if policy.LatencyThreshold < 0 || policy.Cooldown < 0 || policy.ConsecutiveSlowResponses < 0 {
		return OutlierPolicy{}, fmt.Errorf("invalid backend outlier policy")
	}
	if policy.LatencyThreshold == 0 { return policy, nil }
	if policy.ConsecutiveSlowResponses == 0 { policy.ConsecutiveSlowResponses = 3 }
	if policy.Cooldown == 0 { policy.Cooldown = 30*time.Second }
	if policy.Cooldown <= 0 { return OutlierPolicy{}, fmt.Errorf("outlier cooldown must be positive") }
	return policy, nil
}

func snapshotOutlier(id string, entry outlierEntry, now time.Time) OutlierSnapshot {
	average := time.Duration(0)
	for i := 0; i < entry.sampleCount; i++ {
		// Incremental averaging avoids overflowing time.Duration when a
		// bounded window contains unusually large but valid observations.
		sample := entry.samples[i]
		average += (sample - average) / time.Duration(i+1)
	}
	return OutlierSnapshot{
		BackendID:id, Samples:entry.sampleCount, LastLatency:entry.lastLatency,
		AverageLatency:average, ConsecutiveSlowResponses:entry.consecutiveSlow,
		Excluded:!entry.excludedUntil.IsZero() && now.Before(entry.excludedUntil),
		ExcludedUntil:entry.excludedUntil,
	}
}
