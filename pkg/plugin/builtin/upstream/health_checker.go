package upstream

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/bhangun/iket/pkg/core/backendpool"
)

const (
	maxTrackedBackendHealthChecks        = 4096
	maxConcurrentBackendHealthChecks     = 16
	backendHealthCheckSchedulerInterval = time.Second
)

type backendHealthProbeFunc func(context.Context, backendpool.Backend) error

type backendHealthProbeState struct {
	backend     backendpool.Backend
	config      backendpool.HealthCheckConfig
	nextProbe   time.Time
	lastChecked time.Time
	lastSuccess time.Time
	lastFailure time.Time
	lastTransition time.Time
	consecutiveFailures uint64
	consecutiveSuccesses uint64
	inFlight    int
	generation  uint64
	known       bool
	healthy     bool
	lastError   string
}

type activeHealthChecker struct {
	mu        sync.RWMutex
	probe     backendHealthProbeFunc
	entries   map[string]*backendHealthProbeState
	desired   map[string]backendpool.Backend
	managed   bool
	nextGeneration uint64
	semaphore chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	loopDone  chan struct{}
	workers   sync.WaitGroup
	started   bool
	closed    bool
}

func newActiveHealthChecker(probe backendHealthProbeFunc) *activeHealthChecker {
	return &activeHealthChecker{
		probe: probe,
		entries: make(map[string]*backendHealthProbeState),
		desired: make(map[string]backendpool.Backend),
		semaphore: make(chan struct{}, maxConcurrentBackendHealthChecks),
	}
}

// Register records a probe definition. A stable backend ID may move to a new
// endpoint during configuration rotation; the new target is made ineligible
// until a probe against that generation succeeds.
func (c *activeHealthChecker) Register(backend backendpool.Backend) error {
	if c == nil {
		return fmt.Errorf("active health checker is not initialized")
	}
	if backend.HealthCheck == nil {
		return nil
	}
	config := *backend.HealthCheck
	if backend.ID == "" || backend.Endpoint == "" || config.Path == "" ||
		config.Interval < time.Second || config.Timeout <= 0 || config.Timeout >= config.Interval {
		return fmt.Errorf("invalid active health check configuration for backend %q", backend.ID)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.probe == nil {
		return fmt.Errorf("active health checker has no probe function")
	}
	if c.closed {
		return fmt.Errorf("active health checker is closed")
	}
	if c.managed {
		desired, exists := c.desired[backend.ID]
		if !exists || desired.Endpoint != backend.Endpoint || desired.HealthCheck == nil || *desired.HealthCheck != config {
			return fmt.Errorf("active health check backend %q is not part of the active configuration", backend.ID)
		}
	}
	if existing, ok := c.entries[backend.ID]; ok {
		if existing.backend.Endpoint != backend.Endpoint || existing.config != config {
			existing.backend = backend
			existing.config = config
			c.nextGeneration++
			existing.generation = c.nextGeneration
			existing.inFlight = 0
			existing.known = false
			existing.healthy = false
			existing.lastChecked = time.Time{}
			existing.lastSuccess = time.Time{}
			existing.lastFailure = time.Time{}
			existing.lastTransition = time.Now()
			existing.consecutiveFailures = 0
			existing.consecutiveSuccesses = 0
			existing.nextProbe = time.Time{}
			existing.lastError = ""
		}
		return nil
	}
	if len(c.entries) >= maxTrackedBackendHealthChecks {
		return fmt.Errorf("active health check registry reached its limit of %d backends", maxTrackedBackendHealthChecks)
	}
	c.nextGeneration++
	c.entries[backend.ID] = &backendHealthProbeState{
		backend: backend,
		config: config,
		generation: c.nextGeneration,
	}
	if !c.started {
		c.ctx, c.cancel = context.WithCancel(context.Background())
		c.loopDone = make(chan struct{})
		c.started = true
		go c.run()
	}
	return nil
}

// Reconcile atomically replaces the active configuration's probe registrations.
// Removed entries are evicted, freeing capacity. Unique generations prevent
// results from old in-flight probes from mutating a removed or re-added backend.
func (c *activeHealthChecker) Reconcile(backends []backendpool.Backend) error {
	if c == nil { return fmt.Errorf("active health checker is not initialized") }
	desired := make(map[string]backendpool.Backend)
	for _, backend := range backends {
		if backend.HealthCheck == nil { continue }
		config := *backend.HealthCheck
		if backend.ID == "" || backend.Endpoint == "" || config.Path == "" ||
			config.Interval < time.Second || config.Timeout <= 0 || config.Timeout >= config.Interval {
			return fmt.Errorf("invalid active health check configuration for backend %q", backend.ID)
		}
		if existing, ok := desired[backend.ID]; ok {
			if existing.Endpoint != backend.Endpoint || existing.HealthCheck == nil || *existing.HealthCheck != config {
				return fmt.Errorf("conflicting active health check definitions for backend %q", backend.ID)
			}
			continue
		}
		copy := backend
		copy.HealthCheck = &config
		desired[backend.ID] = copy
	}
	if len(desired) > maxTrackedBackendHealthChecks {
		return fmt.Errorf("active health check registry requires %d backends; limit is %d", len(desired), maxTrackedBackendHealthChecks)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed { return fmt.Errorf("active health checker is closed") }
	if c.probe == nil { return fmt.Errorf("active health checker has no probe function") }

	for id := range c.entries {
		if _, keep := desired[id]; !keep { delete(c.entries, id) }
	}
	for id, backend := range desired {
		config := *backend.HealthCheck
		if existing := c.entries[id]; existing != nil {
			if existing.backend.Endpoint == backend.Endpoint && existing.config == config { continue }
			existing.backend = backend
			existing.config = config
			c.nextGeneration++
			existing.generation = c.nextGeneration
			existing.inFlight = 0
			existing.known = false
			existing.healthy = false
			existing.lastChecked = time.Time{}
			existing.lastSuccess = time.Time{}
			existing.lastFailure = time.Time{}
			existing.lastTransition = time.Now()
			existing.consecutiveFailures = 0
			existing.consecutiveSuccesses = 0
			existing.nextProbe = time.Time{}
			existing.lastError = ""
			continue
		}
		c.nextGeneration++
		c.entries[id] = &backendHealthProbeState{backend: backend, config: config, generation: c.nextGeneration}
	}
	c.desired = desired
	c.managed = true
	if len(c.entries) > 0 && !c.started {
		c.ctx, c.cancel = context.WithCancel(context.Background())
		c.loopDone = make(chan struct{})
		c.started = true
		go c.run()
	}
	return nil
}

// Healthy returns true for backends without an active probe. A configured
// backend remains ineligible until its first successful probe completes.
func (c *activeHealthChecker) Healthy(backendID string) bool {
	if c == nil {
		return true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	state, ok := c.entries[backendID]
	if !ok {
		return true
	}
	return state.known && state.healthy
}

func (c *activeHealthChecker) run() {
	defer close(c.loopDone)
	c.scheduleDue()
	ticker := time.NewTicker(backendHealthCheckSchedulerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.scheduleDue()
		}
	}
}

func (c *activeHealthChecker) scheduleDue() {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	for _, state := range c.entries {
		if state.inFlight > 0 || (!state.nextProbe.IsZero() && now.Before(state.nextProbe)) {
			continue
		}
		select {
		case c.semaphore <- struct{}{}:
			state.inFlight++
			backend := state.backend
			generation := state.generation
			config := state.config
			c.workers.Add(1)
			go c.executeProbe(backend, config, generation)
		default:
			// The fixed worker bound is full. The next scheduler tick retries.
		}
	}
}

func (c *activeHealthChecker) executeProbe(backend backendpool.Backend, config backendpool.HealthCheckConfig, generation uint64) {
	defer c.workers.Done()
	defer func() {
		<-c.semaphore
		c.scheduleDue()
	}()

	probeContext, cancel := context.WithTimeout(c.ctx, config.Timeout)
	defer cancel()

	err := c.probe(probeContext, backend)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if state := c.entries[backend.ID]; state != nil {
		if state.generation != generation {
			return
		}
		if state.inFlight > 0 {
			state.inFlight--
		}
		previousKnown, previousHealthy := state.known, state.healthy
		state.known = true
		state.healthy = err == nil
		state.lastChecked = now
		if !previousKnown || previousHealthy != state.healthy {
			state.lastTransition = now
		}
		if err == nil {
			state.lastSuccess = now
			state.consecutiveSuccesses++
			state.consecutiveFailures = 0
		} else {
			state.lastFailure = now
			state.consecutiveFailures++
			state.consecutiveSuccesses = 0
		}
		state.nextProbe = now.Add(state.config.Interval)
		state.lastError = ""
		if err != nil {
			state.lastError = "probe_failed"
		}
	}
}

// Close cancels scheduling and in-flight probes, then waits for the scheduler
// and every bounded worker to exit before returning.
func (c *activeHealthChecker) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		loopDone := c.loopDone
		started := c.started
		c.mu.Unlock()
		if started && loopDone != nil {
			<-loopDone
		}
		c.workers.Wait()
		return
	}
	c.closed = true
	cancel := c.cancel
	loopDone := c.loopDone
	started := c.started
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if started && loopDone != nil {
		<-loopDone
	}
	c.workers.Wait()
}

type backendHealthProbeSnapshot struct {
	BackendID string `json:"backend_id"`
	Healthy bool `json:"healthy"`
	Known bool `json:"known"`
	InFlight bool `json:"in_flight"`
	LastChecked time.Time `json:"last_checked,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastFailure time.Time `json:"last_failure,omitempty"`
	LastTransition time.Time `json:"last_transition,omitempty"`
	ConsecutiveFailures uint64 `json:"consecutive_failures"`
	ConsecutiveSuccesses uint64 `json:"consecutive_successes"`
	LastError string `json:"last_error,omitempty"`
}

func (c *activeHealthChecker) Snapshot() []backendHealthProbeSnapshot {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]backendHealthProbeSnapshot, 0, len(c.entries))
	for id, state := range c.entries {
		result = append(result, backendHealthProbeSnapshot{
			BackendID: id,
			Healthy: state.healthy,
			Known: state.known,
			InFlight: state.inFlight > 0,
			LastChecked: state.lastChecked,
			LastSuccess: state.lastSuccess,
			LastFailure: state.lastFailure,
			LastTransition: state.lastTransition,
			ConsecutiveFailures: state.consecutiveFailures,
			ConsecutiveSuccesses: state.consecutiveSuccesses,
			LastError: state.lastError,
		})
	}
	return result
}
