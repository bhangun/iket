package gateway

import (
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
)

const defaultBackendCooldown = 30 * time.Second

type RuntimeRouteBackendExplanation struct {
	Mode                  string         `json:"mode"`
	SelectedIndex         int            `json:"selected_index"`
	EffectiveHost         string         `json:"effective_host,omitempty"`
	URLPattern            string         `json:"url_pattern,omitempty"`
	Weight                int            `json:"weight"`
	CircuitState          string         `json:"circuit_state,omitempty"`
	Available             bool           `json:"available"`
	FallbackFromPreferred bool           `json:"fallback_from_preferred,omitempty"`
	FallbackReason        string         `json:"fallback_reason,omitempty"`
	PreferredIndex        int            `json:"preferred_index"`
	PreferredHost         string         `json:"preferred_host,omitempty"`
	PreferredURLPattern   string         `json:"preferred_url_pattern,omitempty"`
	PreferredWeight       int            `json:"preferred_weight"`
	Backend               config.Backend `json:"-"`
}

type RouteBackendCandidateExplanation struct {
	Mode            string         `json:"mode"`
	EvaluationOrder int            `json:"evaluation_order"`
	Index           int            `json:"index"`
	EffectiveHost   string         `json:"effective_host,omitempty"`
	URLPattern      string         `json:"url_pattern,omitempty"`
	Weight          int            `json:"weight"`
	CircuitState    string         `json:"circuit_state,omitempty"`
	Available       bool           `json:"available"`
	Preferred       bool           `json:"preferred,omitempty"`
	Selected        bool           `json:"selected,omitempty"`
	Reason          string         `json:"reason,omitempty"`
	Backend         config.Backend `json:"-"`
}

func (g *Gateway) selectRouteBackend(route config.RouterConfig, bucketKey string) (config.Backend, string) {
	if len(route.Backends) == 0 {
		return config.Backend{}, strings.TrimSpace(route.ServiceHost)
	}
	now := time.Now().UTC()
	for position, index := range g.preferredBackendIndexes(route, bucketKey) {
		backend := route.Backends[index]
		destination := g.backendDestination(route, backend)
		if g.reserveBackend(route, backend, destination, now) {
			outcome, reason := "selected", "preferred_candidate"
			if position > 0 {
				reason = "fallback_candidate"
			}
			g.recordBackendObservation(route, outcome, reason, 0, 0)
			return backend, destination
		}
	}
	g.recordBackendObservation(route, "unavailable", "no_healthy_backend", 0, 0)
	return config.Backend{}, ""
}

func (g *Gateway) ExplainRuntimeRouteBackend(route config.RouterConfig, bucketKey string) *RuntimeRouteBackendExplanation {
	if len(route.Backends) == 0 {
		return nil
	}
	now := time.Now().UTC()
	preferredIndexes := g.preferredBackendIndexes(route, bucketKey)
	if len(preferredIndexes) == 0 {
		return nil
	}

	preferredIndex := preferredIndexes[0]
	preferredBackend := route.Backends[preferredIndex]
	preferredHost := g.backendDestination(route, preferredBackend)

	selectedIndex := preferredIndex
	selectedBackend := preferredBackend
	selectedHost := preferredHost
	selectedAvailable, selectedCircuitState, selectedReason := g.backendAvailabilityExplanation(route, preferredBackend, preferredHost, now)
	fallback := false
	if !selectedAvailable {
		for _, index := range preferredIndexes[1:] {
			backend := route.Backends[index]
			destination := g.backendDestination(route, backend)
			available, circuitState, _ := g.backendAvailabilityExplanation(route, backend, destination, now)
			if available {
				selectedIndex = index
				selectedBackend = backend
				selectedHost = destination
				selectedAvailable = true
				selectedCircuitState = circuitState
				fallback = true
				break
			}
		}
	}

	return &RuntimeRouteBackendExplanation{
		Mode:                  "live_gateway_state",
		SelectedIndex:         selectedIndex,
		EffectiveHost:         selectedHost,
		URLPattern:            strings.TrimSpace(selectedBackend.URLPattern),
		Weight:                effectiveBackendWeight(selectedBackend),
		CircuitState:          selectedCircuitState,
		Available:             selectedAvailable,
		FallbackFromPreferred: fallback,
		FallbackReason:        selectedReason,
		PreferredIndex:        preferredIndex,
		PreferredHost:         preferredHost,
		PreferredURLPattern:   strings.TrimSpace(preferredBackend.URLPattern),
		PreferredWeight:       effectiveBackendWeight(preferredBackend),
		Backend:               selectedBackend,
	}
}

func ExplainRouteBackendCandidates(route config.RouterConfig, bucketKey string) []RouteBackendCandidateExplanation {
	if len(route.Backends) == 0 {
		return nil
	}
	preferredIndexes := rotateBackendIndexes(func() []int {
		indexes := make([]int, len(route.Backends))
		for i := range route.Backends {
			indexes[i] = i
		}
		return indexes
	}(), PreferredRouteBackendIndex(route, bucketKey))
	selectedIndex := PreferredRouteBackendIndex(route, bucketKey)
	candidates := make([]RouteBackendCandidateExplanation, 0, len(preferredIndexes))
	for order, index := range preferredIndexes {
		backend := route.Backends[index]
		host := strings.TrimSpace(backend.Host)
		if host == "" {
			host = strings.TrimSpace(route.ServiceHost)
		}
		reason := "weighted_candidate"
		if index == selectedIndex {
			reason = "selected_config"
		}
		candidates = append(candidates, RouteBackendCandidateExplanation{
			Mode:            "config_only",
			EvaluationOrder: order,
			Index:           index,
			EffectiveHost:   host,
			URLPattern:      strings.TrimSpace(backend.URLPattern),
			Weight:          effectiveBackendWeight(backend),
			Available:       true,
			Preferred:       order == 0,
			Selected:        index == selectedIndex,
			Reason:          reason,
			Backend:         backend,
		})
	}
	return candidates
}

func (g *Gateway) ExplainRuntimeRouteBackendCandidates(route config.RouterConfig, bucketKey string) []RouteBackendCandidateExplanation {
	if len(route.Backends) == 0 {
		return nil
	}
	now := time.Now().UTC()
	preferredIndexes := g.preferredBackendIndexes(route, bucketKey)
	candidates := make([]RouteBackendCandidateExplanation, 0, len(preferredIndexes))
	selectedOrder := -1
	for order, index := range preferredIndexes {
		backend := route.Backends[index]
		host := g.backendDestination(route, backend)
		available, circuitState, reason := g.backendAvailabilityExplanation(route, backend, host, now)
		if selectedOrder == -1 && available {
			selectedOrder = order
		}
		candidates = append(candidates, RouteBackendCandidateExplanation{
			Mode:            "live_gateway_state",
			EvaluationOrder: order,
			Index:           index,
			EffectiveHost:   host,
			URLPattern:      strings.TrimSpace(backend.URLPattern),
			Weight:          effectiveBackendWeight(backend),
			CircuitState:    circuitState,
			Available:       available,
			Preferred:       order == 0,
			Reason:          reason,
			Backend:         backend,
		})
	}
	if selectedOrder >= 0 {
		candidates[selectedOrder].Selected = true
		if selectedOrder == 0 {
			candidates[selectedOrder].Reason = "selected_runtime_preferred"
		} else {
			candidates[selectedOrder].Reason = "selected_runtime_fallback"
		}
	}
	return candidates
}

func (g *Gateway) backendAvailabilityExplanation(route config.RouterConfig, backend config.Backend, destination string, now time.Time) (bool, string, string) {
	state := g.backendStateSnapshot(route, backend, destination)
	circuitState := backendCircuitState(state, now)
	if circuitState == "open" {
		return false, circuitState, "circuit_open"
	}
	if state.HalfOpenInFlight >= backendHalfOpenMaxRequests(backend) {
		return false, circuitState, "half_open_limit_reached"
	}
	return true, circuitState, "preferred_available"
}

func (g *Gateway) backendDestination(route config.RouterConfig, backend config.Backend) string {
	if strings.TrimSpace(backend.Host) != "" {
		return strings.TrimSpace(backend.Host)
	}
	return strings.TrimSpace(route.ServiceHost)
}

func (g *Gateway) selectAlternateRouteBackend(route config.RouterConfig, selected config.Backend, bucketKey string) (config.Backend, string) {
	if len(route.Backends) < 2 {
		return config.Backend{}, ""
	}
	now := time.Now().UTC()
	for _, index := range g.preferredBackendIndexes(route, bucketKey) {
		backend := route.Backends[index]
		if backend == selected {
			continue
		}
		destination := g.backendDestination(route, backend)
		if destination == "" {
			continue
		}
		if g.isBackendAvailable(route, backend, destination, now) {
			return backend, destination
		}
	}
	return config.Backend{}, ""
}

func (g *Gateway) preferredBackendIndexes(route config.RouterConfig, bucketKey string) []int {
	indexes := make([]int, len(route.Backends))
	for i := range route.Backends {
		indexes[i] = i
	}
	start := PreferredRouteBackendIndex(route, bucketKey)
	if start < 0 {
		start = 0
	}
	if !route.AdaptiveLatencyRouting {
		return rotateBackendIndexes(indexes, start)
	}
	type scoredIndex struct {
		index       int
		score       float64
		hasLatency  bool
		staticOrder int
	}
	scored := make([]scoredIndex, 0, len(route.Backends))
	for offset := 0; offset < len(route.Backends); offset++ {
		index := (start + offset) % len(route.Backends)
		backend := route.Backends[index]
		destination := g.backendDestination(route, backend)
		state := g.backendStateSnapshot(route, backend, destination)
		score := float64(0)
		hasLatency := state.LatencyEWMA > 0
		if hasLatency {
			score = float64(state.LatencyEWMA) / float64(effectiveBackendWeight(backend))
		}
		scored = append(scored, scoredIndex{
			index:       index,
			score:       score,
			hasLatency:  hasLatency,
			staticOrder: offset,
		})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].hasLatency != scored[j].hasLatency {
			return scored[i].hasLatency
		}
		if scored[i].hasLatency && scored[i].score != scored[j].score {
			return scored[i].score < scored[j].score
		}
		return scored[i].staticOrder < scored[j].staticOrder
	})
	ordered := make([]int, 0, len(scored))
	for _, item := range scored {
		ordered = append(ordered, item.index)
	}
	return ordered
}

func rotateBackendIndexes(indexes []int, start int) []int {
	if len(indexes) == 0 {
		return nil
	}
	ordered := make([]int, 0, len(indexes))
	for offset := 0; offset < len(indexes); offset++ {
		ordered = append(ordered, indexes[(start+offset)%len(indexes)])
	}
	return ordered
}

func (g *Gateway) backendStateSnapshot(route config.RouterConfig, backend config.Backend, destination string) backendRuntimeState {
	key := g.backendStateKey(route, backend, destination)
	g.backendStateMu.RLock()
	defer g.backendStateMu.RUnlock()
	return g.backendState[key]
}

func (g *Gateway) backendStateKey(route config.RouterConfig, backend config.Backend, destination string) string {
	return strings.TrimSpace(route.ServiceName) + "|" + strings.TrimSpace(route.Path) + "|" + strings.TrimSpace(destination) + "|" + strings.TrimSpace(backend.URLPattern)
}

func (g *Gateway) isBackendAvailable(route config.RouterConfig, backend config.Backend, destination string, now time.Time) bool {
	key := g.backendStateKey(route, backend, destination)
	g.backendStateMu.RLock()
	state, ok := g.backendState[key]
	g.backendStateMu.RUnlock()
	if !ok {
		return true
	}
	return backendCircuitState(state, now) != "open"
}

func (g *Gateway) reserveBackend(route config.RouterConfig, backend config.Backend, destination string, now time.Time) bool {
	key := g.backendStateKey(route, backend, destination)
	g.backendStateMu.Lock()
	state, ok := g.backendState[key]
	if !ok || state.UnhealthyUntil.IsZero() {
		g.backendStateMu.Unlock()
		return true
	}
	if now.Before(state.UnhealthyUntil) {
		g.backendStateMu.Unlock()
		return false
	}
	maxHalfOpen := backendHalfOpenMaxRequests(backend)
	if state.HalfOpenInFlight >= maxHalfOpen {
		g.backendStateMu.Unlock()
		return false
	}
	previous := backendCircuitState(state, now)
	// Cooldown expiry makes the circuit eligible for a half-open probe. Emit
	// the transition when the first probe is actually reserved, rather than
	// silently treating the expired open state as already half-open.
	if !state.UnhealthyUntil.IsZero() && !now.Before(state.UnhealthyUntil) &&
		state.HalfOpenInFlight == 0 && !state.ProbeInFlight {
		previous = "open"
	}
	state.ProbeInFlight = true
	state.HalfOpenInFlight++
	g.backendState[key] = state
	next := backendCircuitState(state, now)
	g.backendStateMu.Unlock()
	if previous != next {
		g.recordBackendCircuitTransition(route, previous, next, state.LastStatusCode)
	}
	return true
}

func (g *Gateway) recordBackendFailure(route config.RouterConfig, backend config.Backend, destination string, cause error) {
	g.recordBackendFailureWithStatus(route, backend, destination, 0, cause, time.Now().UTC())
}

func (g *Gateway) recordBackendFailureWithStatus(route config.RouterConfig, backend config.Backend, destination string, statusCode int, cause error, now time.Time) {
	key := g.backendStateKey(route, backend, destination)
	threshold := backend.FailureThreshold
	if threshold <= 0 {
		threshold = 1
	}
	cooldown := defaultBackendCooldown
	if raw := strings.TrimSpace(backend.Cooldown); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			cooldown = parsed
		}
	}
	g.backendStateMu.Lock()
	state := g.backendState[key]
	previous := backendCircuitState(state, now)
	state.LastChecked = now
	state.LastStatusCode = statusCode
	state.ConsecutiveFailures++
	state.ConsecutiveSuccesses = 0
	state.LastFailure = now
	state.ProbeInFlight = false
	if state.HalfOpenInFlight > 0 {
		state.HalfOpenInFlight--
	}
	if cause != nil {
		state.LastError = cause.Error()
	}
	if state.ConsecutiveFailures >= threshold {
		state.UnhealthyUntil = now.Add(cooldown)
	}
	g.backendState[key] = state
	next := backendCircuitState(state, now)
	g.backendStateMu.Unlock()
	if previous != next {
		g.recordBackendCircuitTransition(route, previous, next, statusCode)
	}
}

func (g *Gateway) recordBackendSuccess(route config.RouterConfig, backend config.Backend, destination string) {
	g.recordBackendSuccessWithStatus(route, backend, destination, 0, 0, time.Now().UTC())
}

func (g *Gateway) recordBackendSuccessWithStatus(route config.RouterConfig, backend config.Backend, destination string, statusCode int, latency time.Duration, now time.Time) {
	key := g.backendStateKey(route, backend, destination)
	g.backendStateMu.Lock()
	state := g.backendState[key]
	previous := backendCircuitState(state, now)
	state.LastChecked = now
	state.LastSuccess = now
	state.LastStatusCode = statusCode
	state.LastObservedLatency = latency
	state.LatencyEWMA = updateLatencyEWMA(state.LatencyEWMA, latency)
	state.LastError = ""
	state.ProbeInFlight = false
	if state.HalfOpenInFlight > 0 {
		state.HalfOpenInFlight--
	}
	if isBackendLatencyOutlier(backend, latency) {
		state.ConsecutiveSlowResponses++
	} else {
		state.ConsecutiveSlowResponses = 0
	}
	if !state.UnhealthyUntil.IsZero() {
		state.ConsecutiveSuccesses++
		if state.ConsecutiveSuccesses >= backendRecoverySuccessThreshold(backend) {
			state.ConsecutiveFailures = 0
			state.ConsecutiveSuccesses = 0
			state.ConsecutiveSlowResponses = 0
			state.UnhealthyUntil = time.Time{}
		}
	} else {
		state.ConsecutiveFailures = 0
		state.ConsecutiveSuccesses = 0
		slowThreshold := backendOutlierSlowResponseThreshold(backend)
		if slowThreshold > 0 && state.ConsecutiveSlowResponses >= slowThreshold {
			state.UnhealthyUntil = now.Add(backendOutlierCooldown(backend))
			state.ConsecutiveSuccesses = 0
		} else {
			state.UnhealthyUntil = time.Time{}
		}
	}
	g.backendState[key] = state
	next := backendCircuitState(state, now)
	g.backendStateMu.Unlock()
	if previous != next {
		g.recordBackendCircuitTransition(route, previous, next, statusCode)
	}
}
