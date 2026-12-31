package backendpool

import "sync"

// WeightedRoundRobinSelector implements smooth weighted round-robin selection.
// Scheduling state is keyed by stable backend ID, not endpoint.
type WeightedRoundRobinSelector struct {
	mu sync.Mutex
	current map[string]int
}

func (s *WeightedRoundRobinSelector) Select(backends []Backend) (Backend, error) {
	candidates, err := validate(backends)
	if err != nil { return Backend{}, err }
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil { s.current = make(map[string]int, len(candidates)) }
	active := make(map[string]struct{}, len(candidates))
	totalWeight, selectedIndex, selectedWeight := 0, 0, 0
	for i, backend := range candidates {
		active[backend.ID] = struct{}{}
		totalWeight += backend.Weight
		s.current[backend.ID] += backend.Weight
		if i == 0 || s.current[backend.ID] > selectedWeight {
			selectedIndex, selectedWeight = i, s.current[backend.ID]
		}
	}
	for id := range s.current {
		if _, exists := active[id]; !exists { delete(s.current, id) }
	}
	selected := candidates[selectedIndex]
	s.current[selected.ID] -= totalWeight
	return selected, nil
}
