package backendpool

import "sync/atomic"

// RoundRobinSelector distributes selections evenly across the supplied order.
// The selector is safe for concurrent use.
type RoundRobinSelector struct { next uint64 }

func (s *RoundRobinSelector) Select(backends []Backend) (Backend, error) {
	candidates, err := validate(backends)
	if err != nil { return Backend{}, err }
	index := atomic.AddUint64(&s.next, 1) - 1
	return candidates[index%uint64(len(candidates))], nil
}
