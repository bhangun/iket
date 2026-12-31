package admission

import (
	"context"
	"sync"
)

type Rejection uint8

const (
	Accepted Rejection = iota
	RejectedCapacity
	RejectedDraining
)

// Limiter bounds in-flight work for one gateway process. It intentionally has
// no waiting queue: overload is rejected immediately rather than accumulating
// unbounded goroutines and request state.
// DiagnosticsSnapshot is an aggregate, point-in-time view of the process-local
// admission gate. Counters are cumulative for this Limiter instance.
type DiagnosticsSnapshot struct {
	Limit                 int      `json:"limit"`
	InFlight              int      `json:"in_flight"`
	Available             int      `json:"available"`
	Draining              bool     `json:"draining"`
	AcceptedTotal         uint64   `json:"accepted_total"`
	RejectedCapacityTotal uint64   `json:"rejected_capacity_total"`
	RejectedDrainingTotal uint64   `json:"rejected_draining_total"`
	Status                string   `json:"status"`
	WarningCodes          []string `json:"warning_codes"`
}

type Limiter struct {
	mu                    sync.Mutex
	limit                 int
	inFlight              int
	draining              bool
	acceptedTotal         uint64
	rejectedCapacityTotal uint64
	rejectedDrainingTotal uint64
	changed               chan struct{}
}

func NewLimiter(limit int) *Limiter {
	if limit <= 0 {
		limit = 1000
	}
	return &Limiter{limit: limit, changed: make(chan struct{})}
}

func (l *Limiter) TryAcquire() (func(), Rejection) {
	if l == nil {
		return func() {}, Accepted
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.draining {
		l.rejectedDrainingTotal++
		return nil, RejectedDraining
	}
	if l.inFlight >= l.limit {
		l.rejectedCapacityTotal++
		return nil, RejectedCapacity
	}
	l.inFlight++
	l.acceptedTotal++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.inFlight--
			l.signalLocked()
			l.mu.Unlock()
		})
	}, Accepted
}

func (l *Limiter) SetLimit(limit int) {
	if l == nil || limit <= 0 {
		return
	}
	l.mu.Lock()
	l.limit = limit
	l.signalLocked()
	l.mu.Unlock()
}

func (l *Limiter) BeginDrain() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if !l.draining {
		l.draining = true
		l.signalLocked()
	}
	l.mu.Unlock()
}

func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	for {
		l.mu.Lock()
		if l.inFlight == 0 {
			l.mu.Unlock()
			return nil
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (l *Limiter) Snapshot() (limit, inFlight int, draining bool) {
	if l == nil {
		return 0, 0, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limit, l.inFlight, l.draining
}

// Diagnostics returns a consistent aggregate snapshot without exposing request
// or route identifiers. It takes the same short mutex used by admission.
func (l *Limiter) Diagnostics() DiagnosticsSnapshot {
	if l == nil {
		return DiagnosticsSnapshot{
			Status: "unavailable",
			WarningCodes: []string{"gateway_admission_unavailable"},
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	available := l.limit - l.inFlight
	if available < 0 {
		available = 0
	}
	status := "healthy"
	warnings := make([]string, 0, 3)
	if l.draining {
		status = "draining"
		warnings = append(warnings, "gateway_admission_draining")
	} else if l.inFlight >= l.limit {
		status = "saturated"
		warnings = append(warnings, "gateway_admission_saturated")
	}
	if l.rejectedCapacityTotal > 0 {
		warnings = append(warnings, "gateway_admission_capacity_rejections_observed")
	}
	if l.rejectedDrainingTotal > 0 {
		warnings = append(warnings, "gateway_admission_drain_rejections_observed")
	}
	return DiagnosticsSnapshot{
		Limit: l.limit,
		InFlight: l.inFlight,
		Available: available,
		Draining: l.draining,
		AcceptedTotal: l.acceptedTotal,
		RejectedCapacityTotal: l.rejectedCapacityTotal,
		RejectedDrainingTotal: l.rejectedDrainingTotal,
		Status: status,
		WarningCodes: warnings,
	}
}

func (l *Limiter) signalLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}
