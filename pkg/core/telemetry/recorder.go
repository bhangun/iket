package telemetry

import (
	"sync"
	"time"
)

const defaultCapacity = 10_000

// Recorder stores a bounded chronological event history and lifetime counters.
// Recording is safe for concurrent use. Once the history is full, the oldest
// event is overwritten; aggregate counters continue to increase.
type Recorder struct {
	mu       sync.RWMutex
	events   []Event
	next     int
	count    int
	total    uint64
	dropped  uint64
	byKind   map[Kind]uint64
	capacity int
}

// Snapshot is an immutable copy of the recorder's counters and retained events.
type Snapshot struct {
	TotalEvents    uint64           `json:"total_events"`
	RetainedEvents int              `json:"retained_events"`
	DroppedEvents  uint64           `json:"dropped_events"`
	ByKind         map[Kind]uint64  `json:"by_kind"`
	Events         []Event          `json:"events"`
}

// NewRecorder creates a recorder with the requested history capacity.
// A non-positive capacity selects the safe default of 10,000 events.
func NewRecorder(capacity int) *Recorder {
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	return &Recorder{
		events:   make([]Event, capacity),
		byKind:   make(map[Kind]uint64),
		capacity: capacity,
	}
}

// Record adds an event. It returns ErrInvalidEventKind if Kind is empty.
func (r *Recorder) Record(event Event) error {
	if r == nil {
		return nil
	}
	normalized, err := event.normalized(time.Now().UTC())
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.events[r.next] = normalized
	r.next = (r.next + 1) % r.capacity
	if r.count < r.capacity {
		r.count++
	} else {
		r.dropped++
	}
	r.total++
	r.byKind[normalized.Kind]++
	return nil
}

// Snapshot returns a stable chronological copy. If since is non-zero, only
// retained events at or after since are included; lifetime counters are not
// time-filtered. The caller owns all returned slices and maps.
func (r *Recorder) Snapshot(since time.Time) Snapshot {
	if r == nil {
		return Snapshot{ByKind: map[Kind]uint64{}, Events: []Event{}}
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	result := Snapshot{
		TotalEvents:    r.total,
		RetainedEvents: r.count,
		DroppedEvents:  r.dropped,
		ByKind:         make(map[Kind]uint64, len(r.byKind)),
		Events:         make([]Event, 0, r.count),
	}
	for kind, count := range r.byKind {
		result.ByKind[kind] = count
	}

	start := (r.next - r.count + r.capacity) % r.capacity
	if !since.IsZero() {
		since = since.UTC()
	}
	for i := 0; i < r.count; i++ {
		event := r.events[(start+i)%r.capacity]
		if !since.IsZero() && event.At.Before(since) {
			continue
		}
		result.Events = append(result.Events, event)
	}
	return result
}
