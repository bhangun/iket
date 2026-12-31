// Package telemetry provides bounded, concurrency-safe runtime event recording.
//
// Events intentionally contain operational dimensions only. Callers must not
// record credentials, authorization headers, raw client identifiers, raw
// rate-limit bucket keys, request bodies, or other sensitive payload data.
package telemetry

import (
	"errors"
	"strings"
	"time"
)

// Kind identifies the operational event represented by an Event.
type Kind string

const (
	KindRequest   Kind = "request"
	KindRateLimit Kind = "rate_limit"
	KindPolicy    Kind = "policy"
	KindShadow    Kind = "shadow"
	KindBackend   Kind = "backend"
)

var ErrInvalidEventKind = errors.New("telemetry event kind is required")

// Event is a low-cardinality operational observation. Service and Route should
// be stable configuration identifiers, not values copied from untrusted input.
// BucketID must be a one-way, non-reversible identifier; never put a raw bucket
// key, client identity, token, or other user-controlled identifier here.
type Event struct {
	At          time.Time     `json:"at"`
	Kind        Kind          `json:"kind"`
	Service     string        `json:"service,omitempty"`
	Route       string        `json:"route,omitempty"`
	Outcome     string        `json:"outcome,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	LimitType   string        `json:"limit_type,omitempty"`
	KeyType     string        `json:"key_type,omitempty"`
	BucketID    string        `json:"bucket_id,omitempty"`
	BucketClass string        `json:"bucket_class,omitempty"`
	StatusCode  int           `json:"status_code,omitempty"`
	Duration    time.Duration `json:"duration,omitempty"`
	QueueWait   time.Duration `json:"queue_wait,omitempty"`
	Value       int64         `json:"value,omitempty"`
}

func (e Event) normalized(now time.Time) (Event, error) {
	e.Kind = Kind(strings.TrimSpace(string(e.Kind)))
	if e.Kind == "" {
		return Event{}, ErrInvalidEventKind
	}
	if e.At.IsZero() {
		e.At = now
	} else {
		e.At = e.At.UTC()
	}
	e.Service = normalizeDimension(e.Service)
	e.Route = normalizeDimension(e.Route)
	e.Outcome = normalizeDimension(e.Outcome)
	e.Reason = normalizeDimension(e.Reason)
	e.LimitType = normalizeDimension(e.LimitType)
	e.KeyType = normalizeDimension(e.KeyType)
	e.BucketID = normalizeDimension(e.BucketID)
	e.BucketClass = normalizeDimension(e.BucketClass)
	if e.Duration < 0 {
		e.Duration = 0
	}
	if e.QueueWait < 0 {
		e.QueueWait = 0
	}
	return e, nil
}

// normalizeDimension bounds retained event data and strips control characters.
// This is a storage-safety measure, not a substitute for using trusted,
// low-cardinality values at the event producer.
func normalizeDimension(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 128 {
		runes = runes[:128]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, string(runes))
}
