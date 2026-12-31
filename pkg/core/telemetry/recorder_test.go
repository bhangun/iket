package telemetry

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecorderRetainsNewestEventsInChronologicalOrder(t *testing.T) {
	recorder := NewRecorder(2)
	base := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := recorder.Record(Event{At: base.Add(time.Duration(i) * time.Second), Kind: KindRequest, Value: int64(i)}); err != nil {
			t.Fatalf("record event %d: %v", i, err)
		}
	}

	snapshot := recorder.Snapshot(time.Time{})
	if snapshot.TotalEvents != 3 || snapshot.RetainedEvents != 2 || snapshot.DroppedEvents != 1 {
		t.Fatalf("unexpected counters: %+v", snapshot)
	}
	if got := len(snapshot.Events); got != 2 {
		t.Fatalf("expected 2 retained events, got %d", got)
	}
	if snapshot.Events[0].Value != 1 || snapshot.Events[1].Value != 2 {
		t.Fatalf("events are not chronological/newest: %+v", snapshot.Events)
	}
	if snapshot.ByKind[KindRequest] != 3 {
		t.Fatalf("lifetime kind count should include overwritten events: %+v", snapshot.ByKind)
	}
}

func TestRecorderSnapshotFiltersEventsWithoutFilteringCounters(t *testing.T) {
	recorder := NewRecorder(4)
	base := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	for i, kind := range []Kind{KindRequest, KindPolicy, KindShadow} {
		if err := recorder.Record(Event{At: base.Add(time.Duration(i) * time.Minute), Kind: kind}); err != nil {
			t.Fatal(err)
		}
	}

	snapshot := recorder.Snapshot(base.Add(time.Minute))
	if snapshot.TotalEvents != 3 || len(snapshot.Events) != 2 {
		t.Fatalf("unexpected filtered snapshot: %+v", snapshot)
	}
	if snapshot.ByKind[KindRequest] != 1 || snapshot.ByKind[KindPolicy] != 1 {
		t.Fatalf("kind counters must remain lifetime totals: %+v", snapshot.ByKind)
	}
}

func TestRecorderRejectsMissingKind(t *testing.T) {
	recorder := NewRecorder(1)
	if err := recorder.Record(Event{}); !errors.Is(err, ErrInvalidEventKind) {
		t.Fatalf("expected ErrInvalidEventKind, got %v", err)
	}
	if got := recorder.Snapshot(time.Time{}).TotalEvents; got != 0 {
		t.Fatalf("invalid event changed counters: %d", got)
	}
}

func TestRecorderNormalizesEventAndCopiesSnapshot(t *testing.T) {
	recorder := NewRecorder(2)
	if err := recorder.Record(Event{Kind: " request ", Service: " svc ", Route: " /x ", Duration: -time.Second}); err != nil {
		t.Fatal(err)
	}
	snapshot := recorder.Snapshot(time.Time{})
	if len(snapshot.Events) != 1 {
		t.Fatalf("expected one event, got %d", len(snapshot.Events))
	}
	event := snapshot.Events[0]
	if event.Kind != KindRequest || event.Service != "svc" || event.Route != "/x" || event.Duration != 0 || event.At.IsZero() {
		t.Fatalf("event was not normalized: %+v", event)
	}
	snapshot.ByKind[KindRequest] = 999
	snapshot.Events[0].Service = "mutated"
	again := recorder.Snapshot(time.Time{})
	if again.ByKind[KindRequest] != 1 || again.Events[0].Service != "svc" {
		t.Fatal("snapshot mutation leaked into recorder")
	}
}

func TestRecorderNormalizesTrafficDimensions(t *testing.T) {
	recorder := NewRecorder(2)
	event := Event{
		Kind:        KindRateLimit,
		Service:     " payments ",
		Route:       "/v1/payments",
		LimitType:   " concurrency_queue_full ",
		KeyType:     " client ",
		BucketID:    " hashed-bucket-id ",
		BucketClass: " premium ",
		QueueWait:   -time.Second,
		Reason:      " over-limit\n",
	}
	if err := recorder.Record(event); err != nil {
		t.Fatal(err)
	}

	got := recorder.Snapshot(time.Time{}).Events[0]
	if got.Service != "payments" || got.LimitType != "concurrency_queue_full" ||
		got.KeyType != "client" || got.BucketID != "hashed-bucket-id" ||
		got.BucketClass != "premium" || got.QueueWait != 0 || got.Reason != "over-limit" {
		t.Fatalf("traffic dimensions were not normalized: %+v", got)
	}
}

func TestNormalizeDimensionBoundsUnicodeAndRemovesControls(t *testing.T) {
	got := normalizeDimension(strings.Repeat("界", 140) + "\n")
	if len([]rune(got)) != 128 {
		t.Fatalf("expected 128 runes, got %d", len([]rune(got)))
	}
	if strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("control characters were retained: %q", got)
	}
}

func TestRecorderConcurrentRecordAndSnapshot(t *testing.T) {
	recorder := NewRecorder(128)
	const writers, perWriter = 8, 250
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWriter; j++ {
				if err := recorder.Record(Event{Kind: KindBackend}); err != nil {
					t.Errorf("record: %v", err)
					return
				}
				_ = recorder.Snapshot(time.Time{})
			}
		}()
	}
	wg.Wait()
	snapshot := recorder.Snapshot(time.Time{})
	expected := uint64(writers * perWriter)
	if snapshot.TotalEvents != expected || snapshot.ByKind[KindBackend] != expected {
		t.Fatalf("lost concurrent events: %+v", snapshot)
	}
	if snapshot.RetainedEvents != 128 || snapshot.DroppedEvents != expected-128 {
		t.Fatalf("unexpected bounded history: %+v", snapshot)
	}
}
