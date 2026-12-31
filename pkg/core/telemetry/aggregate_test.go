package telemetry

import (
	"testing"
	"time"
)

func TestAggregateRateLimitsGroupsAndSortsRetainedEvents(t *testing.T) {
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{At: base, Kind: KindRateLimit, Service: "billing", Route: "/v1/pay", LimitType: "rate", KeyType: "client", BucketID: "b-1", BucketClass: "gold", QueueWait: 10 * time.Millisecond},
		{At: base.Add(time.Second), Kind: KindRateLimit, Service: "billing", Route: "/v1/pay", LimitType: "rate", KeyType: "client", BucketID: "b-1", BucketClass: "gold"},
		{At: base.Add(2 * time.Second), Kind: KindRateLimit, Service: "catalog", Route: "/v1/items", LimitType: "concurrency_queue_full", KeyType: "global", BucketClass: "shared"},
		{At: base.Add(3 * time.Second), Kind: KindPolicy, Service: "billing", Route: "/v1/pay", Reason: "denied"},
		{At: base.Add(-time.Second), Kind: KindRateLimit, Service: "old", Route: "/old", LimitType: "rate"},
	}
	summary := AggregateRateLimits(events, base)
	if summary.Total != 3 {
		t.Fatalf("expected 3 rate-limit events, got %d", summary.Total)
	}
	if len(summary.Types) != 2 || summary.Types[0].Value != "rate" || summary.Types[0].Count != 2 {
		t.Fatalf("unexpected type aggregates: %+v", summary.Types)
	}
	if len(summary.Routes) != 2 || summary.Routes[0].Service != "billing" {
		t.Fatalf("unexpected route aggregates: %+v", summary.Routes)
	}
	if summary.Routes[0].AverageQueueWait != 10*time.Millisecond {
		t.Fatalf("average queue wait must use queued samples only, got %s", summary.Routes[0].AverageQueueWait)
	}
	if len(summary.Buckets) != 2 || summary.Buckets[0].BucketID != "b-1" || summary.Buckets[0].Count != 2 ||
		summary.Buckets[1].BucketID != "" || summary.Buckets[1].BucketClass != "shared" || summary.Buckets[1].Count != 1 {
		t.Fatalf("unexpected bucket aggregates: %+v", summary.Buckets)
	}
}

func TestAggregatePoliciesFiltersKindsAndSorts(t *testing.T) {
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{At: base, Kind: KindPolicy, Service: "svc", Route: "/a", Reason: "denied"},
		{At: base.Add(time.Second), Kind: KindPolicy, Service: "svc", Route: "/a", Reason: "denied"},
		{At: base.Add(2 * time.Second), Kind: KindPolicy, Service: "svc", Route: "/b", Reason: "invalid"},
		{At: base.Add(3 * time.Second), Kind: KindRateLimit, Service: "svc", Route: "/a"},
	}
	summary := AggregatePolicies(events, base)
	if summary.Total != 3 || len(summary.Reasons) != 2 || summary.Reasons[0].Value != "denied" || summary.Reasons[0].Count != 2 {
		t.Fatalf("unexpected policy summary: %+v", summary)
	}
	if len(summary.Routes) != 2 || summary.Routes[0].Route != "/a" || summary.Routes[0].Count != 2 {
		t.Fatalf("unexpected policy routes: %+v", summary.Routes)
	}
}

func TestAggregateEmptyInputReturnsNonNilSlices(t *testing.T) {
	rate := AggregateRateLimits(nil, time.Time{})
	policy := AggregatePolicies(nil, time.Time{})
	if rate.Total != 0 || policy.Total != 0 || rate.Types == nil || rate.Routes == nil || rate.Buckets == nil || policy.Reasons == nil || policy.Routes == nil {
		t.Fatalf("expected empty summaries: rate=%+v policy=%+v", rate, policy)
	}
}
