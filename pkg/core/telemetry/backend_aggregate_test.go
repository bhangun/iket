package telemetry

import (
	"testing"
	"time"
)

func TestAggregateBackendsGroupsAndSortsRetainedEvents(t *testing.T) {
	base := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{At:base, Kind:KindBackend, Service:"catalog", Route:"/items", Outcome:"success", StatusCode:200, Duration:20*time.Millisecond},
		{At:base.Add(time.Second), Kind:KindBackend, Service:"catalog", Route:"/items", Outcome:"failover", Reason:"primary_unhealthy", StatusCode:502, Duration:40*time.Millisecond},
		{At:base.Add(2*time.Second), Kind:KindBackend, Service:"identity", Route:"/login", Outcome:"failure", Reason:"connect_error"},
		{At:base.Add(3*time.Second), Kind:KindRequest, Service:"catalog", Route:"/items", Outcome:"error"},
		{At:base.Add(-time.Second), Kind:KindBackend, Service:"old", Route:"/old", Outcome:"failure"},
	}
	summary := AggregateBackends(events, base)
	if summary.Total != 3 {
		t.Fatalf("expected three retained backend events, got %d", summary.Total)
	}
	if len(summary.Outcomes) != 3 || summary.Outcomes[0].Value != "failover" || summary.Outcomes[1].Value != "failure" || summary.Outcomes[2].Value != "success" {
		t.Fatalf("unexpected outcome dimensions: %+v", summary.Outcomes)
	}
	if len(summary.Reasons) != 2 || summary.Reasons[0].Value != "connect_error" {
		t.Fatalf("unexpected reasons: %+v", summary.Reasons)
	}
	if len(summary.StatusCodes) != 2 {
		t.Fatalf("unexpected status dimensions: %+v", summary.StatusCodes)
	}
	if len(summary.Routes) != 2 || summary.Routes[0].Service != "catalog" {
		t.Fatalf("unexpected route groups: %+v", summary.Routes)
	}
	catalog := summary.Routes[0]
	if catalog.Count != 2 || catalog.Failures != 1 || catalog.AverageLatency != 30*time.Millisecond || catalog.MaxLatency != 40*time.Millisecond {
		t.Fatalf("unexpected catalog aggregate: %+v", catalog)
	}
}

func TestAggregateBackendsEmptyInputReturnsNonNilSlices(t *testing.T) {
	summary := AggregateBackends(nil, time.Time{})
	if summary.Total != 0 || summary.Outcomes == nil || summary.Reasons == nil || summary.StatusCodes == nil || summary.Routes == nil {
		t.Fatalf("expected initialized empty summary: %+v", summary)
	}
}
