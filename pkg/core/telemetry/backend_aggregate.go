package telemetry

import (
	"sort"
	"strconv"
	"time"
)

// BackendRouteAggregate summarizes backend observations for one configured route.
type BackendRouteAggregate struct {
	Service        string        `json:"service,omitempty"`
	Route          string        `json:"route,omitempty"`
	Count          uint64        `json:"count"`
	Failures       uint64        `json:"failures"`
	AverageLatency time.Duration `json:"average_latency,omitempty"`
	MaxLatency     time.Duration `json:"max_latency,omitempty"`
}

// BackendSummary contains deterministic aggregates of retained backend events.
// It is a bounded-window view when sourced from Recorder; it is not durable state.
type BackendSummary struct {
	Since       time.Time          `json:"since,omitempty"`
	Total       uint64             `json:"total"`
	Outcomes    []CountByDimension `json:"outcomes"`
	Reasons     []CountByDimension `json:"reasons"`
	StatusCodes []CountByDimension `json:"status_codes"`
	Routes      []BackendRouteAggregate `json:"routes"`
}

type backendRouteStats struct {
	aggregate BackendRouteAggregate
	latencyTotal time.Duration
	latencySamples uint64
}

// AggregateBackends summarizes backend health, selection, and failover observations.
// Producers should use stable configured service/route IDs and low-cardinality
// outcome/reason values; never place destination URLs or raw errors in dimensions.
func AggregateBackends(events []Event, since time.Time) BackendSummary {
	result := BackendSummary{
		Since: since.UTC(),
		Outcomes: []CountByDimension{},
		Reasons: []CountByDimension{},
		StatusCodes: []CountByDimension{},
		Routes: []BackendRouteAggregate{},
	}
	outcomes := make(map[string]uint64)
	reasons := make(map[string]uint64)
	statuses := make(map[string]uint64)
	routes := make(map[routeKey]*backendRouteStats)
	for _, event := range events {
		if event.Kind != KindBackend || (!since.IsZero() && event.At.Before(since)) {
			continue
		}
		result.Total++
		outcome := event.Outcome
		if outcome == "" { outcome = "unknown" }
		outcomes[outcome]++
		if event.Reason != "" { reasons[event.Reason]++ }
		if event.StatusCode > 0 { statuses[strconv.Itoa(event.StatusCode)]++ }
		if event.Service == "" && event.Route == "" { continue }
		key := routeKey{event.Service, event.Route}
		stats := routes[key]
		if stats == nil {
			stats = &backendRouteStats{aggregate: BackendRouteAggregate{Service:event.Service, Route:event.Route}}
			routes[key] = stats
		}
		stats.aggregate.Count++
		if outcome == "failure" || outcome == "unhealthy" || outcome == "failover" {
			stats.aggregate.Failures++
		}
		if event.Duration > 0 {
			stats.latencyTotal += event.Duration
			stats.latencySamples++
			if event.Duration > stats.aggregate.MaxLatency { stats.aggregate.MaxLatency = event.Duration }
		}
	}
	result.Outcomes = sortedDimensions(outcomes)
	result.Reasons = sortedDimensions(reasons)
	result.StatusCodes = sortedDimensions(statuses)
	for _, stats := range routes {
		if stats.latencySamples > 0 {
			stats.aggregate.AverageLatency = stats.latencyTotal / time.Duration(stats.latencySamples)
		}
		result.Routes = append(result.Routes, stats.aggregate)
	}
	sort.Slice(result.Routes,func(i,j int) bool {
		a,b := result.Routes[i],result.Routes[j]
		if a.Count != b.Count { return a.Count > b.Count }
		if a.Service != b.Service { return a.Service < b.Service }
		return a.Route < b.Route
	})
	return result
}

func sortedDimensions(counts map[string]uint64) []CountByDimension {
	result := make([]CountByDimension, 0, len(counts))
	for value,count := range counts {
		result = append(result, CountByDimension{Value:value, Count:count})
	}
	sort.Slice(result,func(i,j int) bool {
		if result[i].Count != result[j].Count { return result[i].Count > result[j].Count }
		return result[i].Value < result[j].Value
	})
	return result
}
