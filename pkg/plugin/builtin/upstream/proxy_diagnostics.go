package upstream

// Diagnostics exposes bounded, non-secret operational state through the
// plugin management contract. Backend IDs are logical configuration identities;
// endpoint authorities, credentials, and raw probe errors are never returned.
func (p *UpstreamProxyPlugin) Diagnostics() map[string]interface{} {
	if p == nil {
		return map[string]interface{}{"status": "unavailable", "warning_codes": []string{"upstream_proxy_unavailable"}}
	}

	stats := p.GetStats()
	admission, _ := stats["upstream_admission"].(map[string]int)
	warnings := make([]string, 0, 5)
	if admission["rejected_capacity"] > 0 { warnings = append(warnings, "upstream_bulkhead_rejections_observed") }
	if admission["rejected_registry_capacity"] > 0 { warnings = append(warnings, "upstream_host_registry_exhaustion_observed") }
	if admission["rejected_invalid_authority"] > 0 { warnings = append(warnings, "upstream_invalid_authority_rejected") }

	backendHealth := make([]map[string]interface{}, 0)
	probeCounts := map[string]int{"unknown": 0, "healthy": 0, "unhealthy": 0, "in_flight": 0}
	circuitCounts := map[string]int{"closed": 0, "open": 0, "half_open": 0}
	p.mu.RLock()
	checker, circuits, outliers := p.activeHealth, p.backendHealth, p.backendOutliers
	p.mu.RUnlock()
	if checker != nil {
		for _, probe := range checker.Snapshot() {
			probeState := "unknown"
			if probe.Known && probe.Healthy { probeState = "healthy" } else if probe.Known { probeState = "unhealthy" }
			probeCounts[probeState]++
			if probe.InFlight { probeCounts["in_flight"]++ }
			item := map[string]interface{}{
				"backend_id": probe.BackendID,
				"probe": map[string]interface{}{
					"state": probeState, "in_flight": probe.InFlight,
					"last_checked": probe.LastChecked, "last_success": probe.LastSuccess,
					"last_failure": probe.LastFailure, "last_transition": probe.LastTransition,
					"consecutive_failures": probe.ConsecutiveFailures,
					"consecutive_successes": probe.ConsecutiveSuccesses,
					"last_error_code": probe.LastError,
				},
			}
			if circuits != nil {
				if circuit, err := circuits.Snapshot(probe.BackendID); err == nil {
					circuitCounts[circuit.Circuit]++
					item["circuit"] = map[string]interface{}{
						"state": circuit.Circuit,
						"consecutive_failures": circuit.ConsecutiveFailures,
						"consecutive_successes": circuit.ConsecutiveSuccesses,
						"half_open_in_flight": circuit.HalfOpenInFlight,
						"open_until": circuit.OpenUntil,
					}
				}
			}
			backendHealth = append(backendHealth, item)
		}
	}
	outlierCounts := map[string]int{"observed": 0, "excluded": 0}
	outlierSnapshots := make([]map[string]interface{}, 0)
	if outliers != nil {
		for _, snapshot := range outliers.Snapshot() {
			outlierCounts["observed"]++
			if snapshot.Excluded { outlierCounts["excluded"]++ }
			outlierSnapshots = append(outlierSnapshots, map[string]interface{}{
				"backend_id": snapshot.BackendID, "samples": snapshot.Samples,
				"last_latency": snapshot.LastLatency, "average_latency": snapshot.AverageLatency,
				"consecutive_slow_responses": snapshot.ConsecutiveSlowResponses,
				"excluded": snapshot.Excluded, "excluded_until": snapshot.ExcludedUntil,
			})
		}
	}
	if outlierCounts["excluded"] > 0 { warnings = append(warnings, "upstream_backend_latency_outliers_excluded") }
	if probeCounts["unhealthy"] > 0 { warnings = append(warnings, "upstream_backend_probe_failures_observed") }
	if circuitCounts["open"] > 0 { warnings = append(warnings, "upstream_backend_circuits_open") }

	status := "healthy"
	if admission["limit"] > 0 && admission["active"] >= admission["limit"] {
		status = "saturated"
		warnings = append([]string{"upstream_bulkhead_saturated"}, warnings...)
	} else if len(warnings) > 0 { status = "degraded" }

	return map[string]interface{}{
		"status": status, "warning_codes": warnings,
		"upstream_admission": admission,
		"transport_observations": stats["transport_observations"],
		"backend_health": map[string]interface{}{
			"probe_counts": probeCounts, "circuit_counts": circuitCounts, "outlier_counts": outlierCounts, "outliers": outlierSnapshots, "backends": backendHealth,
		},
	}
}
