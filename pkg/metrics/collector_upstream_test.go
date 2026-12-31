package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSetUpstreamProxyDiagnosticsExportsBoundedMetrics(t *testing.T) {
	collector := NewCollector()
	diagnostics := map[string]interface{}{
		"upstream_admission": map[string]int{
			"limit": 50, "active": 7, "tracked_hosts": 2,
			"rejected_capacity": 3, "rejected_registry_capacity": 1,
			"rejected_invalid_authority": 0,
		},
		"transport_observations": map[string]uint64{
			"connections_reused_total": 10,
			"connections_new_total": 4,
			"connect_succeeded_total": 5,
			"connect_failed_total": 1,
			"tls_handshakes_total": 3,
			"tls_handshake_failed_total": 1,
			"connection_acquisitions_total": 14,
			"connection_acquire_duration_ns_total": 2500000000,
		},
	}

	collector.SetUpstreamProxyDiagnostics(diagnostics)
	collector.SetUpstreamProxyDiagnostics(diagnostics) // repeated scrape is not a new observation

	recorder := httptest.NewRecorder()
	collector.ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	body := recorder.Body.String()

	for _, expected := range []string{
		"gateway_upstream_admission_limit 50",
		"gateway_upstream_admission_in_flight 7",
		"gateway_upstream_admission_tracked_authorities 2",
		"gateway_upstream_admission_rejected_total{reason=\"capacity\"} 3",
		"gateway_upstream_admission_rejected_total{reason=\"registry_capacity\"} 1",
		"gateway_upstream_connections_total{result=\"reused\"} 10",
		"gateway_upstream_connections_total{result=\"new\"} 4",
		"gateway_upstream_connects_total{result=\"failed\"} 1",
		"gateway_upstream_tls_handshakes_total{result=\"succeeded\"} 2",
		"gateway_upstream_tls_handshakes_total{result=\"failed\"} 1",
		"gateway_upstream_connection_acquisitions_total 14",
		"gateway_upstream_connection_acquire_duration_seconds_total 2.5",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("metrics output missing %q:\n%s", expected, body)
		}
	}
}
