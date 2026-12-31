package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/core/admission"
)

func TestSetAdmissionDiagnosticsExportsSnapshotAndMonotonicCounters(t *testing.T) {
	collector := NewCollector()
	snapshot := admission.DiagnosticsSnapshot{
		Limit: 100, InFlight: 12, Available: 88,
		AcceptedTotal: 20, RejectedCapacityTotal: 3, RejectedDrainingTotal: 2,
		Status: "healthy",
	}

	collector.SetAdmissionDiagnostics(snapshot)
	collector.SetAdmissionDiagnostics(snapshot) // repeated scrape must not double-count

	snapshot.InFlight = 100
	snapshot.Available = 0
	snapshot.Status = "saturated"
	snapshot.AcceptedTotal = 22
	snapshot.RejectedCapacityTotal = 4
	collector.SetAdmissionDiagnostics(snapshot)

	// A replacement limiter may restart its local counters. Exported Prometheus
	// counters must remain monotonic; the lower snapshot only resets the baseline.
	snapshot.AcceptedTotal = 1
	snapshot.RejectedCapacityTotal = 0
	snapshot.RejectedDrainingTotal = 0
	collector.SetAdmissionDiagnostics(snapshot)
	snapshot.AcceptedTotal = 2
	collector.SetAdmissionDiagnostics(snapshot)

	recorder := httptest.NewRecorder()
	collector.ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	body := recorder.Body.String()

	for _, expected := range []string{
		"gateway_admission_limit 100",
		"gateway_admission_in_flight 100",
		"gateway_admission_available 0",
		"gateway_admission_status{status=\"saturated\"} 1",
		"gateway_admission_accepted_total 23",
		"gateway_admission_rejected_capacity_total 4",
		"gateway_admission_rejected_draining_total 2",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("metrics output missing %q:\n%s", expected, body)
		}
	}
}
