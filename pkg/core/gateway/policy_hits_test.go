package gateway

import (
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
)

func TestPolicyAlertSummaryExcludesAuditReasonsByDefault(t *testing.T) {
	gw := &Gateway{}
	route := config.RouterConfig{ServiceName: "edge", Path: "/payments"}
	now := time.Now().UTC()

	for i := 0; i < 4; i++ {
		gw.recordPolicyHitAt(route, "geoip_policy_audit", now.Add(-time.Duration(i)*time.Second))
	}

	summary := gw.PolicyAlertSummaryAt(now, time.Minute, 1)
	if summary.TotalAlerts != 0 {
		t.Fatalf("expected audit policy hits to be excluded from default alerts, got %+v", summary)
	}

	included := gw.PolicyAlertSummaryAtWithOptions(now, time.Minute, 1, PolicyAlertOptions{IncludeAudit: true})
	if included.TotalAlerts != 1 || len(included.Alerts) != 1 {
		t.Fatalf("expected audit policy hits when include audit is enabled, got %+v", included)
	}
	if included.Alerts[0].Reason != "geoip_policy_audit" || included.Alerts[0].Count != 4 {
		t.Fatalf("unexpected audit alert entry: %+v", included.Alerts[0])
	}
}

func TestPolicyHitSummariesSeparateAuditAndEnforcedTotals(t *testing.T) {
	gw := &Gateway{}
	route := config.RouterConfig{ServiceName: "edge", Path: "/payments"}
	now := time.Now().UTC()

	gw.recordPolicyHitAt(route, "request_content_policy", now.Add(-2*time.Minute))
	gw.recordPolicyHitAt(route, "geoip_policy_audit", now.Add(-time.Minute))
	gw.recordPolicyHitAt(route, "geoip_policy_audit", now.Add(-30*time.Second))

	summary := gw.PolicyHitSummary()
	if summary.Total != 3 || summary.EnforcedTotal != 1 || summary.AuditTotal != 2 {
		t.Fatalf("unexpected policy hit totals: %+v", summary)
	}
	if len(summary.Routes) != 1 || summary.Routes[0].EnforcedTotal != 1 || summary.Routes[0].AuditTotal != 2 {
		t.Fatalf("unexpected route policy hit totals: %+v", summary.Routes)
	}
	if !summary.Routes[0].FirstSeenAt.Equal(now.Add(-2*time.Minute)) || !summary.Routes[0].LastSeenAt.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("unexpected route policy hit timestamps: %+v", summary.Routes[0])
	}
	foundAuditReason := false
	for _, reason := range summary.Reasons {
		if reason.Reason == "geoip_policy_audit" && reason.Audit && reason.Count == 2 {
			if !reason.FirstSeenAt.Equal(now.Add(-time.Minute)) || !reason.LastSeenAt.Equal(now.Add(-30*time.Second)) {
				t.Fatalf("unexpected audit reason timestamps: %+v", reason)
			}
			foundAuditReason = true
		}
	}
	if !foundAuditReason {
		t.Fatalf("expected audit reason marker in summary, got %+v", summary.Reasons)
	}

	auditOnly := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{Mode: PolicyHitModeAudit})
	if auditOnly.Total != 2 || auditOnly.EnforcedTotal != 0 || auditOnly.AuditTotal != 2 || len(auditOnly.Routes) != 1 {
		t.Fatalf("unexpected audit-only policy hit summary: %+v", auditOnly)
	}
	if len(auditOnly.Reasons) != 1 || auditOnly.Reasons[0].Reason != "geoip_policy_audit" {
		t.Fatalf("unexpected audit-only reasons: %+v", auditOnly.Reasons)
	}

	enforcedOnly := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{Mode: PolicyHitModeEnforced})
	if enforcedOnly.Total != 1 || enforcedOnly.EnforcedTotal != 1 || enforcedOnly.AuditTotal != 0 || len(enforcedOnly.Routes) != 1 {
		t.Fatalf("unexpected enforced-only policy hit summary: %+v", enforcedOnly)
	}
	if len(enforcedOnly.Reasons) != 1 || enforcedOnly.Reasons[0].Reason != "request_content_policy" {
		t.Fatalf("unexpected enforced-only reasons: %+v", enforcedOnly.Reasons)
	}

	recent := gw.PolicyHitWindowSummary(90 * time.Second)
	if recent.Total != 2 || recent.EnforcedTotal != 0 || recent.AuditTotal != 2 {
		t.Fatalf("unexpected recent policy hit totals: %+v", recent)
	}
	if len(recent.Routes) != 1 || recent.Routes[0].EnforcedTotal != 0 || recent.Routes[0].AuditTotal != 2 {
		t.Fatalf("unexpected recent route policy hit totals: %+v", recent.Routes)
	}
	if !recent.Routes[0].FirstSeenAt.Equal(now.Add(-time.Minute)) || !recent.Routes[0].LastSeenAt.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("unexpected recent route timestamps: %+v", recent.Routes[0])
	}

	recentEnforced := gw.PolicyHitWindowSummaryWithOptions(3*time.Minute, PolicyHitOptions{Mode: PolicyHitModeEnforced})
	if recentEnforced.Total != 1 || recentEnforced.EnforcedTotal != 1 || recentEnforced.AuditTotal != 0 {
		t.Fatalf("unexpected recent enforced-only policy hit totals: %+v", recentEnforced)
	}
}

func TestPolicyHitSummariesFilterByServiceRouteAndReason(t *testing.T) {
	gw := &Gateway{}
	now := time.Now().UTC()

	gw.recordPolicyHitAt(config.RouterConfig{ServiceName: "edge", Path: "/payments"}, "request_content_policy", now.Add(-2*time.Minute))
	gw.recordPolicyHitAt(config.RouterConfig{ServiceName: "edge", Path: "/payments"}, "geoip_policy_audit", now.Add(-time.Minute))
	gw.recordPolicyHitAt(config.RouterConfig{ServiceName: "edge", Path: "/payments"}, "geoip_policy_audit", now.Add(-30*time.Second))
	gw.recordPolicyHitAt(config.RouterConfig{ServiceName: "edge", Path: "/tools"}, "tool_allowlist", now.Add(-45*time.Second))
	gw.recordPolicyHitAt(config.RouterConfig{ServiceName: "admin", Path: "/payments"}, "geoip_policy_audit", now.Add(-20*time.Second))

	routeSummary := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{ServiceName: "edge", RoutePath: "/payments"})
	if routeSummary.Total != 3 || routeSummary.EnforcedTotal != 1 || routeSummary.AuditTotal != 2 || len(routeSummary.Routes) != 1 {
		t.Fatalf("unexpected service/route filtered policy hit summary: %+v", routeSummary)
	}

	reasonSummary := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{Reason: "geoip_policy_audit"})
	if reasonSummary.Total != 3 || reasonSummary.EnforcedTotal != 0 || reasonSummary.AuditTotal != 3 || len(reasonSummary.Routes) != 2 {
		t.Fatalf("unexpected reason filtered policy hit summary: %+v", reasonSummary)
	}

	scopedAudit := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{
		Mode:        PolicyHitModeAudit,
		ServiceName: "edge",
		RoutePath:   "/payments",
		Reason:      "geoip_policy_audit",
	})
	if scopedAudit.Total != 2 || scopedAudit.EnforcedTotal != 0 || scopedAudit.AuditTotal != 2 || len(scopedAudit.Routes) != 1 {
		t.Fatalf("unexpected scoped audit policy hit summary: %+v", scopedAudit)
	}

	recent := gw.PolicyHitWindowSummaryWithOptions(90*time.Second, PolicyHitOptions{ServiceName: "edge", RoutePath: "/payments"})
	if recent.Total != 2 || recent.EnforcedTotal != 0 || recent.AuditTotal != 2 || recent.TopRoutePath != "/payments" || recent.TopServiceName != "edge" {
		t.Fatalf("unexpected filtered recent policy hit summary: %+v", recent)
	}

	minCountSummary := gw.PolicyHitSummaryWithOptions(PolicyHitOptions{MinCount: 2})
	if minCountSummary.Total != 5 || minCountSummary.EnforcedTotal != 2 || minCountSummary.AuditTotal != 3 {
		t.Fatalf("unexpected min-count policy hit totals: %+v", minCountSummary)
	}
	if len(minCountSummary.Reasons) != 1 || minCountSummary.Reasons[0].Reason != "geoip_policy_audit" || minCountSummary.Reasons[0].Count != 3 {
		t.Fatalf("unexpected min-count reasons: %+v", minCountSummary.Reasons)
	}
	if len(minCountSummary.Routes) != 1 || minCountSummary.Routes[0].RoutePath != "/payments" || minCountSummary.Routes[0].Total != 3 {
		t.Fatalf("unexpected min-count routes: %+v", minCountSummary.Routes)
	}

	recentMinCount := gw.PolicyHitWindowSummaryWithOptions(90*time.Second, PolicyHitOptions{MinCount: 2})
	if recentMinCount.Total != 4 || recentMinCount.EnforcedTotal != 1 || recentMinCount.AuditTotal != 3 {
		t.Fatalf("unexpected recent min-count policy hit totals: %+v", recentMinCount)
	}
	if len(recentMinCount.Routes) != 1 || recentMinCount.Routes[0].RoutePath != "/payments" || recentMinCount.Routes[0].Total != 2 {
		t.Fatalf("unexpected recent min-count routes: %+v", recentMinCount.Routes)
	}
}
