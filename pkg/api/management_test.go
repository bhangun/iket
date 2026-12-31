package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/credentials"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	gatewaypkg "github.com/bhangun/iket/pkg/core/gateway"
	"github.com/bhangun/iket/pkg/logging"
	metricspkg "github.com/bhangun/iket/pkg/metrics"
	"github.com/bhangun/iket/pkg/plugin"
	apikeyplugin "github.com/bhangun/iket/pkg/plugin/apikey"
	"github.com/gorilla/mux"
)

func newNotificationTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	defer func() {
		if r := recover(); r != nil {
			t.Skipf("skipping webhook notification test in this environment: %v", r)
		}
	}()
	server = httptest.NewServer(handler)
	return server
}

func TestGatewayPolicyIncidentHistoryCheckpointHealthSummaryGroupsByOwnerAndPurpose(t *testing.T) {
	views := []gatewayPolicyIncidentHistoryCheckpointView{
		{
			Consumer:                "agent-history",
			Owner:                   "platform-guardrails",
			Purpose:                 "incident-sync",
			Status:                  "pending",
			HasPending:              true,
			PendingEvents:           3,
			LagSeconds:              120,
			LeaseActive:             true,
			LeaseRenewalRecommended: true,
			AttentionRequired:       true,
			AttentionReasons:        []string{"pending_events", "lease_renewal_recommended"},
			AlertSeverity:           "critical",
			AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{
				{
					Name:           "platform-incident-sync",
					Severity:       "critical",
					Owner:          "platform-guardrails",
					Purpose:        "incident-sync",
					EscalationTeam: "platform-oncall",
					ServiceTier:    "tier-0",
					Reasons:        []string{"min_pending", "heartbeat_after"},
				},
			},
		},
		{
			Consumer:          "risk-export",
			Owner:             "risk",
			Purpose:           "incident-sync",
			Status:            "caught_up",
			LeaseExpired:      true,
			AttentionRequired: true,
			AttentionReasons:  []string{"lease_expired"},
			AlertSeverity:     "elevated",
			AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{
				{
					Name:           "risk-expired-lease",
					Severity:       "elevated",
					Owner:          "risk",
					Purpose:        "incident-sync",
					EscalationTeam: "risk-oncall",
					ServiceTier:    "tier-1",
					Reasons:        []string{"lease_expired"},
				},
			},
		},
		{
			Consumer:           "orphaned-agent",
			Status:             "cursor_missing",
			HeartbeatMissing:   true,
			LastSeenAgeSeconds: 600,
			LeaseMissing:       true,
			AttentionRequired:  true,
			AttentionReasons:   []string{"cursor_missing", "heartbeat_missing"},
		},
	}

	summary := buildGatewayPolicyIncidentHistoryCheckpointHealthSummary(views, len(views))
	if summary.ActiveLeases != 1 || summary.MissingLeases != 1 || summary.ExpiredLeases != 1 || summary.LeaseRenewalRecommendedCheckpoints != 1 {
		t.Fatalf("unexpected summary lease counts: %+v", summary)
	}
	if checkpointAttentionReasonCount(summary.AttentionReasonCounts, "pending_events") != 1 || checkpointAttentionReasonCount(summary.AttentionReasonCounts, "lease_renewal_recommended") != 1 || checkpointAttentionReasonCount(summary.AttentionReasonCounts, "lease_expired") != 1 || checkpointAttentionReasonCount(summary.AttentionReasonCounts, "cursor_missing") != 1 || checkpointAttentionReasonCount(summary.AttentionReasonCounts, "heartbeat_missing") != 1 {
		t.Fatalf("unexpected summary attention reason counts: %+v", summary.AttentionReasonCounts)
	}
	if checkpointCountBucketCount(summary.AlertSeverityCounts, "critical") != 1 || checkpointCountBucketCount(summary.AlertSeverityCounts, "elevated") != 1 || len(summary.AlertSeverityCounts) != 2 || summary.AlertSeverityCounts[0].Value != "critical" || summary.AlertSeverityCounts[1].Value != "elevated" {
		t.Fatalf("unexpected summary alert severity counts: %+v", summary.AlertSeverityCounts)
	}
	if checkpointCountBucketCount(summary.AlertPolicyReasonCounts, "min_pending") != 1 || checkpointCountBucketCount(summary.AlertPolicyReasonCounts, "heartbeat_after") != 1 || checkpointCountBucketCount(summary.AlertPolicyReasonCounts, "lease_expired") != 1 || len(summary.AlertPolicyReasonCounts) != 3 {
		t.Fatalf("unexpected summary alert policy reason counts: %+v", summary.AlertPolicyReasonCounts)
	}
	if checkpointCountBucketCount(summary.AlertPolicyEscalationTeamCounts, "platform-oncall") != 1 || checkpointCountBucketCount(summary.AlertPolicyEscalationTeamCounts, "risk-oncall") != 1 || len(summary.AlertPolicyEscalationTeamCounts) != 2 {
		t.Fatalf("unexpected summary alert policy escalation team counts: %+v", summary.AlertPolicyEscalationTeamCounts)
	}
	if checkpointCountBucketCount(summary.AlertPolicyServiceTierCounts, "tier-0") != 1 || checkpointCountBucketCount(summary.AlertPolicyServiceTierCounts, "tier-1") != 1 || len(summary.AlertPolicyServiceTierCounts) != 2 {
		t.Fatalf("unexpected summary alert policy service tier counts: %+v", summary.AlertPolicyServiceTierCounts)
	}
	platformTeamGroup := findCheckpointFleetGroupSummary(t, summary.AlertPolicyEscalationTeamSummary, "platform-oncall")
	if platformTeamGroup.Missing || platformTeamGroup.Checkpoints != 1 || platformTeamGroup.AttentionCheckpoints != 1 || platformTeamGroup.ActiveLeases != 1 || platformTeamGroup.LeaseRenewalRecommendedCheckpoints != 1 || platformTeamGroup.PendingCheckpoints != 1 || platformTeamGroup.TotalPendingEvents != 3 || checkpointCountBucketCount(platformTeamGroup.AlertPolicyServiceTierCounts, "tier-0") != 1 || checkpointCountBucketCount(platformTeamGroup.AlertPolicyReasonCounts, "min_pending") != 1 || len(platformTeamGroup.AlertPolicyMatches) != 1 || findCheckpointAlertPolicySummary(t, platformTeamGroup.AlertPolicyMatches, "platform-incident-sync").Severity != "critical" {
		t.Fatalf("unexpected platform escalation team summary: %+v", platformTeamGroup)
	}
	riskTeamGroup := findCheckpointFleetGroupSummary(t, summary.AlertPolicyEscalationTeamSummary, "risk-oncall")
	if riskTeamGroup.Missing || riskTeamGroup.Checkpoints != 1 || riskTeamGroup.AttentionCheckpoints != 1 || riskTeamGroup.ExpiredLeases != 1 || riskTeamGroup.StatusCounts["caught_up"] != 1 || checkpointCountBucketCount(riskTeamGroup.AlertPolicyServiceTierCounts, "tier-1") != 1 || checkpointCountBucketCount(riskTeamGroup.AlertPolicyReasonCounts, "lease_expired") != 1 || len(riskTeamGroup.AlertPolicyMatches) != 1 || findCheckpointAlertPolicySummary(t, riskTeamGroup.AlertPolicyMatches, "risk-expired-lease").Severity != "elevated" {
		t.Fatalf("unexpected risk escalation team summary: %+v", riskTeamGroup)
	}
	tier0Group := findCheckpointFleetGroupSummary(t, summary.AlertPolicyServiceTierSummary, "tier-0")
	if tier0Group.Missing || tier0Group.Checkpoints != 1 || tier0Group.AttentionCheckpoints != 1 || tier0Group.ActiveLeases != 1 || checkpointCountBucketCount(tier0Group.AlertPolicyEscalationTeamCounts, "platform-oncall") != 1 || checkpointCountBucketCount(tier0Group.AlertPolicyReasonCounts, "heartbeat_after") != 1 || len(tier0Group.AlertPolicyMatches) != 1 || findCheckpointAlertPolicySummary(t, tier0Group.AlertPolicyMatches, "platform-incident-sync").Severity != "critical" {
		t.Fatalf("unexpected tier-0 alert policy summary: %+v", tier0Group)
	}
	tier1Group := findCheckpointFleetGroupSummary(t, summary.AlertPolicyServiceTierSummary, "tier-1")
	if tier1Group.Missing || tier1Group.Checkpoints != 1 || tier1Group.AttentionCheckpoints != 1 || tier1Group.ExpiredLeases != 1 || checkpointCountBucketCount(tier1Group.AlertPolicyEscalationTeamCounts, "risk-oncall") != 1 || checkpointCountBucketCount(tier1Group.AlertPolicyReasonCounts, "lease_expired") != 1 || len(tier1Group.AlertPolicyMatches) != 1 || findCheckpointAlertPolicySummary(t, tier1Group.AlertPolicyMatches, "risk-expired-lease").Severity != "elevated" {
		t.Fatalf("unexpected tier-1 alert policy summary: %+v", tier1Group)
	}
	platformPolicy := findCheckpointAlertPolicySummary(t, summary.AlertPolicyMatches, "platform-incident-sync")
	if platformPolicy.Severity != "critical" || platformPolicy.Owner != "platform-guardrails" || platformPolicy.Purpose != "incident-sync" || platformPolicy.Checkpoints != 1 || !checkpointAlertPolicySummaryHasReason(platformPolicy, "min_pending") || !checkpointAlertPolicySummaryHasReason(platformPolicy, "heartbeat_after") {
		t.Fatalf("unexpected platform alert policy summary: %+v", platformPolicy)
	}
	riskPolicy := findCheckpointAlertPolicySummary(t, summary.AlertPolicyMatches, "risk-expired-lease")
	if riskPolicy.Severity != "elevated" || riskPolicy.Owner != "risk" || riskPolicy.Purpose != "incident-sync" || riskPolicy.Checkpoints != 1 || !checkpointAlertPolicySummaryHasReason(riskPolicy, "lease_expired") {
		t.Fatalf("unexpected risk alert policy summary: %+v", riskPolicy)
	}
	ownerGroup := findCheckpointFleetGroupSummary(t, summary.OwnerSummary, "platform-guardrails")
	if ownerGroup.Missing || ownerGroup.Checkpoints != 1 || ownerGroup.AttentionCheckpoints != 1 || ownerGroup.ActiveLeases != 1 || ownerGroup.MissingLeases != 0 || ownerGroup.ExpiredLeases != 0 || ownerGroup.LeaseRenewalRecommendedCheckpoints != 1 || ownerGroup.PendingCheckpoints != 1 || ownerGroup.TotalPendingEvents != 3 || ownerGroup.MaxPendingEvents != 3 || ownerGroup.MaxLagSeconds != 120 || ownerGroup.StatusCounts["pending"] != 1 {
		t.Fatalf("unexpected platform owner group: %+v", ownerGroup)
	}
	if checkpointAttentionReasonCount(ownerGroup.AttentionReasonCounts, "pending_events") != 1 || checkpointAttentionReasonCount(ownerGroup.AttentionReasonCounts, "lease_renewal_recommended") != 1 {
		t.Fatalf("unexpected platform owner attention reason counts: %+v", ownerGroup.AttentionReasonCounts)
	}
	if checkpointCountBucketCount(ownerGroup.AlertSeverityCounts, "critical") != 1 || len(ownerGroup.AlertSeverityCounts) != 1 {
		t.Fatalf("unexpected platform owner alert severity counts: %+v", ownerGroup.AlertSeverityCounts)
	}
	if checkpointCountBucketCount(ownerGroup.AlertPolicyReasonCounts, "min_pending") != 1 || checkpointCountBucketCount(ownerGroup.AlertPolicyReasonCounts, "heartbeat_after") != 1 || len(ownerGroup.AlertPolicyReasonCounts) != 2 {
		t.Fatalf("unexpected platform owner alert policy reason counts: %+v", ownerGroup.AlertPolicyReasonCounts)
	}
	if checkpointCountBucketCount(ownerGroup.AlertPolicyEscalationTeamCounts, "platform-oncall") != 1 || len(ownerGroup.AlertPolicyEscalationTeamCounts) != 1 {
		t.Fatalf("unexpected platform owner alert policy escalation team counts: %+v", ownerGroup.AlertPolicyEscalationTeamCounts)
	}
	if checkpointCountBucketCount(ownerGroup.AlertPolicyServiceTierCounts, "tier-0") != 1 || len(ownerGroup.AlertPolicyServiceTierCounts) != 1 {
		t.Fatalf("unexpected platform owner alert policy service tier counts: %+v", ownerGroup.AlertPolicyServiceTierCounts)
	}
	ownerPlatformPolicy := findCheckpointAlertPolicySummary(t, ownerGroup.AlertPolicyMatches, "platform-incident-sync")
	if len(ownerGroup.AlertPolicyMatches) != 1 || ownerPlatformPolicy.Severity != "critical" || ownerPlatformPolicy.Checkpoints != 1 || !checkpointAlertPolicySummaryHasReason(ownerPlatformPolicy, "min_pending") || !checkpointAlertPolicySummaryHasReason(ownerPlatformPolicy, "heartbeat_after") {
		t.Fatalf("unexpected platform owner alert policy matches: %+v", ownerGroup.AlertPolicyMatches)
	}
	missingOwnerGroup := findCheckpointFleetGroupSummary(t, summary.OwnerSummary, "")
	if !missingOwnerGroup.Missing || missingOwnerGroup.Checkpoints != 1 || missingOwnerGroup.AttentionCheckpoints != 1 || missingOwnerGroup.ActiveLeases != 0 || missingOwnerGroup.MissingLeases != 1 || missingOwnerGroup.ExpiredLeases != 0 || missingOwnerGroup.CursorMissingCheckpoints != 1 || missingOwnerGroup.HeartbeatAttentionCheckpoints != 1 || missingOwnerGroup.MaxLastSeenAgeSeconds != 600 || missingOwnerGroup.StatusCounts["cursor_missing"] != 1 {
		t.Fatalf("unexpected missing owner group: %+v", missingOwnerGroup)
	}
	if checkpointAttentionReasonCount(missingOwnerGroup.AttentionReasonCounts, "cursor_missing") != 1 || checkpointAttentionReasonCount(missingOwnerGroup.AttentionReasonCounts, "heartbeat_missing") != 1 {
		t.Fatalf("unexpected missing owner attention reason counts: %+v", missingOwnerGroup.AttentionReasonCounts)
	}
	if len(missingOwnerGroup.AlertSeverityCounts) != 0 {
		t.Fatalf("unexpected missing owner alert severity counts: %+v", missingOwnerGroup.AlertSeverityCounts)
	}
	if len(missingOwnerGroup.AlertPolicyReasonCounts) != 0 {
		t.Fatalf("unexpected missing owner alert policy reason counts: %+v", missingOwnerGroup.AlertPolicyReasonCounts)
	}
	if len(missingOwnerGroup.AlertPolicyEscalationTeamCounts) != 0 {
		t.Fatalf("unexpected missing owner alert policy escalation team counts: %+v", missingOwnerGroup.AlertPolicyEscalationTeamCounts)
	}
	if len(missingOwnerGroup.AlertPolicyServiceTierCounts) != 0 {
		t.Fatalf("unexpected missing owner alert policy service tier counts: %+v", missingOwnerGroup.AlertPolicyServiceTierCounts)
	}
	if len(missingOwnerGroup.AlertPolicyMatches) != 0 {
		t.Fatalf("unexpected missing owner alert policy matches: %+v", missingOwnerGroup.AlertPolicyMatches)
	}
	purposeGroup := findCheckpointFleetGroupSummary(t, summary.PurposeSummary, "incident-sync")
	if purposeGroup.Missing || purposeGroup.Checkpoints != 2 || purposeGroup.AttentionCheckpoints != 2 || purposeGroup.ActiveLeases != 1 || purposeGroup.MissingLeases != 0 || purposeGroup.ExpiredLeases != 1 || purposeGroup.LeaseRenewalRecommendedCheckpoints != 1 || purposeGroup.PendingCheckpoints != 1 || purposeGroup.TotalPendingEvents != 3 || purposeGroup.StatusCounts["pending"] != 1 || purposeGroup.StatusCounts["caught_up"] != 1 {
		t.Fatalf("unexpected incident-sync purpose group: %+v", purposeGroup)
	}
	if checkpointAttentionReasonCount(purposeGroup.AttentionReasonCounts, "pending_events") != 1 || checkpointAttentionReasonCount(purposeGroup.AttentionReasonCounts, "lease_renewal_recommended") != 1 || checkpointAttentionReasonCount(purposeGroup.AttentionReasonCounts, "lease_expired") != 1 {
		t.Fatalf("unexpected incident-sync purpose attention reason counts: %+v", purposeGroup.AttentionReasonCounts)
	}
	if checkpointCountBucketCount(purposeGroup.AlertSeverityCounts, "critical") != 1 || checkpointCountBucketCount(purposeGroup.AlertSeverityCounts, "elevated") != 1 || len(purposeGroup.AlertSeverityCounts) != 2 || purposeGroup.AlertSeverityCounts[0].Value != "critical" || purposeGroup.AlertSeverityCounts[1].Value != "elevated" {
		t.Fatalf("unexpected incident-sync purpose alert severity counts: %+v", purposeGroup.AlertSeverityCounts)
	}
	if checkpointCountBucketCount(purposeGroup.AlertPolicyReasonCounts, "min_pending") != 1 || checkpointCountBucketCount(purposeGroup.AlertPolicyReasonCounts, "heartbeat_after") != 1 || checkpointCountBucketCount(purposeGroup.AlertPolicyReasonCounts, "lease_expired") != 1 || len(purposeGroup.AlertPolicyReasonCounts) != 3 {
		t.Fatalf("unexpected incident-sync purpose alert policy reason counts: %+v", purposeGroup.AlertPolicyReasonCounts)
	}
	if checkpointCountBucketCount(purposeGroup.AlertPolicyEscalationTeamCounts, "platform-oncall") != 1 || checkpointCountBucketCount(purposeGroup.AlertPolicyEscalationTeamCounts, "risk-oncall") != 1 || len(purposeGroup.AlertPolicyEscalationTeamCounts) != 2 {
		t.Fatalf("unexpected incident-sync purpose alert policy escalation team counts: %+v", purposeGroup.AlertPolicyEscalationTeamCounts)
	}
	if checkpointCountBucketCount(purposeGroup.AlertPolicyServiceTierCounts, "tier-0") != 1 || checkpointCountBucketCount(purposeGroup.AlertPolicyServiceTierCounts, "tier-1") != 1 || len(purposeGroup.AlertPolicyServiceTierCounts) != 2 {
		t.Fatalf("unexpected incident-sync purpose alert policy service tier counts: %+v", purposeGroup.AlertPolicyServiceTierCounts)
	}
	purposePlatformPolicy := findCheckpointAlertPolicySummary(t, purposeGroup.AlertPolicyMatches, "platform-incident-sync")
	purposeRiskPolicy := findCheckpointAlertPolicySummary(t, purposeGroup.AlertPolicyMatches, "risk-expired-lease")
	if len(purposeGroup.AlertPolicyMatches) != 2 || purposePlatformPolicy.Severity != "critical" || purposePlatformPolicy.Checkpoints != 1 || !checkpointAlertPolicySummaryHasReason(purposePlatformPolicy, "heartbeat_after") || purposeRiskPolicy.Severity != "elevated" || purposeRiskPolicy.Checkpoints != 1 || !checkpointAlertPolicySummaryHasReason(purposeRiskPolicy, "lease_expired") {
		t.Fatalf("unexpected incident-sync purpose alert policy matches: %+v", purposeGroup.AlertPolicyMatches)
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointTopAlertPolicyRows(t *testing.T) {
	views := []gatewayPolicyIncidentHistoryCheckpointView{
		{
			Consumer:      "elevated-backlog",
			PendingEvents: 99,
			LagSeconds:    900,
			AlertSeverity: "elevated",
			AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{
				{Name: "elevated-backlog", Severity: "elevated", Reasons: []string{"min_pending"}},
			},
		},
		{
			Consumer:      "critical-heartbeat",
			AlertSeverity: "critical",
			AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{
				{Name: "critical-heartbeat", Severity: "critical", Reasons: []string{"heartbeat_after"}},
			},
		},
		{
			Consumer: "plain-pending",
		},
	}

	rows := gatewayPolicyIncidentHistoryCheckpointTopAlertPolicyRows(views, 1)
	if len(rows) != 1 || rows[0].Consumer != "critical-heartbeat" || rows[0].AlertSeverity != "critical" || len(rows[0].AlertPolicyMatches) != 1 || rows[0].AlertPolicyMatches[0].Name != "critical-heartbeat" {
		t.Fatalf("unexpected top alert policy rows: %+v", rows)
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointListOptionsMinAlertSeverity(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?min_alert_severity=ELEVATED", nil)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(req)
	if err != nil {
		t.Fatalf("expected min alert severity query to parse, got %v", err)
	}
	if options.MinAlertSeverity != "elevated" {
		t.Fatalf("expected normalized elevated severity, got %q", options.MinAlertSeverity)
	}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{AlertSeverity: "critical"}, options) {
		t.Fatalf("expected critical checkpoint to match elevated floor")
	}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{AlertSeverity: "elevated"}, options) {
		t.Fatalf("expected elevated checkpoint to match elevated floor")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{AlertSeverity: "warning"}, options) {
		t.Fatalf("expected warning checkpoint to miss elevated floor")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{}, options) {
		t.Fatalf("expected checkpoint without alert severity to miss elevated floor")
	}

	aliasReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?min_severity=critical", nil)
	aliasOptions, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(aliasReq)
	if err != nil {
		t.Fatalf("expected min severity alias to parse, got %v", err)
	}
	if aliasOptions.MinAlertSeverity != "critical" {
		t.Fatalf("expected min_severity alias to populate critical floor, got %q", aliasOptions.MinAlertSeverity)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?min_alert_severity=urgent", nil)
	if _, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(badReq); err == nil {
		t.Fatalf("expected invalid min alert severity to fail")
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointListOptionsAlertPolicy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?alert_policy=platform-incident-sync", nil)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(req)
	if err != nil {
		t.Fatalf("expected alert policy query to parse, got %v", err)
	}
	if options.AlertPolicy != "platform-incident-sync" {
		t.Fatalf("expected alert policy filter to parse, got %q", options.AlertPolicy)
	}
	matchingView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{Name: "platform-incident-sync"}}}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(matchingView, options) {
		t.Fatalf("expected checkpoint with matching alert policy to match")
	}
	nonMatchingView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{Name: "risk-backlog"}}}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(nonMatchingView, options) {
		t.Fatalf("expected checkpoint with different alert policy to miss")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{}, options) {
		t.Fatalf("expected checkpoint without alert policy matches to miss")
	}

	aliasReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?alert_policy_name=risk-backlog", nil)
	aliasOptions, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(aliasReq)
	if err != nil {
		t.Fatalf("expected alert policy alias to parse, got %v", err)
	}
	if aliasOptions.AlertPolicy != "risk-backlog" {
		t.Fatalf("expected alert policy name alias to parse, got %q", aliasOptions.AlertPolicy)
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointListOptionsAlertPolicyReason(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?alert_policy_reason=HEARTBEAT_AFTER", nil)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(req)
	if err != nil {
		t.Fatalf("expected alert policy reason query to parse, got %v", err)
	}
	if options.AlertPolicyReason != "heartbeat_after" {
		t.Fatalf("expected normalized alert policy reason, got %q", options.AlertPolicyReason)
	}
	matchingView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{Name: "platform-incident-sync", Reasons: []string{"heartbeat_after"}}}}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(matchingView, options) {
		t.Fatalf("expected checkpoint with matching alert policy reason to match")
	}
	nonMatchingView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{Name: "platform-incident-sync", Reasons: []string{"min_pending"}}}}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(nonMatchingView, options) {
		t.Fatalf("expected checkpoint with different alert policy reason to miss")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{}, options) {
		t.Fatalf("expected checkpoint without alert policy matches to miss")
	}

	aliasReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?alert_reason=status:pending", nil)
	aliasOptions, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(aliasReq)
	if err != nil {
		t.Fatalf("expected alert reason alias to parse, got %v", err)
	}
	if aliasOptions.AlertPolicyReason != "status:pending" {
		t.Fatalf("expected alert reason alias to populate status reason, got %q", aliasOptions.AlertPolicyReason)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?alert_policy_reason=status:unknown", nil)
	if _, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(badReq); err == nil {
		t.Fatalf("expected invalid alert policy reason to fail")
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointListOptionsAlertPolicyMetadata(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?escalationTeam=Platform-OnCall&service_tier=Tier-0", nil)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(req)
	if err != nil {
		t.Fatalf("expected alert policy metadata query to parse, got %v", err)
	}
	if options.EscalationTeam != "Platform-OnCall" || options.ServiceTier != "Tier-0" {
		t.Fatalf("expected metadata filters to parse, got escalation_team=%q service_tier=%q", options.EscalationTeam, options.ServiceTier)
	}
	matchingView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{
		Name:           "platform-incident-sync",
		EscalationTeam: "platform-oncall",
		ServiceTier:    "tier-0",
	}}}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(matchingView, options) {
		t.Fatalf("expected checkpoint with matching alert policy metadata to match")
	}
	nonMatchingTeamView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{
		Name:           "platform-incident-sync",
		EscalationTeam: "risk-oncall",
		ServiceTier:    "tier-0",
	}}}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(nonMatchingTeamView, options) {
		t.Fatalf("expected checkpoint with different escalation team to miss")
	}
	nonMatchingTierView := gatewayPolicyIncidentHistoryCheckpointView{AlertPolicyMatches: []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{{
		Name:           "platform-incident-sync",
		EscalationTeam: "platform-oncall",
		ServiceTier:    "tier-1",
	}}}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(nonMatchingTierView, options) {
		t.Fatalf("expected checkpoint with different service tier to miss")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{}, options) {
		t.Fatalf("expected checkpoint without alert policy metadata to miss")
	}

	aliasReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?escalation_team=platform-oncall&serviceTier=tier-0", nil)
	aliasOptions, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(aliasReq)
	if err != nil {
		t.Fatalf("expected metadata aliases to parse, got %v", err)
	}
	if aliasOptions.EscalationTeam != "platform-oncall" || aliasOptions.ServiceTier != "tier-0" {
		t.Fatalf("expected metadata aliases to parse, got escalation_team=%q service_tier=%q", aliasOptions.EscalationTeam, aliasOptions.ServiceTier)
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointListOptionsAttentionReason(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?attention_reason=HEARTBEAT_STALE", nil)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(req)
	if err != nil {
		t.Fatalf("expected attention reason query to parse, got %v", err)
	}
	if options.AttentionReason != "heartbeat_stale" {
		t.Fatalf("expected normalized attention reason, got %q", options.AttentionReason)
	}
	matchingView := gatewayPolicyIncidentHistoryCheckpointView{AttentionReasons: []string{"heartbeat_stale", "alert_policy"}}
	if !gatewayPolicyIncidentHistoryCheckpointViewMatches(matchingView, options) {
		t.Fatalf("expected checkpoint with matching attention reason to match")
	}
	nonMatchingView := gatewayPolicyIncidentHistoryCheckpointView{AttentionReasons: []string{"lease_expired"}}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(nonMatchingView, options) {
		t.Fatalf("expected checkpoint with different attention reason to miss")
	}
	if gatewayPolicyIncidentHistoryCheckpointViewMatches(gatewayPolicyIncidentHistoryCheckpointView{}, options) {
		t.Fatalf("expected checkpoint without attention reasons to miss")
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?attention_reason=custom_reason", nil)
	if _, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(badReq); err == nil {
		t.Fatalf("expected invalid attention reason to fail")
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(t *testing.T) {
	view := gatewayPolicyIncidentHistoryCheckpointView{
		Consumer:                "agent-history",
		Owner:                   "platform-guardrails",
		Purpose:                 "incident-sync",
		Status:                  "pending",
		HasPending:              true,
		PendingEvents:           3,
		LagSeconds:              180,
		LastSeenAgeSeconds:      900,
		LeaseActive:             true,
		LeaseExpiresInSeconds:   120,
		LeaseRenewalRecommended: true,
		AttentionRequired:       true,
		AttentionReasons:        []string{"pending_events"},
	}
	policies := []config.PolicyIncidentHistoryCheckpointAlertPolicy{
		{
			Name:            "platform-critical-backlog",
			Owner:           "platform-guardrails",
			Purpose:         "incident-sync",
			Severity:        "critical",
			MinPending:      2,
			RunbookURL:      "https://runbooks.example.com/iket/checkpoints/platform-critical-backlog",
			EscalationTeam:  "platform-oncall",
			ServiceTier:     "tier-0",
			BusinessImpact:  "incident automation may stall",
			RemediationHint: "restart the checkpoint worker after confirming lease ownership",
		},
		{
			Name:                    "platform-renewal-window",
			Owner:                   "platform-guardrails",
			Purpose:                 "incident-sync",
			Severity:                "elevated",
			LeaseRenewalRecommended: true,
		},
		{
			Name:     "platform-attention-marker",
			Owner:    "platform-guardrails",
			Severity: "info",
		},
		{
			Name:       "risk-backlog",
			Owner:      "risk",
			MinPending: 1,
		},
	}

	matches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(view, policies)
	if len(matches) != 3 {
		t.Fatalf("expected three checkpoint alert policy matches, got %+v", matches)
	}
	if matches[0].Name != "platform-critical-backlog" || matches[0].Severity != "critical" || len(matches[0].Reasons) != 1 || matches[0].Reasons[0] != "min_pending" {
		t.Fatalf("unexpected critical policy match: %+v", matches[0])
	}
	if matches[0].RunbookURL != "https://runbooks.example.com/iket/checkpoints/platform-critical-backlog" || matches[0].EscalationTeam != "platform-oncall" || matches[0].ServiceTier != "tier-0" || matches[0].BusinessImpact != "incident automation may stall" || matches[0].RemediationHint != "restart the checkpoint worker after confirming lease ownership" {
		t.Fatalf("unexpected critical policy metadata: %+v", matches[0])
	}
	if matches[1].Name != "platform-renewal-window" || matches[1].Severity != "elevated" || len(matches[1].Reasons) != 1 || matches[1].Reasons[0] != "lease_renewal_recommended" {
		t.Fatalf("unexpected renewal policy match: %+v", matches[1])
	}
	if matches[2].Name != "platform-attention-marker" || matches[2].Severity != "info" || len(matches[2].Reasons) != 1 || matches[2].Reasons[0] != "attention_required" {
		t.Fatalf("unexpected attention marker policy match: %+v", matches[2])
	}
	if got := gatewayPolicyIncidentHistoryCheckpointHighestAlertSeverity(matches); got != "critical" {
		t.Fatalf("expected highest severity critical, got %q", got)
	}

	renewWithinView := view
	renewWithinView.LeaseRenewalRecommended = false
	renewWithinMatches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(renewWithinView, []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
		Name:             "platform-renew-within",
		Owner:            "platform-guardrails",
		Purpose:          "incident-sync",
		Severity:         "elevated",
		LeaseRenewWithin: "5m",
	}})
	if len(renewWithinMatches) != 1 || renewWithinMatches[0].Name != "platform-renew-within" || len(renewWithinMatches[0].Reasons) != 1 || renewWithinMatches[0].Reasons[0] != "lease_renew_within" {
		t.Fatalf("unexpected lease renew-within policy match: %+v", renewWithinMatches)
	}

	notDueRenewWithinView := view
	notDueRenewWithinView.LeaseRenewalRecommended = false
	notDueRenewWithinView.LeaseExpiresInSeconds = int64((10 * time.Minute).Seconds())
	notDueRenewWithinMatches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(notDueRenewWithinView, []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
		Name:             "platform-renew-within",
		Owner:            "platform-guardrails",
		Purpose:          "incident-sync",
		Severity:         "elevated",
		LeaseRenewWithin: "5m",
	}})
	if len(notDueRenewWithinMatches) != 0 {
		t.Fatalf("lease renew-within policy matched too early: %+v", notDueRenewWithinMatches)
	}

	missingLeaseView := view
	missingLeaseView.LeaseActive = false
	missingLeaseView.LeaseExpired = false
	missingLeaseView.LeaseExpiresInSeconds = 0
	missingLeaseView.LeaseRenewalRecommended = false
	missingLeaseMatches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(missingLeaseView, []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
		Name:         "platform-missing-lease",
		Owner:        "platform-guardrails",
		Purpose:      "incident-sync",
		Severity:     "warning",
		LeaseMissing: true,
	}})
	if len(missingLeaseMatches) != 1 || missingLeaseMatches[0].Name != "platform-missing-lease" || len(missingLeaseMatches[0].Reasons) != 1 || missingLeaseMatches[0].Reasons[0] != "lease_missing" {
		t.Fatalf("unexpected missing lease policy match: %+v", missingLeaseMatches)
	}

	expiredView := view
	expiredView.PendingEvents = 0
	expiredView.HasPending = false
	expiredView.LeaseActive = false
	expiredView.LeaseRenewalRecommended = false
	expiredView.LeaseExpired = true
	expiredMatches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(expiredView, []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
		Name:         "platform-expired-lease",
		Owner:        "platform-guardrails",
		Purpose:      "incident-sync",
		Severity:     "critical",
		LeaseExpired: true,
	}})
	if len(expiredMatches) != 1 || expiredMatches[0].Name != "platform-expired-lease" || len(expiredMatches[0].Reasons) != 1 || expiredMatches[0].Reasons[0] != "lease_expired" {
		t.Fatalf("unexpected expired lease policy match: %+v", expiredMatches)
	}

	expiredMissingLeaseMatches := gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(expiredView, []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
		Name:         "platform-missing-lease",
		Owner:        "platform-guardrails",
		Purpose:      "incident-sync",
		Severity:     "warning",
		LeaseMissing: true,
	}})
	if len(expiredMissingLeaseMatches) != 0 {
		t.Fatalf("expired lease should not match missing lease policy: %+v", expiredMissingLeaseMatches)
	}
}

func TestGetGatewayPolicyIncidentHistoryCheckpointAlertPolicies(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				PolicyIncidentHistoryCheckpointAlertPolicies: []config.PolicyIncidentHistoryCheckpointAlertPolicy{
					{
						Name:            "platform-incident-sync",
						Owner:           "platform-guardrails",
						Purpose:         "incident-sync",
						Severity:        "critical",
						MinPending:      2,
						HeartbeatAfter:  "30m",
						RunbookURL:      "https://runbooks.example.com/iket/checkpoints/platform-incident-sync",
						EscalationTeam:  "platform-oncall",
						ServiceTier:     "tier-0",
						BusinessImpact:  "policy incident automation may pause",
						RemediationHint: "inspect worker heartbeat and checkpoint lease",
					},
					{
						Name:         "risk-expired-lease",
						Owner:        "risk",
						Purpose:      "incident-sync",
						Severity:     "elevated",
						LeaseExpired: true,
					},
					{
						Name:     "default-attention",
						Severity: "warning",
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create test gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithBackgroundWorkers(false))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?owner=platform-guardrails&min_alert_severity=elevated&alert_policy_reason=heartbeat_after&escalation_team=platform-oncall&serviceTier=tier-0&actionable_only=true", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint alert policy catalog, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Configured         bool                                                            `json:"configured"`
		Owner              string                                                          `json:"owner"`
		EscalationTeam     string                                                          `json:"escalation_team"`
		ServiceTier        string                                                          `json:"service_tier"`
		MinAlertSeverity   string                                                          `json:"min_alert_severity"`
		Reason             string                                                          `json:"reason"`
		ActionableOnly     bool                                                            `json:"actionable_only"`
		TotalPolicies      int                                                             `json:"total_policies"`
		MatchedPolicies    int                                                             `json:"matched_policies"`
		ReasonValues       []string                                                        `json:"reason_values"`
		LintProfileValues  []string                                                        `json:"lint_profile_values"`
		LintSeverityValues []string                                                        `json:"lint_severity_values"`
		LintFieldValues    []string                                                        `json:"lint_field_values"`
		LintReasonValues   []string                                                        `json:"lint_reason_values"`
		Summary            gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary `json:"summary"`
		Policies           []struct {
			Name            string   `json:"name"`
			Severity        string   `json:"severity"`
			SeverityRank    int      `json:"severity_rank"`
			Owner           string   `json:"owner"`
			Purpose         string   `json:"purpose"`
			RunbookURL      string   `json:"runbook_url"`
			EscalationTeam  string   `json:"escalation_team"`
			ServiceTier     string   `json:"service_tier"`
			BusinessImpact  string   `json:"business_impact"`
			RemediationHint string   `json:"remediation_hint"`
			Reasons         []string `json:"reasons"`
			MinPending      int      `json:"min_pending"`
			HeartbeatAfter  string   `json:"heartbeat_after"`
		} `json:"policies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode checkpoint alert policy catalog: %v", err)
	}
	if !payload.Configured || payload.Owner != "platform-guardrails" || payload.EscalationTeam != "platform-oncall" || payload.ServiceTier != "tier-0" || payload.MinAlertSeverity != "elevated" || payload.Reason != "heartbeat_after" || !payload.ActionableOnly || payload.TotalPolicies != 3 || payload.MatchedPolicies != 1 || len(payload.Policies) != 1 {
		t.Fatalf("unexpected checkpoint alert policy catalog response: %+v", payload)
	}
	if payload.Summary.Policies != 1 || payload.Summary.RunbookPolicies != 1 || payload.Summary.BusinessImpactPolicies != 1 || payload.Summary.RemediationHintPolicies != 1 || payload.Summary.ActionablePolicies != 1 || payload.Summary.MissingRunbookPolicies != 0 || payload.Summary.MissingBusinessImpactPolicies != 0 || payload.Summary.MissingRemediationHintPolicies != 0 || checkpointCountBucketCount(payload.Summary.SeverityCounts, "critical") != 1 || checkpointCountBucketCount(payload.Summary.OwnerCounts, "platform-guardrails") != 1 || checkpointCountBucketCount(payload.Summary.PurposeCounts, "incident-sync") != 1 || checkpointCountBucketCount(payload.Summary.EscalationTeamCounts, "platform-oncall") != 1 || checkpointCountBucketCount(payload.Summary.ServiceTierCounts, "tier-0") != 1 || checkpointCountBucketCount(payload.Summary.ReasonCounts, "min_pending") != 1 || checkpointCountBucketCount(payload.Summary.ReasonCounts, "heartbeat_after") != 1 {
		t.Fatalf("unexpected filtered checkpoint alert policy catalog summary: %+v", payload.Summary)
	}
	policy := payload.Policies[0]
	if policy.Name != "platform-incident-sync" || policy.Severity != "critical" || policy.SeverityRank != 4 || policy.Owner != "platform-guardrails" || policy.Purpose != "incident-sync" || policy.MinPending != 2 || policy.HeartbeatAfter != "30m" {
		t.Fatalf("unexpected checkpoint alert policy row: %+v", policy)
	}
	if policy.RunbookURL != "https://runbooks.example.com/iket/checkpoints/platform-incident-sync" || policy.EscalationTeam != "platform-oncall" || policy.ServiceTier != "tier-0" || policy.BusinessImpact != "policy incident automation may pause" || policy.RemediationHint != "inspect worker heartbeat and checkpoint lease" {
		t.Fatalf("unexpected checkpoint alert policy metadata: %+v", policy)
	}
	if !stringSliceContainsTrimmed(policy.Reasons, "min_pending") || !stringSliceContainsTrimmed(policy.Reasons, "heartbeat_missing") || !stringSliceContainsTrimmed(policy.Reasons, "heartbeat_after") {
		t.Fatalf("expected derived filterable reasons on checkpoint alert policy row, got %+v", policy.Reasons)
	}
	if !stringSliceContainsTrimmed(payload.ReasonValues, "attention_required") || !stringSliceContainsTrimmed(payload.ReasonValues, "status:pending") {
		t.Fatalf("expected discoverable reason values, got %+v", payload.ReasonValues)
	}
	if !stringSliceContainsTrimmed(payload.LintProfileValues, "all") || !stringSliceContainsTrimmed(payload.LintProfileValues, "actionability") || !stringSliceContainsTrimmed(payload.LintProfileValues, "routing") {
		t.Fatalf("expected discoverable lint profile values, got %+v", payload.LintProfileValues)
	}
	if !stringSliceContainsTrimmed(payload.LintSeverityValues, "warning") || !stringSliceContainsTrimmed(payload.LintSeverityValues, "error") {
		t.Fatalf("expected discoverable lint severity values, got %+v", payload.LintSeverityValues)
	}
	if !stringSliceContainsTrimmed(payload.LintFieldValues, "runbook_url") || !stringSliceContainsTrimmed(payload.LintFieldValues, "escalation_team") {
		t.Fatalf("expected discoverable lint field values, got %+v", payload.LintFieldValues)
	}
	if !stringSliceContainsTrimmed(payload.LintReasonValues, "missing_runbook") || !stringSliceContainsTrimmed(payload.LintReasonValues, "missing_escalation_team") {
		t.Fatalf("expected discoverable lint reason values, got %+v", payload.LintReasonValues)
	}

	allReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies", nil)
	allResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(allResp, allReq)
	if allResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for full checkpoint alert policy catalog, got %d: %s", allResp.Code, allResp.Body.String())
	}
	var allPayload struct {
		MatchedPolicies int                                                             `json:"matched_policies"`
		Summary         gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary `json:"summary"`
	}
	if err := json.NewDecoder(allResp.Body).Decode(&allPayload); err != nil {
		t.Fatalf("failed to decode full checkpoint alert policy catalog: %v", err)
	}
	if allPayload.MatchedPolicies != 3 || allPayload.Summary.Policies != 3 || allPayload.Summary.MissingOwnerPolicies != 1 || allPayload.Summary.MissingPurposePolicies != 1 || allPayload.Summary.MissingEscalationTeamPolicies != 2 || allPayload.Summary.MissingServiceTierPolicies != 2 || allPayload.Summary.RunbookPolicies != 1 || allPayload.Summary.BusinessImpactPolicies != 1 || allPayload.Summary.RemediationHintPolicies != 1 || allPayload.Summary.ActionablePolicies != 1 || allPayload.Summary.MissingRunbookPolicies != 2 || allPayload.Summary.MissingBusinessImpactPolicies != 2 || allPayload.Summary.MissingRemediationHintPolicies != 2 {
		t.Fatalf("unexpected full checkpoint alert policy catalog summary counts: %+v", allPayload.Summary)
	}
	if checkpointCountBucketCount(allPayload.Summary.SeverityCounts, "critical") != 1 || checkpointCountBucketCount(allPayload.Summary.SeverityCounts, "elevated") != 1 || checkpointCountBucketCount(allPayload.Summary.SeverityCounts, "warning") != 1 {
		t.Fatalf("unexpected full checkpoint alert policy severity summary: %+v", allPayload.Summary.SeverityCounts)
	}
	if checkpointCountBucketCount(allPayload.Summary.OwnerCounts, "platform-guardrails") != 1 || checkpointCountBucketCount(allPayload.Summary.OwnerCounts, "risk") != 1 || checkpointCountBucketCount(allPayload.Summary.PurposeCounts, "incident-sync") != 2 {
		t.Fatalf("unexpected full checkpoint alert policy ownership summary: owners=%+v purposes=%+v", allPayload.Summary.OwnerCounts, allPayload.Summary.PurposeCounts)
	}
	if checkpointCountBucketCount(allPayload.Summary.EscalationTeamCounts, "platform-oncall") != 1 || checkpointCountBucketCount(allPayload.Summary.ServiceTierCounts, "tier-0") != 1 {
		t.Fatalf("unexpected full checkpoint alert policy metadata summary: teams=%+v tiers=%+v", allPayload.Summary.EscalationTeamCounts, allPayload.Summary.ServiceTierCounts)
	}
	if checkpointCountBucketCount(allPayload.Summary.ReasonCounts, "heartbeat_after") != 1 || checkpointCountBucketCount(allPayload.Summary.ReasonCounts, "lease_expired") != 1 || checkpointCountBucketCount(allPayload.Summary.ReasonCounts, "attention_required") != 1 {
		t.Fatalf("unexpected full checkpoint alert policy reason summary: %+v", allPayload.Summary.ReasonCounts)
	}

	lintReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true", nil)
	lintResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(lintResp, lintReq)
	if lintResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint alert policy lint catalog, got %d: %s", lintResp.Code, lintResp.Body.String())
	}
	var lintPayload struct {
		LintEnabled bool                                                         `json:"lint_enabled"`
		FailOnLint  bool                                                         `json:"fail_on_lint"`
		LintPassed  bool                                                         `json:"lint_passed"`
		Lint        gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint `json:"lint"`
	}
	if err := json.NewDecoder(lintResp.Body).Decode(&lintPayload); err != nil {
		t.Fatalf("failed to decode checkpoint alert policy lint catalog: %v", err)
	}
	if !lintPayload.LintEnabled || lintPayload.FailOnLint || lintPayload.LintPassed || lintPayload.Lint.Passed || lintPayload.Lint.FindingCount != 12 || lintPayload.Lint.ReturnedFindings != 12 || lintPayload.Lint.Truncated || lintPayload.Lint.ErrorCount != 7 || lintPayload.Lint.WarningCount != 5 {
		t.Fatalf("unexpected checkpoint alert policy lint payload: %+v", lintPayload)
	}
	if checkpointCountBucketCount(lintPayload.Lint.SeverityCounts, "error") != 7 || checkpointCountBucketCount(lintPayload.Lint.SeverityCounts, "warning") != 5 {
		t.Fatalf("unexpected checkpoint alert policy lint severity summary: %+v", lintPayload.Lint.SeverityCounts)
	}
	if checkpointCountBucketCount(lintPayload.Lint.FieldCounts, "runbook_url") != 2 || checkpointCountBucketCount(lintPayload.Lint.FieldCounts, "business_impact") != 2 || checkpointCountBucketCount(lintPayload.Lint.FieldCounts, "owner") != 1 {
		t.Fatalf("unexpected checkpoint alert policy lint field summary: %+v", lintPayload.Lint.FieldCounts)
	}
	if checkpointCountBucketCount(lintPayload.Lint.ReasonCounts, "missing_runbook") != 2 || checkpointCountBucketCount(lintPayload.Lint.ReasonCounts, "missing_business_impact") != 2 || checkpointCountBucketCount(lintPayload.Lint.ReasonCounts, "missing_owner") != 1 {
		t.Fatalf("unexpected checkpoint alert policy lint reason summary: %+v", lintPayload.Lint.ReasonCounts)
	}
	if checkpointCountBucketCount(lintPayload.Lint.PolicyCounts, "default-attention") != 7 || checkpointCountBucketCount(lintPayload.Lint.PolicyCounts, "risk-expired-lease") != 5 {
		t.Fatalf("unexpected checkpoint alert policy lint policy summary: %+v", lintPayload.Lint.PolicyCounts)
	}
	if !checkpointAlertPolicyLintHasFinding(lintPayload.Lint, "risk-expired-lease", "runbook_url", "missing_runbook", "error") {
		t.Fatalf("expected risk-expired-lease missing runbook lint finding, got %+v", lintPayload.Lint.Findings)
	}
	if !checkpointAlertPolicyLintHasFinding(lintPayload.Lint, "default-attention", "owner", "missing_owner", "error") {
		t.Fatalf("expected default-attention missing owner lint finding, got %+v", lintPayload.Lint.Findings)
	}

	filteredLintReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_field=runbook_url&lint_reason=missing_runbook", nil)
	filteredLintResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(filteredLintResp, filteredLintReq)
	if filteredLintResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for filtered checkpoint alert policy lint catalog, got %d: %s", filteredLintResp.Code, filteredLintResp.Body.String())
	}
	var filteredLintPayload struct {
		LintFields  []string                                                     `json:"lint_fields"`
		LintReasons []string                                                     `json:"lint_reasons"`
		Lint        gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint `json:"lint"`
	}
	if err := json.NewDecoder(filteredLintResp.Body).Decode(&filteredLintPayload); err != nil {
		t.Fatalf("failed to decode filtered checkpoint alert policy lint catalog: %v", err)
	}
	if len(filteredLintPayload.LintFields) != 1 || filteredLintPayload.LintFields[0] != "runbook_url" || len(filteredLintPayload.LintReasons) != 1 || filteredLintPayload.LintReasons[0] != "missing_runbook" {
		t.Fatalf("unexpected filtered checkpoint alert policy lint filters: %+v", filteredLintPayload)
	}
	if len(filteredLintPayload.Lint.FieldFilters) != 1 || filteredLintPayload.Lint.FieldFilters[0] != "runbook_url" || len(filteredLintPayload.Lint.ReasonFilters) != 1 || filteredLintPayload.Lint.ReasonFilters[0] != "missing_runbook" || filteredLintPayload.Lint.FindingCount != 2 || filteredLintPayload.Lint.ReturnedFindings != 2 || filteredLintPayload.Lint.ErrorCount != 2 || filteredLintPayload.Lint.WarningCount != 0 {
		t.Fatalf("unexpected filtered checkpoint alert policy lint payload: %+v", filteredLintPayload.Lint)
	}
	if checkpointCountBucketCount(filteredLintPayload.Lint.FieldCounts, "runbook_url") != 2 || len(filteredLintPayload.Lint.FieldCounts) != 1 || checkpointCountBucketCount(filteredLintPayload.Lint.ReasonCounts, "missing_runbook") != 2 || len(filteredLintPayload.Lint.ReasonCounts) != 1 {
		t.Fatalf("unexpected filtered checkpoint alert policy lint summaries: fields=%+v reasons=%+v", filteredLintPayload.Lint.FieldCounts, filteredLintPayload.Lint.ReasonCounts)
	}

	profileLintReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_profile=actionability", nil)
	profileLintResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(profileLintResp, profileLintReq)
	if profileLintResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for profile checkpoint alert policy lint catalog, got %d: %s", profileLintResp.Code, profileLintResp.Body.String())
	}
	var profileLintPayload struct {
		LintProfile string                                                       `json:"lint_profile"`
		LintFields  []string                                                     `json:"lint_fields"`
		Lint        gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint `json:"lint"`
	}
	if err := json.NewDecoder(profileLintResp.Body).Decode(&profileLintPayload); err != nil {
		t.Fatalf("failed to decode profile checkpoint alert policy lint catalog: %v", err)
	}
	if profileLintPayload.LintProfile != "actionability" || profileLintPayload.Lint.Profile != "actionability" || profileLintPayload.Lint.FindingCount != 6 || profileLintPayload.Lint.ErrorCount != 4 || profileLintPayload.Lint.WarningCount != 2 {
		t.Fatalf("unexpected profile checkpoint alert policy lint payload: %+v", profileLintPayload)
	}
	if !stringSliceContainsTrimmed(profileLintPayload.LintFields, "runbook_url") || !stringSliceContainsTrimmed(profileLintPayload.LintFields, "business_impact") || !stringSliceContainsTrimmed(profileLintPayload.LintFields, "remediation_hint") {
		t.Fatalf("expected actionability profile lint fields, got %+v", profileLintPayload.LintFields)
	}
	if checkpointCountBucketCount(profileLintPayload.Lint.FieldCounts, "runbook_url") != 2 || checkpointCountBucketCount(profileLintPayload.Lint.FieldCounts, "business_impact") != 2 || checkpointCountBucketCount(profileLintPayload.Lint.FieldCounts, "remediation_hint") != 2 {
		t.Fatalf("unexpected actionability profile lint field summary: %+v", profileLintPayload.Lint.FieldCounts)
	}

	limitedLintReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_limit=3", nil)
	limitedLintResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(limitedLintResp, limitedLintReq)
	if limitedLintResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for limited checkpoint alert policy lint catalog, got %d: %s", limitedLintResp.Code, limitedLintResp.Body.String())
	}
	var limitedLintPayload struct {
		LintLimit int                                                          `json:"lint_limit"`
		Lint      gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint `json:"lint"`
	}
	if err := json.NewDecoder(limitedLintResp.Body).Decode(&limitedLintPayload); err != nil {
		t.Fatalf("failed to decode limited checkpoint alert policy lint catalog: %v", err)
	}
	if limitedLintPayload.LintLimit != 3 || limitedLintPayload.Lint.Limit != 3 || limitedLintPayload.Lint.FindingCount != 12 || limitedLintPayload.Lint.ReturnedFindings != 3 || !limitedLintPayload.Lint.Truncated || len(limitedLintPayload.Lint.Findings) != 3 || limitedLintPayload.Lint.ErrorCount != 7 || limitedLintPayload.Lint.WarningCount != 5 {
		t.Fatalf("unexpected limited checkpoint alert policy lint payload: %+v", limitedLintPayload)
	}
	if checkpointCountBucketCount(limitedLintPayload.Lint.PolicyCounts, "default-attention") != 7 || checkpointCountBucketCount(limitedLintPayload.Lint.PolicyCounts, "risk-expired-lease") != 5 {
		t.Fatalf("expected limited lint counts to include all findings, got %+v", limitedLintPayload.Lint.PolicyCounts)
	}

	failLintReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?fail_on_lint=true", nil)
	failLintResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(failLintResp, failLintReq)
	if failLintResp.Code != http.StatusConflict {
		t.Fatalf("expected fail_on_lint checkpoint alert policy catalog to return 409, got %d: %s", failLintResp.Code, failLintResp.Body.String())
	}
	var failLintPayload ErrorResponse
	if err := json.NewDecoder(failLintResp.Body).Decode(&failLintPayload); err != nil {
		t.Fatalf("failed to decode checkpoint alert policy lint failure: %v", err)
	}
	if failLintPayload.Error.Code != coreerrors.CodeConflict || failLintPayload.Error.Message != "Checkpoint alert policy catalog lint failed" || failLintPayload.Error.Details["lint"] == nil {
		t.Fatalf("unexpected checkpoint alert policy lint failure payload: %+v", failLintPayload)
	}

	missingReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?missing_actionability_only=true&missing_runbook_only=true", nil)
	missingResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(missingResp, missingReq)
	if missingResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for missing-actionability checkpoint alert policy catalog, got %d: %s", missingResp.Code, missingResp.Body.String())
	}
	var missingPayload struct {
		MissingActionabilityOnly bool                                                            `json:"missing_actionability_only"`
		MissingRunbookOnly       bool                                                            `json:"missing_runbook_only"`
		MatchedPolicies          int                                                             `json:"matched_policies"`
		Summary                  gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary `json:"summary"`
		Policies                 []struct {
			Name string `json:"name"`
		} `json:"policies"`
	}
	if err := json.NewDecoder(missingResp.Body).Decode(&missingPayload); err != nil {
		t.Fatalf("failed to decode missing-actionability checkpoint alert policy catalog: %v", err)
	}
	if !missingPayload.MissingActionabilityOnly || !missingPayload.MissingRunbookOnly || missingPayload.MatchedPolicies != 2 || missingPayload.Summary.Policies != 2 || missingPayload.Summary.ActionablePolicies != 0 || missingPayload.Summary.MissingRunbookPolicies != 2 || len(missingPayload.Policies) != 2 {
		t.Fatalf("unexpected missing-actionability checkpoint alert policy catalog: %+v", missingPayload)
	}
	if missingPayload.Policies[0].Name != "risk-expired-lease" || missingPayload.Policies[1].Name != "default-attention" {
		t.Fatalf("unexpected missing-actionability checkpoint alert policy order: %+v", missingPayload.Policies)
	}

	conflictReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?actionable_only=true&missing_actionability_only=true", nil)
	conflictResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(conflictResp, conflictReq)
	if conflictResp.Code != http.StatusBadRequest {
		t.Fatalf("expected conflicting actionability filters to return 400, got %d", conflictResp.Code)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?alert_policy_reason=status:unknown", nil)
	badResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badResp, badReq)
	if badResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad alert policy reason to return 400, got %d", badResp.Code)
	}

	badLimitReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_limit=-1", nil)
	badLimitResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badLimitResp, badLimitReq)
	if badLimitResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad lint limit to return 400, got %d", badLimitResp.Code)
	}

	badFieldReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_field=runbook", nil)
	badFieldResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badFieldResp, badFieldReq)
	if badFieldResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad lint field to return 400, got %d", badFieldResp.Code)
	}

	badProfileReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_profile=ops", nil)
	badProfileResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badProfileResp, badProfileReq)
	if badProfileResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad lint profile to return 400, got %d", badProfileResp.Code)
	}

	badReasonReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_reason=missing_runbok", nil)
	badReasonResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badReasonResp, badReasonReq)
	if badReasonResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad lint reason to return 400, got %d", badReasonResp.Code)
	}
}

func TestGatewayPolicyIncidentHistoryCheckpointAlertPolicyLintSeverityGates(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				PolicyIncidentHistoryCheckpointAlertPolicies: []config.PolicyIncidentHistoryCheckpointAlertPolicy{
					{
						Name:            "warning-only",
						Owner:           "platform-guardrails",
						Severity:        "warning",
						MinPending:      1,
						RunbookURL:      "https://runbooks.example.com/iket/checkpoints/warning-only",
						EscalationTeam:  "platform-oncall",
						RemediationHint: "inspect checkpoint ownership and backlog",
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create test gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithBackgroundWorkers(false))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_min_severity=warning&fail_on_lint_min_severity=error", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for warning lint with errors-only gate, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		LintMinSeverity       string                                                       `json:"lint_min_severity"`
		FailOnLintMinSeverity string                                                       `json:"fail_on_lint_min_severity"`
		LintPassed            bool                                                         `json:"lint_passed"`
		FailOnLintPassed      bool                                                         `json:"fail_on_lint_passed"`
		Lint                  gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint `json:"lint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode warning lint catalog: %v", err)
	}
	if payload.LintMinSeverity != "warning" || payload.FailOnLintMinSeverity != "error" || payload.LintPassed || !payload.FailOnLintPassed || payload.Lint.MinSeverity != "warning" || payload.Lint.Passed || payload.Lint.FindingCount != 3 || payload.Lint.ErrorCount != 0 || payload.Lint.WarningCount != 3 {
		t.Fatalf("unexpected warning lint severity gate payload: %+v", payload)
	}
	if checkpointCountBucketCount(payload.Lint.SeverityCounts, "warning") != 3 || checkpointCountBucketCount(payload.Lint.FieldCounts, "purpose") != 1 || checkpointCountBucketCount(payload.Lint.FieldCounts, "service_tier") != 1 || checkpointCountBucketCount(payload.Lint.FieldCounts, "business_impact") != 1 {
		t.Fatalf("unexpected warning lint severity gate summaries: %+v", payload.Lint)
	}

	failReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?fail_on_lint=true&fail_on_lint_min_severity=error", nil)
	failResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(failResp, failReq)
	if failResp.Code != http.StatusOK {
		t.Fatalf("expected errors-only fail_on_lint gate to pass warning-only catalog, got %d: %s", failResp.Code, failResp.Body.String())
	}

	strictReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?fail_on_lint=true", nil)
	strictResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(strictResp, strictReq)
	if strictResp.Code != http.StatusConflict {
		t.Fatalf("expected default fail_on_lint gate to fail warning-only catalog, got %d: %s", strictResp.Code, strictResp.Body.String())
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies?lint=true&lint_min_severity=notice", nil)
	badResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(badResp, badReq)
	if badResp.Code != http.StatusBadRequest {
		t.Fatalf("expected bad lint severity to return 400, got %d", badResp.Code)
	}
}

func TestPolicyIncidentHistoryCheckpointLeaseLifecycle(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	collector := metricspkg.NewCollector()
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create test gateway: %v", err)
	}
	store := FileAdminStore{BaseDir: t.TempDir()}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))

	occurredAt := time.Now().UTC().Add(-2 * time.Minute)
	record := gatewayPolicyIncidentHistoryRecord{
		Version:    1,
		IncidentID: "inc-lease",
		Action:     "opened",
		Event:      "gateway.policy_alert_opened",
		OccurredAt: occurredAt,
		RecordedAt: occurredAt,
	}
	record.EventID = gatewayPolicyIncidentHistoryEventID(record)
	if !api.saveGatewayPolicyIncidentHistoryRecord(record) {
		t.Fatalf("expected policy incident history record to persist")
	}

	claimReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=worker-a&lease_ttl=10m&owner=platform-guardrails&purpose=incident-sync", nil)
	claimResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(claimResp, claimReq)
	if claimResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease claim, got %d: %s", claimResp.Code, claimResp.Body.String())
	}
	var claimPayload struct {
		Checkpoint                string    `json:"checkpoint"`
		CheckpointStoreConfigured bool      `json:"checkpoint_store_configured"`
		Found                     bool      `json:"found"`
		Created                   bool      `json:"created"`
		LeaseAcquired             bool      `json:"lease_acquired"`
		LeaseRenewed              bool      `json:"lease_renewed"`
		LeaseOwner                string    `json:"lease_owner"`
		LeaseToken                string    `json:"lease_token"`
		LeaseTokenHash            string    `json:"lease_token_hash"`
		LeaseUntil                time.Time `json:"lease_until"`
		LeaseActive               bool      `json:"lease_active"`
		LeaseTTLSeconds           int64     `json:"lease_ttl_seconds"`
		Owner                     string    `json:"owner"`
		Purpose                   string    `json:"purpose"`
	}
	if err := json.Unmarshal(claimResp.Body.Bytes(), &claimPayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease claim: %v", err)
	}
	if claimPayload.Checkpoint != "agent-history" || !claimPayload.CheckpointStoreConfigured || claimPayload.Found || !claimPayload.Created || !claimPayload.LeaseAcquired || claimPayload.LeaseRenewed || claimPayload.LeaseOwner != "worker-a" || claimPayload.LeaseToken == "" || claimPayload.LeaseTokenHash == "" || claimPayload.LeaseUntil.IsZero() || !claimPayload.LeaseActive || claimPayload.LeaseTTLSeconds != int64((10*time.Minute).Seconds()) || claimPayload.Owner != "platform-guardrails" || claimPayload.Purpose != "incident-sync" {
		t.Fatalf("unexpected checkpoint lease claim payload: %+v", claimPayload)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history", nil)
	listResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(listResp, listReq)
	if listResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease list, got %d: %s", listResp.Code, listResp.Body.String())
	}
	var listPayload struct {
		Summary struct {
			ActiveLeases  int `json:"active_leases"`
			ExpiredLeases int `json:"expired_leases"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer              string    `json:"consumer"`
			LeaseOwner            string    `json:"lease_owner"`
			LeaseToken            string    `json:"lease_token"`
			LeaseTokenHash        string    `json:"lease_token_hash"`
			LeaseUntil            time.Time `json:"lease_until"`
			LeaseActive           bool      `json:"lease_active"`
			LeaseExpired          bool      `json:"lease_expired"`
			LeaseExpiresInSeconds int64     `json:"lease_expires_in_seconds"`
			AttentionRequired     bool      `json:"attention_required"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(listResp.Body.Bytes(), &listPayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease list: %v", err)
	}
	if listPayload.Summary.ActiveLeases != 1 || listPayload.Summary.ExpiredLeases != 0 || len(listPayload.Checkpoints) != 1 || listPayload.Checkpoints[0].Consumer != "agent-history" || listPayload.Checkpoints[0].LeaseOwner != "worker-a" || listPayload.Checkpoints[0].LeaseToken != "" || listPayload.Checkpoints[0].LeaseTokenHash != claimPayload.LeaseTokenHash || listPayload.Checkpoints[0].LeaseUntil.IsZero() || !listPayload.Checkpoints[0].LeaseActive || listPayload.Checkpoints[0].LeaseExpired || listPayload.Checkpoints[0].LeaseExpiresInSeconds <= 0 {
		t.Fatalf("unexpected checkpoint lease list payload: %+v", listPayload)
	}

	filteredLeaseReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?lease_owner=worker-a&leased_only=true&active_lease_only=true", nil)
	filteredLeaseResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(filteredLeaseResp, filteredLeaseReq)
	if filteredLeaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for active lease checkpoint filter, got %d: %s", filteredLeaseResp.Code, filteredLeaseResp.Body.String())
	}
	var filteredLeasePayload struct {
		LeaseOwner         string `json:"lease_owner"`
		LeasedOnly         bool   `json:"leased_only"`
		ActiveLeaseOnly    bool   `json:"active_lease_only"`
		ExpiredLeaseOnly   bool   `json:"expired_lease_only"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Checkpoints        []struct {
			Consumer    string `json:"consumer"`
			LeaseOwner  string `json:"lease_owner"`
			LeaseActive bool   `json:"lease_active"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(filteredLeaseResp.Body.Bytes(), &filteredLeasePayload); err != nil {
		t.Fatalf("failed to decode active lease checkpoint filter: %v", err)
	}
	if filteredLeasePayload.LeaseOwner != "worker-a" || !filteredLeasePayload.LeasedOnly || !filteredLeasePayload.ActiveLeaseOnly || filteredLeasePayload.ExpiredLeaseOnly || filteredLeasePayload.MatchedCheckpoints != 1 || len(filteredLeasePayload.Checkpoints) != 1 || filteredLeasePayload.Checkpoints[0].Consumer != "agent-history" || filteredLeasePayload.Checkpoints[0].LeaseOwner != "worker-a" || !filteredLeasePayload.Checkpoints[0].LeaseActive {
		t.Fatalf("unexpected active lease checkpoint filter payload: %+v", filteredLeasePayload)
	}

	renewalRecommendedReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?lease_owner=worker-a&lease_renew_within=30m&lease_renewal_recommended_only=true", nil)
	renewalRecommendedResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(renewalRecommendedResp, renewalRecommendedReq)
	if renewalRecommendedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for lease renewal recommendation filter, got %d: %s", renewalRecommendedResp.Code, renewalRecommendedResp.Body.String())
	}
	var renewalRecommendedPayload struct {
		LeaseOwner                  string `json:"lease_owner"`
		LeaseRenewWithin            string `json:"lease_renew_within"`
		LeaseRenewalRecommendedOnly bool   `json:"lease_renewal_recommended_only"`
		MatchedCheckpoints          int    `json:"matched_checkpoints"`
		Summary                     struct {
			LeaseRenewalRecommendedCheckpoints int  `json:"lease_renewal_recommended_checkpoints"`
			AttentionRequired                  bool `json:"attention_required"`
			OwnerSummary                       []struct {
				Value                              string `json:"value"`
				LeaseRenewalRecommendedCheckpoints int    `json:"lease_renewal_recommended_checkpoints"`
			} `json:"owner_summary"`
			PurposeSummary []struct {
				Value                              string `json:"value"`
				LeaseRenewalRecommendedCheckpoints int    `json:"lease_renewal_recommended_checkpoints"`
			} `json:"purpose_summary"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer                string   `json:"consumer"`
			LeaseOwner              string   `json:"lease_owner"`
			LeaseRenewalRecommended bool     `json:"lease_renewal_recommended"`
			AttentionRequired       bool     `json:"attention_required"`
			AttentionReasons        []string `json:"attention_reasons"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(renewalRecommendedResp.Body.Bytes(), &renewalRecommendedPayload); err != nil {
		t.Fatalf("failed to decode lease renewal recommendation filter: %v", err)
	}
	if renewalRecommendedPayload.LeaseOwner != "worker-a" || renewalRecommendedPayload.LeaseRenewWithin != "30m" || !renewalRecommendedPayload.LeaseRenewalRecommendedOnly || renewalRecommendedPayload.MatchedCheckpoints != 1 || renewalRecommendedPayload.Summary.LeaseRenewalRecommendedCheckpoints != 1 || len(renewalRecommendedPayload.Checkpoints) != 1 || renewalRecommendedPayload.Checkpoints[0].Consumer != "agent-history" || renewalRecommendedPayload.Checkpoints[0].LeaseOwner != "worker-a" || !renewalRecommendedPayload.Checkpoints[0].LeaseRenewalRecommended || !renewalRecommendedPayload.Checkpoints[0].AttentionRequired || !strings.Contains(strings.Join(renewalRecommendedPayload.Checkpoints[0].AttentionReasons, ","), "lease_renewal_recommended") {
		t.Fatalf("unexpected lease renewal recommendation filter payload: %+v", renewalRecommendedPayload)
	}

	renewalSummaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/summary?lease_owner=worker-a&lease_renew_within=30m&lease_renewal_recommended_only=true&top=1", nil)
	renewalSummaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointSummary(renewalSummaryResp, renewalSummaryReq)
	if renewalSummaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for lease renewal recommendation summary, got %d: %s", renewalSummaryResp.Code, renewalSummaryResp.Body.String())
	}
	var renewalSummaryPayload struct {
		LeaseOwner                  string `json:"lease_owner"`
		LeaseRenewWithin            string `json:"lease_renew_within"`
		LeaseRenewalRecommendedOnly bool   `json:"lease_renewal_recommended_only"`
		Top                         int    `json:"top"`
		MatchedCheckpoints          int    `json:"matched_checkpoints"`
		Summary                     struct {
			LeaseRenewalRecommendedCheckpoints int  `json:"lease_renewal_recommended_checkpoints"`
			AttentionRequired                  bool `json:"attention_required"`
			OwnerSummary                       []struct {
				Value                              string `json:"value"`
				LeaseRenewalRecommendedCheckpoints int    `json:"lease_renewal_recommended_checkpoints"`
			} `json:"owner_summary"`
			PurposeSummary []struct {
				Value                              string `json:"value"`
				LeaseRenewalRecommendedCheckpoints int    `json:"lease_renewal_recommended_checkpoints"`
			} `json:"purpose_summary"`
		} `json:"summary"`
		TopLeaseRenewalCheckpoints []struct {
			Consumer                string   `json:"consumer"`
			LeaseOwner              string   `json:"lease_owner"`
			LeaseTokenHash          string   `json:"lease_token_hash"`
			LeaseActive             bool     `json:"lease_active"`
			LeaseExpiresInSeconds   int64    `json:"lease_expires_in_seconds"`
			LeaseRenewalRecommended bool     `json:"lease_renewal_recommended"`
			AttentionRequired       bool     `json:"attention_required"`
			AttentionReasons        []string `json:"attention_reasons"`
		} `json:"top_lease_renewal_checkpoints"`
	}
	if err := json.Unmarshal(renewalSummaryResp.Body.Bytes(), &renewalSummaryPayload); err != nil {
		t.Fatalf("failed to decode lease renewal recommendation summary: %v", err)
	}
	if renewalSummaryPayload.LeaseOwner != "worker-a" || renewalSummaryPayload.LeaseRenewWithin != "30m" || !renewalSummaryPayload.LeaseRenewalRecommendedOnly || renewalSummaryPayload.Top != 1 || renewalSummaryPayload.MatchedCheckpoints != 1 || renewalSummaryPayload.Summary.LeaseRenewalRecommendedCheckpoints != 1 || !renewalSummaryPayload.Summary.AttentionRequired || len(renewalSummaryPayload.TopLeaseRenewalCheckpoints) != 1 {
		t.Fatalf("unexpected lease renewal recommendation summary payload: %+v", renewalSummaryPayload)
	}
	if len(renewalSummaryPayload.Summary.OwnerSummary) != 1 || renewalSummaryPayload.Summary.OwnerSummary[0].Value != "platform-guardrails" || renewalSummaryPayload.Summary.OwnerSummary[0].LeaseRenewalRecommendedCheckpoints != 1 {
		t.Fatalf("unexpected lease renewal owner summary: %+v", renewalSummaryPayload.Summary.OwnerSummary)
	}
	if len(renewalSummaryPayload.Summary.PurposeSummary) != 1 || renewalSummaryPayload.Summary.PurposeSummary[0].Value != "incident-sync" || renewalSummaryPayload.Summary.PurposeSummary[0].LeaseRenewalRecommendedCheckpoints != 1 {
		t.Fatalf("unexpected lease renewal purpose summary: %+v", renewalSummaryPayload.Summary.PurposeSummary)
	}
	topRenewal := renewalSummaryPayload.TopLeaseRenewalCheckpoints[0]
	if topRenewal.Consumer != "agent-history" || topRenewal.LeaseOwner != "worker-a" || topRenewal.LeaseTokenHash != claimPayload.LeaseTokenHash || !topRenewal.LeaseActive || topRenewal.LeaseExpiresInSeconds <= 0 || topRenewal.LeaseExpiresInSeconds > int64((10*time.Minute).Seconds()) || !topRenewal.LeaseRenewalRecommended || !topRenewal.AttentionRequired || !strings.Contains(strings.Join(topRenewal.AttentionReasons, ","), "lease_renewal_recommended") {
		t.Fatalf("unexpected top lease renewal checkpoint row: %+v", topRenewal)
	}

	checkpointMetricHash := gatewayPolicyIncidentHistoryCheckpointConsumerHash("agent-history")
	leaseMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(leaseMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	leaseMetricBody := leaseMetricResp.Body.String()
	for _, want := range []string{
		`gateway_policy_incident_history_checkpoint_lease_active{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_lease_missing{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lease_expired{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lease_renewal_recommended{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_lease_expires_in_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
	} {
		if !strings.Contains(leaseMetricBody, want) {
			t.Fatalf("expected checkpoint lease metric %q in:\n%s", want, leaseMetricBody)
		}
	}

	renewalNotifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/notify?lease_owner=worker-a&lease_renew_within=30m&lease_renewal_recommended_only=true&dry_run=true&max_checkpoints=1", nil)
	renewalNotifyResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentHistoryCheckpointAttention(renewalNotifyResp, renewalNotifyReq)
	if renewalNotifyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for lease renewal recommendation notify dry-run, got %d: %s", renewalNotifyResp.Code, renewalNotifyResp.Body.String())
	}
	var renewalNotifyPayload struct {
		DryRun                    bool `json:"dry_run"`
		AttentionCheckpointCount  int  `json:"attention_checkpoint_count"`
		WouldDigestEventCount     int  `json:"would_digest_event_count"`
		WouldCheckpointEventCount int  `json:"would_checkpoint_event_count"`
		DigestDeliveries          int  `json:"digest_deliveries"`
		CheckpointDeliveries      int  `json:"checkpoint_deliveries"`
		AttentionWouldNotify      bool `json:"attention_would_notify"`
		Summary                   struct {
			LeaseRenewalRecommendedCheckpoints int `json:"lease_renewal_recommended_checkpoints"`
		} `json:"summary"`
		TopLeaseRenewalCheckpoints []struct {
			Consumer                string `json:"consumer"`
			LeaseOwner              string `json:"lease_owner"`
			LeaseTokenHash          string `json:"lease_token_hash"`
			LeaseRenewalRecommended bool   `json:"lease_renewal_recommended"`
		} `json:"top_lease_renewal_checkpoints"`
	}
	if err := json.Unmarshal(renewalNotifyResp.Body.Bytes(), &renewalNotifyPayload); err != nil {
		t.Fatalf("failed to decode lease renewal recommendation notify dry-run: %v", err)
	}
	if !renewalNotifyPayload.DryRun || renewalNotifyPayload.AttentionCheckpointCount != 1 || renewalNotifyPayload.WouldDigestEventCount != 1 || renewalNotifyPayload.WouldCheckpointEventCount != 1 || renewalNotifyPayload.DigestDeliveries != 0 || renewalNotifyPayload.CheckpointDeliveries != 0 || !renewalNotifyPayload.AttentionWouldNotify || renewalNotifyPayload.Summary.LeaseRenewalRecommendedCheckpoints != 1 || len(renewalNotifyPayload.TopLeaseRenewalCheckpoints) != 1 {
		t.Fatalf("unexpected lease renewal recommendation notify dry-run payload: %+v", renewalNotifyPayload)
	}
	if renewalNotifyPayload.TopLeaseRenewalCheckpoints[0].Consumer != "agent-history" || renewalNotifyPayload.TopLeaseRenewalCheckpoints[0].LeaseOwner != "worker-a" || renewalNotifyPayload.TopLeaseRenewalCheckpoints[0].LeaseTokenHash != claimPayload.LeaseTokenHash || !renewalNotifyPayload.TopLeaseRenewalCheckpoints[0].LeaseRenewalRecommended {
		t.Fatalf("unexpected lease renewal recommendation notify top row: %+v", renewalNotifyPayload.TopLeaseRenewalCheckpoints[0])
	}

	filteredLeaseSummaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/summary?lease_owner=worker-b&active_lease_only=true", nil)
	filteredLeaseSummaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointSummary(filteredLeaseSummaryResp, filteredLeaseSummaryReq)
	if filteredLeaseSummaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty active lease checkpoint summary filter, got %d: %s", filteredLeaseSummaryResp.Code, filteredLeaseSummaryResp.Body.String())
	}
	var filteredLeaseSummaryPayload struct {
		LeaseOwner         string `json:"lease_owner"`
		ActiveLeaseOnly    bool   `json:"active_lease_only"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Summary            struct {
			TotalCheckpoints   int `json:"total_checkpoints"`
			MatchedCheckpoints int `json:"matched_checkpoints"`
			ActiveLeases       int `json:"active_leases"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(filteredLeaseSummaryResp.Body.Bytes(), &filteredLeaseSummaryPayload); err != nil {
		t.Fatalf("failed to decode empty active lease checkpoint summary filter: %v", err)
	}
	if filteredLeaseSummaryPayload.LeaseOwner != "worker-b" || !filteredLeaseSummaryPayload.ActiveLeaseOnly || filteredLeaseSummaryPayload.MatchedCheckpoints != 0 || filteredLeaseSummaryPayload.Summary.TotalCheckpoints != 1 || filteredLeaseSummaryPayload.Summary.MatchedCheckpoints != 0 || filteredLeaseSummaryPayload.Summary.ActiveLeases != 0 {
		t.Fatalf("unexpected empty active lease checkpoint summary filter payload: %+v", filteredLeaseSummaryPayload)
	}

	conflictReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=worker-b", nil)
	conflictResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(conflictResp, conflictReq)
	if conflictResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for competing checkpoint lease claim, got %d: %s", conflictResp.Code, conflictResp.Body.String())
	}

	advanceConflictReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=agent-history&advance_checkpoint=true&limit=1", nil)
	advanceConflictResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(advanceConflictResp, advanceConflictReq)
	if advanceConflictResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for checkpoint advance without lease token, got %d: %s", advanceConflictResp.Code, advanceConflictResp.Body.String())
	}

	advanceReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=agent-history&advance_checkpoint=true&require_checkpoint_lease=true&renew_checkpoint_lease=true&renew_lease_ttl=20m&limit=1&renew_within=30m&lease_token="+url.QueryEscape(claimPayload.LeaseToken), nil)
	advanceResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(advanceResp, advanceReq)
	if advanceResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint advance with lease token, got %d: %s", advanceResp.Code, advanceResp.Body.String())
	}
	var advanceRaw map[string]interface{}
	if err := json.Unmarshal(advanceResp.Body.Bytes(), &advanceRaw); err != nil {
		t.Fatalf("failed to decode checkpoint advance response map: %v", err)
	}
	if _, ok := advanceRaw["lease_token"]; ok {
		t.Fatalf("checkpoint advance response must not expose raw lease_token: %v", advanceRaw)
	}
	var advancePayload struct {
		CheckpointPersisted    bool   `json:"checkpoint_persisted"`
		RequireCheckpointLease bool   `json:"require_checkpoint_lease"`
		RenewCheckpointLease   bool   `json:"renew_checkpoint_lease"`
		CheckpointLeaseRenewed bool   `json:"checkpoint_lease_renewed"`
		NextCursor             string `json:"next_cursor"`
		CheckpointLease        struct {
			Checkpoint                string `json:"checkpoint"`
			CheckpointStoreConfigured bool   `json:"checkpoint_store_configured"`
			Found                     bool   `json:"found"`
			AdvanceAllowed            bool   `json:"advance_allowed"`
			LeaseRequired             bool   `json:"lease_required"`
			LeaseRequirementSatisfied bool   `json:"lease_requirement_satisfied"`
			LeaseTokenProvided        bool   `json:"lease_token_provided"`
			LeaseTokenMatches         bool   `json:"lease_token_matches"`
			LeaseActive               bool   `json:"lease_active"`
			LeaseExpired              bool   `json:"lease_expired"`
			LeaseRenewalRecommended   bool   `json:"lease_renewal_recommended"`
			LeaseRenewWithinSeconds   int64  `json:"lease_renew_within_seconds"`
			LeaseRenewRequested       bool   `json:"lease_renew_requested"`
			LeaseRenewed              bool   `json:"lease_renewed"`
			LeaseRenewTTLSeconds      int64  `json:"lease_renew_ttl_seconds"`
			LeaseExpiresInSeconds     int64  `json:"lease_expires_in_seconds"`
			LeaseTokenHash            string `json:"lease_token_hash"`
			BlockedReason             string `json:"blocked_reason"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(advanceResp.Body.Bytes(), &advancePayload); err != nil {
		t.Fatalf("failed to decode checkpoint advance response: %v", err)
	}
	if !advancePayload.CheckpointPersisted || !advancePayload.RequireCheckpointLease || !advancePayload.RenewCheckpointLease || !advancePayload.CheckpointLeaseRenewed || advancePayload.NextCursor != record.EventID {
		t.Fatalf("unexpected checkpoint advance response: %+v", advancePayload)
	}
	if advancePayload.CheckpointLease.Checkpoint != "agent-history" || !advancePayload.CheckpointLease.CheckpointStoreConfigured || !advancePayload.CheckpointLease.Found || !advancePayload.CheckpointLease.AdvanceAllowed || !advancePayload.CheckpointLease.LeaseRequired || !advancePayload.CheckpointLease.LeaseRequirementSatisfied || !advancePayload.CheckpointLease.LeaseTokenProvided || !advancePayload.CheckpointLease.LeaseTokenMatches || !advancePayload.CheckpointLease.LeaseActive || advancePayload.CheckpointLease.LeaseExpired || !advancePayload.CheckpointLease.LeaseRenewalRecommended || advancePayload.CheckpointLease.LeaseRenewWithinSeconds != int64((30*time.Minute).Seconds()) || !advancePayload.CheckpointLease.LeaseRenewRequested || !advancePayload.CheckpointLease.LeaseRenewed || advancePayload.CheckpointLease.LeaseRenewTTLSeconds != int64((20*time.Minute).Seconds()) || advancePayload.CheckpointLease.LeaseExpiresInSeconds <= int64((15*time.Minute).Seconds()) || advancePayload.CheckpointLease.LeaseTokenHash != claimPayload.LeaseTokenHash || advancePayload.CheckpointLease.BlockedReason != "" {
		t.Fatalf("unexpected checkpoint advance lease hint: %+v", advancePayload.CheckpointLease)
	}

	renewReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=worker-a&lease_ttl=15m&lease_token="+url.QueryEscape(claimPayload.LeaseToken), nil)
	renewResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(renewResp, renewReq)
	if renewResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease renewal, got %d: %s", renewResp.Code, renewResp.Body.String())
	}
	var renewPayload struct {
		LeaseRenewed    bool  `json:"lease_renewed"`
		LeaseTTLSeconds int64 `json:"lease_ttl_seconds"`
	}
	if err := json.Unmarshal(renewResp.Body.Bytes(), &renewPayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease renewal: %v", err)
	}
	if !renewPayload.LeaseRenewed || renewPayload.LeaseTTLSeconds != int64((15*time.Minute).Seconds()) {
		t.Fatalf("unexpected checkpoint lease renewal payload: %+v", renewPayload)
	}

	summaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/summary?checkpoint=agent-history&require_checkpoint_lease=true&renew_checkpoint_lease=true&renew_lease_ttl=20m&lease_token="+url.QueryEscape(claimPayload.LeaseToken)+"&renew_within=30m", nil)
	summaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistorySummary(summaryResp, summaryReq)
	if summaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint summary with lease hint, got %d: %s", summaryResp.Code, summaryResp.Body.String())
	}
	var summaryPayload struct {
		Checkpoint             string `json:"checkpoint"`
		RequireCheckpointLease bool   `json:"require_checkpoint_lease"`
		RenewCheckpointLease   bool   `json:"renew_checkpoint_lease"`
		CheckpointLeaseRenewed bool   `json:"checkpoint_lease_renewed"`
		CheckpointLease        struct {
			Checkpoint                string `json:"checkpoint"`
			Found                     bool   `json:"found"`
			AdvanceAllowed            bool   `json:"advance_allowed"`
			LeaseRequired             bool   `json:"lease_required"`
			LeaseRequirementSatisfied bool   `json:"lease_requirement_satisfied"`
			LeaseTokenProvided        bool   `json:"lease_token_provided"`
			LeaseTokenMatches         bool   `json:"lease_token_matches"`
			LeaseActive               bool   `json:"lease_active"`
			LeaseRenewalRecommended   bool   `json:"lease_renewal_recommended"`
			LeaseRenewRequested       bool   `json:"lease_renew_requested"`
			LeaseRenewed              bool   `json:"lease_renewed"`
			LeaseRenewTTLSeconds      int64  `json:"lease_renew_ttl_seconds"`
			LeaseTokenHash            string `json:"lease_token_hash"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(summaryResp.Body.Bytes(), &summaryPayload); err != nil {
		t.Fatalf("failed to decode checkpoint summary with lease hint: %v", err)
	}
	if summaryPayload.Checkpoint != "agent-history" || !summaryPayload.RequireCheckpointLease || !summaryPayload.RenewCheckpointLease || !summaryPayload.CheckpointLeaseRenewed || summaryPayload.CheckpointLease.Checkpoint != "agent-history" || !summaryPayload.CheckpointLease.Found || !summaryPayload.CheckpointLease.AdvanceAllowed || !summaryPayload.CheckpointLease.LeaseRequired || !summaryPayload.CheckpointLease.LeaseRequirementSatisfied || !summaryPayload.CheckpointLease.LeaseTokenProvided || !summaryPayload.CheckpointLease.LeaseTokenMatches || !summaryPayload.CheckpointLease.LeaseActive || !summaryPayload.CheckpointLease.LeaseRenewalRecommended || !summaryPayload.CheckpointLease.LeaseRenewRequested || !summaryPayload.CheckpointLease.LeaseRenewed || summaryPayload.CheckpointLease.LeaseRenewTTLSeconds != int64((20*time.Minute).Seconds()) || summaryPayload.CheckpointLease.LeaseTokenHash != claimPayload.LeaseTokenHash {
		t.Fatalf("unexpected checkpoint summary lease hint: %+v", summaryPayload)
	}

	badReleaseReq := httptest.NewRequest(http.MethodDelete, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_token=wrong", nil)
	badReleaseResp := httptest.NewRecorder()
	api.releaseGatewayPolicyIncidentHistoryCheckpointLease(badReleaseResp, badReleaseReq)
	if badReleaseResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for checkpoint lease release with wrong token, got %d: %s", badReleaseResp.Code, badReleaseResp.Body.String())
	}

	releaseReq := httptest.NewRequest(http.MethodDelete, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_token="+url.QueryEscape(claimPayload.LeaseToken), nil)
	releaseResp := httptest.NewRecorder()
	api.releaseGatewayPolicyIncidentHistoryCheckpointLease(releaseResp, releaseReq)
	if releaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease release, got %d: %s", releaseResp.Code, releaseResp.Body.String())
	}
	var releasePayload struct {
		LeaseReleased bool   `json:"lease_released"`
		LeaseOwner    string `json:"lease_owner"`
		LeaseActive   bool   `json:"lease_active"`
	}
	if err := json.Unmarshal(releaseResp.Body.Bytes(), &releasePayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease release: %v", err)
	}
	if !releasePayload.LeaseReleased || releasePayload.LeaseOwner != "worker-a" || releasePayload.LeaseActive {
		t.Fatalf("unexpected checkpoint lease release payload: %+v", releasePayload)
	}

	releasedListReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history", nil)
	releasedListResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(releasedListResp, releasedListReq)
	if releasedListResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for released checkpoint lease list, got %d: %s", releasedListResp.Code, releasedListResp.Body.String())
	}
	var releasedListPayload struct {
		Summary struct {
			ActiveLeases  int `json:"active_leases"`
			MissingLeases int `json:"missing_leases"`
			ExpiredLeases int `json:"expired_leases"`
		} `json:"summary"`
		Checkpoints []struct {
			LeaseOwner     string `json:"lease_owner"`
			LeaseTokenHash string `json:"lease_token_hash"`
			LeaseActive    bool   `json:"lease_active"`
			LeaseMissing   bool   `json:"lease_missing"`
			LeaseExpired   bool   `json:"lease_expired"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(releasedListResp.Body.Bytes(), &releasedListPayload); err != nil {
		t.Fatalf("failed to decode released checkpoint lease list: %v", err)
	}
	if releasedListPayload.Summary.ActiveLeases != 0 || releasedListPayload.Summary.MissingLeases != 1 || releasedListPayload.Summary.ExpiredLeases != 0 || len(releasedListPayload.Checkpoints) != 1 || releasedListPayload.Checkpoints[0].LeaseOwner != "" || releasedListPayload.Checkpoints[0].LeaseTokenHash != "" || releasedListPayload.Checkpoints[0].LeaseActive || !releasedListPayload.Checkpoints[0].LeaseMissing || releasedListPayload.Checkpoints[0].LeaseExpired {
		t.Fatalf("unexpected released checkpoint lease list payload: %+v", releasedListPayload)
	}

	missingLeaseReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?missing_lease_only=true", nil)
	missingLeaseResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(missingLeaseResp, missingLeaseReq)
	if missingLeaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for missing lease checkpoint filter, got %d: %s", missingLeaseResp.Code, missingLeaseResp.Body.String())
	}
	var missingLeasePayload struct {
		MissingLeaseOnly   bool `json:"missing_lease_only"`
		MatchedCheckpoints int  `json:"matched_checkpoints"`
		Summary            struct {
			MissingLeases int `json:"missing_leases"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer     string `json:"consumer"`
			LeaseMissing bool   `json:"lease_missing"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(missingLeaseResp.Body.Bytes(), &missingLeasePayload); err != nil {
		t.Fatalf("failed to decode missing lease checkpoint filter: %v", err)
	}
	if !missingLeasePayload.MissingLeaseOnly || missingLeasePayload.MatchedCheckpoints != 1 || missingLeasePayload.Summary.MissingLeases != 1 || len(missingLeasePayload.Checkpoints) != 1 || missingLeasePayload.Checkpoints[0].Consumer != "agent-history" || !missingLeasePayload.Checkpoints[0].LeaseMissing {
		t.Fatalf("unexpected missing lease checkpoint filter payload: %+v", missingLeasePayload)
	}

	invalidMissingLeaseReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?active_lease_only=true&missing_lease_only=true", nil)
	invalidMissingLeaseResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(invalidMissingLeaseResp, invalidMissingLeaseReq)
	if invalidMissingLeaseResp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting active/missing lease filters, got %d: %s", invalidMissingLeaseResp.Code, invalidMissingLeaseResp.Body.String())
	}

	releasedSummaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/summary?checkpoint=agent-history&top=1", nil)
	releasedSummaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointSummary(releasedSummaryResp, releasedSummaryReq)
	if releasedSummaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for released checkpoint lease summary, got %d: %s", releasedSummaryResp.Code, releasedSummaryResp.Body.String())
	}
	var releasedSummaryPayload struct {
		Summary struct {
			ActiveLeases  int `json:"active_leases"`
			MissingLeases int `json:"missing_leases"`
			ExpiredLeases int `json:"expired_leases"`
		} `json:"summary"`
		TopLeaseMissingCheckpoints []struct {
			Consumer     string `json:"consumer"`
			LeaseActive  bool   `json:"lease_active"`
			LeaseMissing bool   `json:"lease_missing"`
			LeaseExpired bool   `json:"lease_expired"`
		} `json:"top_lease_missing_checkpoints"`
	}
	if err := json.Unmarshal(releasedSummaryResp.Body.Bytes(), &releasedSummaryPayload); err != nil {
		t.Fatalf("failed to decode released checkpoint lease summary: %v", err)
	}
	if releasedSummaryPayload.Summary.ActiveLeases != 0 || releasedSummaryPayload.Summary.MissingLeases != 1 || releasedSummaryPayload.Summary.ExpiredLeases != 0 || len(releasedSummaryPayload.TopLeaseMissingCheckpoints) != 1 || releasedSummaryPayload.TopLeaseMissingCheckpoints[0].Consumer != "agent-history" || releasedSummaryPayload.TopLeaseMissingCheckpoints[0].LeaseActive || !releasedSummaryPayload.TopLeaseMissingCheckpoints[0].LeaseMissing || releasedSummaryPayload.TopLeaseMissingCheckpoints[0].LeaseExpired {
		t.Fatalf("unexpected released checkpoint lease summary payload: %+v", releasedSummaryPayload)
	}

	releasedLeaseMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(releasedLeaseMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	releasedLeaseMetricBody := releasedLeaseMetricResp.Body.String()
	for _, want := range []string{
		`gateway_policy_incident_history_checkpoint_lease_active{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lease_missing{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_lease_expired{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lease_renewal_recommended{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lease_expires_in_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
	} {
		if !strings.Contains(releasedLeaseMetricBody, want) {
			t.Fatalf("expected released checkpoint lease metric %q in:\n%s", want, releasedLeaseMetricBody)
		}
	}
}

func TestPolicyIncidentHistoryCheckpointStrictLeaseBlocksUnleasedAdvance(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw := mustTestGateway(t, cfg)
	store := FileAdminStore{BaseDir: t.TempDir()}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))

	occurredAt := time.Now().UTC().Add(-2 * time.Minute)
	record := gatewayPolicyIncidentHistoryRecord{
		Version:    1,
		IncidentID: "inc-strict-lease",
		Action:     "opened",
		Event:      "gateway.policy_alert_opened",
		OccurredAt: occurredAt,
		RecordedAt: occurredAt,
	}
	record.EventID = gatewayPolicyIncidentHistoryEventID(record)
	if !api.saveGatewayPolicyIncidentHistoryRecord(record) {
		t.Fatalf("expected policy incident history record to persist")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=strict-agent&advance_checkpoint=true&require_checkpoint_lease=true&renew_checkpoint_lease=true&renew_lease_ttl=10m&limit=1", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(resp, req)
	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for strict checkpoint advance without active lease, got %d: %s", resp.Code, resp.Body.String())
	}

	records, err := store.ListJSONRecords(AdminCollectionPolicyIncidentHistoryCheckpoints)
	if err != nil {
		t.Fatalf("failed to list checkpoint records: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("strict unleased advance should not create checkpoint records, got %d", len(records))
	}

	claimReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=strict-agent&lease_owner=worker-a&lease_ttl=10m", nil)
	claimResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(claimResp, claimReq)
	if claimResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for strict checkpoint lease claim, got %d: %s", claimResp.Code, claimResp.Body.String())
	}
	var claimPayload struct {
		LeaseToken string `json:"lease_token"`
	}
	if err := json.Unmarshal(claimResp.Body.Bytes(), &claimPayload); err != nil {
		t.Fatalf("failed to decode strict checkpoint lease claim: %v", err)
	}
	if strings.TrimSpace(claimPayload.LeaseToken) == "" {
		t.Fatalf("expected strict checkpoint lease claim to return token")
	}

	strictReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=strict-agent&advance_checkpoint=true&require_checkpoint_lease=true&limit=1&lease_token="+url.QueryEscape(claimPayload.LeaseToken), nil)
	strictResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(strictResp, strictReq)
	if strictResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for strict checkpoint advance with active lease, got %d: %s", strictResp.Code, strictResp.Body.String())
	}
	var strictPayload struct {
		CheckpointPersisted bool `json:"checkpoint_persisted"`
		CheckpointLease     struct {
			AdvanceAllowed            bool `json:"advance_allowed"`
			LeaseRequired             bool `json:"lease_required"`
			LeaseRequirementSatisfied bool `json:"lease_requirement_satisfied"`
			LeaseTokenMatches         bool `json:"lease_token_matches"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(strictResp.Body.Bytes(), &strictPayload); err != nil {
		t.Fatalf("failed to decode strict checkpoint advance: %v", err)
	}
	if !strictPayload.CheckpointPersisted || !strictPayload.CheckpointLease.AdvanceAllowed || !strictPayload.CheckpointLease.LeaseRequired || !strictPayload.CheckpointLease.LeaseRequirementSatisfied || !strictPayload.CheckpointLease.LeaseTokenMatches {
		t.Fatalf("unexpected strict checkpoint advance payload: %+v", strictPayload)
	}
}

func TestPolicyIncidentHistoryCheckpointLeasePreflight(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw := mustTestGateway(t, cfg)
	store := FileAdminStore{BaseDir: t.TempDir()}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))

	claimReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=worker-a&lease_ttl=10m&owner=platform-guardrails&purpose=incident-sync", nil)
	claimResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(claimResp, claimReq)
	if claimResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease claim, got %d: %s", claimResp.Code, claimResp.Body.String())
	}
	var claimPayload struct {
		LeaseToken     string `json:"lease_token"`
		LeaseTokenHash string `json:"lease_token_hash"`
	}
	if err := json.Unmarshal(claimResp.Body.Bytes(), &claimPayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease claim: %v", err)
	}
	if claimPayload.LeaseToken == "" || claimPayload.LeaseTokenHash == "" {
		t.Fatalf("expected claim to return a lease token and hash: %+v", claimPayload)
	}

	type leaseStatusPayload struct {
		Checkpoint                string `json:"checkpoint"`
		CheckpointStoreConfigured bool   `json:"checkpoint_store_configured"`
		Found                     bool   `json:"found"`
		AdvanceAllowed            bool   `json:"advance_allowed"`
		LeaseTokenProvided        bool   `json:"lease_token_provided"`
		LeaseTokenMatches         bool   `json:"lease_token_matches"`
		LeaseActive               bool   `json:"lease_active"`
		LeaseExpired              bool   `json:"lease_expired"`
		LeaseRenewalRecommended   bool   `json:"lease_renewal_recommended"`
		LeaseRenewWithinSeconds   int64  `json:"lease_renew_within_seconds"`
		LeaseOwner                string `json:"lease_owner"`
		LeaseTokenHash            string `json:"lease_token_hash"`
		LeaseExpiresInSeconds     int64  `json:"lease_expires_in_seconds"`
		BlockedReason             string `json:"blocked_reason"`
		Owner                     string `json:"owner"`
		Purpose                   string `json:"purpose"`
	}

	blockedReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&renew_within=15m", nil)
	blockedResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointLease(blockedResp, blockedReq)
	if blockedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for blocked lease preflight, got %d: %s", blockedResp.Code, blockedResp.Body.String())
	}
	var blockedRaw map[string]interface{}
	if err := json.Unmarshal(blockedResp.Body.Bytes(), &blockedRaw); err != nil {
		t.Fatalf("failed to decode blocked lease preflight map: %v", err)
	}
	if _, ok := blockedRaw["lease_token"]; ok {
		t.Fatalf("lease preflight must not expose raw lease_token: %v", blockedRaw)
	}
	var blocked leaseStatusPayload
	if err := json.Unmarshal(blockedResp.Body.Bytes(), &blocked); err != nil {
		t.Fatalf("failed to decode blocked lease preflight: %v", err)
	}
	if blocked.Checkpoint != "agent-history" || !blocked.CheckpointStoreConfigured || !blocked.Found || blocked.AdvanceAllowed || blocked.LeaseTokenProvided || blocked.LeaseTokenMatches || !blocked.LeaseActive || blocked.LeaseExpired || blocked.LeaseRenewalRecommended || blocked.LeaseOwner != "worker-a" || blocked.LeaseTokenHash != claimPayload.LeaseTokenHash || blocked.LeaseExpiresInSeconds <= 0 || blocked.BlockedReason != "active_lease_held_by_another_worker" || blocked.Owner != "platform-guardrails" || blocked.Purpose != "incident-sync" {
		t.Fatalf("unexpected blocked lease preflight payload: %+v", blocked)
	}

	matchingReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&renew_within=15m&lease_token="+url.QueryEscape(claimPayload.LeaseToken), nil)
	matchingResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointLease(matchingResp, matchingReq)
	if matchingResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching lease preflight, got %d: %s", matchingResp.Code, matchingResp.Body.String())
	}
	var matching leaseStatusPayload
	if err := json.Unmarshal(matchingResp.Body.Bytes(), &matching); err != nil {
		t.Fatalf("failed to decode matching lease preflight: %v", err)
	}
	if !matching.AdvanceAllowed || !matching.LeaseTokenProvided || !matching.LeaseTokenMatches || !matching.LeaseActive || matching.LeaseExpired || !matching.LeaseRenewalRecommended || matching.LeaseRenewWithinSeconds != int64((15*time.Minute).Seconds()) || matching.BlockedReason != "" {
		t.Fatalf("unexpected matching lease preflight payload: %+v", matching)
	}

	wrongReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&renew_within=15m&lease_token=wrong", nil)
	wrongResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointLease(wrongResp, wrongReq)
	if wrongResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for wrong-token lease preflight, got %d: %s", wrongResp.Code, wrongResp.Body.String())
	}
	var wrong leaseStatusPayload
	if err := json.Unmarshal(wrongResp.Body.Bytes(), &wrong); err != nil {
		t.Fatalf("failed to decode wrong-token lease preflight: %v", err)
	}
	if wrong.AdvanceAllowed || !wrong.LeaseTokenProvided || wrong.LeaseTokenMatches || !wrong.LeaseActive || wrong.LeaseRenewalRecommended || wrong.BlockedReason != "active_lease_held_by_another_worker" {
		t.Fatalf("unexpected wrong-token lease preflight payload: %+v", wrong)
	}

	record, found := api.loadGatewayPolicyIncidentHistoryCheckpoint("agent-history")
	if !found {
		t.Fatalf("expected stored checkpoint after claim")
	}
	record.LeaseUntil = time.Now().UTC().Add(-time.Minute)
	if _, err := store.WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID("agent-history"), record); err != nil {
		t.Fatalf("failed to expire checkpoint lease: %v", err)
	}
	expiredReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&renew_within=15m", nil)
	expiredResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointLease(expiredResp, expiredReq)
	if expiredResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for expired lease preflight, got %d: %s", expiredResp.Code, expiredResp.Body.String())
	}
	var expired leaseStatusPayload
	if err := json.Unmarshal(expiredResp.Body.Bytes(), &expired); err != nil {
		t.Fatalf("failed to decode expired lease preflight: %v", err)
	}
	if !expired.AdvanceAllowed || expired.LeaseActive || !expired.LeaseExpired || expired.LeaseRenewalRecommended || expired.BlockedReason != "" {
		t.Fatalf("unexpected expired lease preflight payload: %+v", expired)
	}
}

func findCheckpointFleetGroupSummary(t *testing.T, groups []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary, value string) gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary {
	t.Helper()
	for _, group := range groups {
		if group.Value == value {
			return group
		}
	}
	t.Fatalf("expected group %q in %+v", value, groups)
	return gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary{}
}

func findCheckpointAlertPolicySummary(t *testing.T, rows []gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary, name string) gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary {
	t.Helper()
	for _, row := range rows {
		if row.Name == name {
			return row
		}
	}
	t.Fatalf("expected alert policy %q in %+v", name, rows)
	return gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary{}
}

func checkpointAlertPolicySummaryHasReason(row gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary, reason string) bool {
	for _, rowReason := range row.Reasons {
		if rowReason == reason {
			return true
		}
	}
	return false
}

func checkpointAlertPolicyLintHasFinding(lint gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint, policy string, field string, reason string, severity string) bool {
	for _, finding := range lint.Findings {
		if finding.Policy == policy && finding.Field == field && finding.Reason == reason && finding.Severity == severity {
			return true
		}
	}
	return false
}

func checkpointAttentionReasonCount(rows []gatewayPolicyIncidentHistoryCheckpointCountBucket, value string) int {
	return checkpointCountBucketCount(rows, value)
}

func checkpointCountBucketCount(rows []gatewayPolicyIncidentHistoryCheckpointCountBucket, value string) int {
	for _, row := range rows {
		if row.Value == value {
			return row.Count
		}
	}
	return 0
}

func mustTestGateway(t *testing.T, cfg *config.Config) *gatewaypkg.Gateway {
	t.Helper()
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create test gateway: %v", err)
	}
	return gw
}

func TestConfigChangeSummaryReportsChangedFields(t *testing.T) {
	current := &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Storage: config.StorageConfig{Mode: "postgres"},
	}
	next := &config.Config{
		Server:  config.ServerConfig{Port: 9090},
		Storage: config.StorageConfig{Mode: "postgres"},
	}

	summary := configChangeSummary(current, next)
	changedCount, ok := summary["changed_count"].(int)
	if !ok {
		t.Fatalf("expected changed_count to be an int, got %T", summary["changed_count"])
	}
	if changedCount == 0 {
		t.Fatalf("expected at least one changed field")
	}

	fields, ok := summary["changed_fields"].([]string)
	if !ok {
		t.Fatalf("expected changed_fields to be []string, got %T", summary["changed_fields"])
	}
	found := false
	for _, field := range fields {
		if field == "server.port" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected changed_fields to include server.port, got %v", fields)
	}
}

func TestServiceChangeSummaryReportsAddedRemovedAndUpdated(t *testing.T) {
	current := &config.Config{
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name:     "identity",
					Host:     "http://identity:8080",
					BasePath: "/v1",
					Routes: []config.RouterConfig{
						{Path: "/auth/{rest:.*}", Methods: []string{"GET"}},
						{Path: "/auth/{rest:.*}", Methods: []string{"POST"}},
					},
				},
			},
		}},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
		},
	}
	next := &config.Config{
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name:     "identity",
					Host:     "http://identity-v2:8080",
					BasePath: "/v1",
					Routes: []config.RouterConfig{
						{Path: "/auth/{rest:.*}", Methods: []string{"GET"}},
						{Path: "/profile", Methods: []string{"GET"}},
					},
				},
				{
					Name: "billing",
					Host: "http://billing:8080",
					Routes: []config.RouterConfig{
						{Path: "/invoices", Methods: []string{"GET"}},
					},
				},
			},
		}},
	}

	summary := serviceChangeSummary(current, next)

	addedServices, ok := summary["added_services"].([]string)
	if !ok {
		t.Fatalf("expected added_services to be []string, got %T", summary["added_services"])
	}
	if len(addedServices) != 1 || addedServices[0] != "billing" {
		t.Fatalf("unexpected added services: %v", addedServices)
	}

	updatedServices, ok := summary["updated_services"].([]string)
	if !ok {
		t.Fatalf("expected updated_services to be []string, got %T", summary["updated_services"])
	}
	if len(updatedServices) != 1 || updatedServices[0] != "identity" {
		t.Fatalf("unexpected updated services: %v", updatedServices)
	}

	removedRoutes, ok := summary["removed_routes"].([]map[string]interface{})
	if !ok {
		t.Fatalf("expected removed_routes to be []map[string]interface{}, got %T", summary["removed_routes"])
	}
	if len(removedRoutes) != 1 {
		t.Fatalf("expected one removed route, got %v", removedRoutes)
	}

	addedRoutes, ok := summary["added_routes"].([]map[string]interface{})
	if !ok {
		t.Fatalf("expected added_routes to be []map[string]interface{}, got %T", summary["added_routes"])
	}
	if len(addedRoutes) != 2 {
		t.Fatalf("expected two added routes, got %v", addedRoutes)
	}
}

func TestCreateServiceDryRunDoesNotMutateLiveConfig(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity-old:8080",
				Routes: []config.RouterConfig{{
					Path:    "/auth",
					Methods: []string{"GET"},
					Backends: []config.Backend{{
						URLPattern: "/auth",
					}},
				}},
			}},
		}},
	}
	gw := mustTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	body := strings.NewReader(`{"services":[{"name":"identity","host":"http://identity-new:8080","routes":[{"path":"/profile","methods":["GET"]}]}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/services?dry_run=true", body)
	resp := httptest.NewRecorder()
	api.createService(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	live := gw.GetConfig()
	service := live.Services[0].Services[0]
	if service.Host != "http://identity-old:8080" {
		t.Fatalf("dry run mutated service host: %q", service.Host)
	}
	if len(service.Routes) != 1 || service.Routes[0].Path != "/auth" {
		t.Fatalf("dry run mutated service routes: %+v", service.Routes)
	}
}

func TestRouteChangeSummaryReportsUpdateFields(t *testing.T) {
	service := config.Service{Name: "identity", BasePath: "/v1"}
	current := &config.RouterConfig{
		Path:      "/auth/{rest:.*}",
		Methods:   []string{"GET"},
		StripPath: true,
	}
	next := &config.RouterConfig{
		Path:        "/auth/{rest:.*}",
		Methods:     []string{"GET", "POST"},
		StripPath:   false,
		RequireAuth: true,
	}

	summary := routeChangeSummary(current, next, service)
	if summary["action"] != "update" {
		t.Fatalf("expected update action, got %v", summary["action"])
	}
	changedFields, ok := summary["changed_fields"].([]string)
	if !ok {
		t.Fatalf("expected changed_fields to be []string, got %T", summary["changed_fields"])
	}
	if len(changedFields) == 0 {
		t.Fatalf("expected changed fields for route update")
	}
}

func TestConfigChangeSummaryReportsSectionNamesInConfigStyle(t *testing.T) {
	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	next := &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Storage: config.StorageConfig{Mode: "postgres"},
	}

	summary := configChangeSummary(current, next)
	sections, ok := summary["changed_sections"].([]string)
	if !ok {
		t.Fatalf("expected changed_sections to be []string, got %T", summary["changed_sections"])
	}
	found := false
	for _, section := range sections {
		if section == "storage" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected changed_sections to include storage, got %v", sections)
	}
}

func TestMutationActionScopesIncludeDomainAndHighImpact(t *testing.T) {
	scopes := mutationActionScopes("services_replace")
	if len(scopes) != 2 || scopes[0] != "services" || scopes[1] != "high_impact" {
		t.Fatalf("unexpected scopes for services_replace: %v", scopes)
	}
}

func TestMutationPolicyAppliesToConfiguredScope(t *testing.T) {
	policy := config.MutationPolicy{
		Enabled:        true,
		EnforcedScopes: []string{"services"},
	}
	if !mutationPolicyApplies("service_update", policy) {
		t.Fatalf("expected policy to apply to services scope")
	}
	if mutationPolicyApplies("route_update", policy) {
		t.Fatalf("did not expect services-only policy to apply to route_update")
	}
}

func TestMutationPolicyCanTargetOnlyHighImpactActions(t *testing.T) {
	policy := config.MutationPolicy{
		Enabled:        true,
		EnforcedScopes: []string{"high_impact"},
	}
	if !mutationPolicyApplies("service_delete", policy) {
		t.Fatalf("expected high_impact policy to apply to service_delete")
	}
	if mutationPolicyApplies("service_update", policy) {
		t.Fatalf("did not expect high_impact policy to apply to service_update")
	}
}

func TestProposalReviewMetadataFromRequestUsesRequestValues(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/proposals/prp-1/apply", nil)
	q := url.Values{}
	q.Set("reviewer", "ops-lead")
	q.Set("review_note", "Approved after staging verification")
	req.URL.RawQuery = q.Encode()

	reviewer, note := proposalReviewMetadataFromRequest(req, nil)
	if reviewer != "ops-lead" || note != "Approved after staging verification" {
		t.Fatalf("unexpected review metadata: reviewer=%q note=%q", reviewer, note)
	}
}

func TestProposalReviewMetadataFromRequestFallsBackToStoredRecord(t *testing.T) {
	record := &configProposalRecord{
		ReviewedBy: "platform-admin",
		ReviewNote: "Previously reviewed",
	}

	reviewer, note := proposalReviewMetadataFromRequest(nil, record)
	if reviewer != "platform-admin" || note != "Previously reviewed" {
		t.Fatalf("unexpected fallback review metadata: reviewer=%q note=%q", reviewer, note)
	}
}

func TestProposalProposerFromRequest(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/services?proposal=true", nil)
	q := url.Values{}
	q.Set("proposer", "deploy-bot")
	req.URL.RawQuery = q.Encode()

	if proposer := proposalProposerFromRequest(req); proposer != "deploy-bot" {
		t.Fatalf("unexpected proposer: %q", proposer)
	}
}

func TestProposalEnvironmentFromRequest(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/services?proposal=true", nil)
	q := url.Values{}
	q.Set("environment", "prod")
	req.URL.RawQuery = q.Encode()

	if environment := proposalEnvironmentFromRequest(req); environment != "prod" {
		t.Fatalf("unexpected environment: %q", environment)
	}
}

func TestProposalCanaryControlsFromRequestAppliesToDraft(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/services?proposal=true", nil)
	q := url.Values{}
	q.Add("canary_service", "identity")
	q.Add("canary_route", "login")
	q.Add("canary_header", "X-Canary=true")
	q.Set("canary_percent", "25")
	q.Set("canary_step", "10,25")
	q.Set("canary_min_requests", "5")
	q.Set("canary_max_error_rate", "0.15")
	q.Set("canary_max_p95_latency", "750ms")
	q.Set("canary_auto", "true")
	q.Set("canary_auto_interval", "30s")
	q.Set("canary_auto_reviewer", "ops-bot")
	req.URL.RawQuery = q.Encode()

	controls, err := proposalCanaryControlsFromRequest(req, nil)
	if err != nil {
		t.Fatalf("expected valid canary controls, got %v", err)
	}
	draft := configProposalDraft{}
	controls.applyToDraft(&draft)

	if draft.CanaryPercent != 25 || draft.CanaryMinRequests != 5 || draft.CanaryMaxErrorRate != 0.15 {
		t.Fatalf("unexpected numeric canary controls: %+v", draft)
	}
	if draft.CanaryMaxP95Latency != "750ms" || !draft.CanaryAutoReconcile || draft.CanaryAutoInterval != "30s" || draft.CanaryAutoReviewer != "ops-bot" {
		t.Fatalf("unexpected runtime canary controls: %+v", draft)
	}
	if !reflect.DeepEqual(draft.CanaryServices, []string{"identity"}) || !reflect.DeepEqual(draft.CanaryRoutes, []string{"login"}) || !reflect.DeepEqual(draft.CanaryHeaders, []string{"X-Canary=true"}) {
		t.Fatalf("unexpected canary targets: services=%v routes=%v headers=%v", draft.CanaryServices, draft.CanaryRoutes, draft.CanaryHeaders)
	}
	if !reflect.DeepEqual(draft.CanarySteps, []int{10, 25}) {
		t.Fatalf("unexpected canary steps: %v", draft.CanarySteps)
	}
	record := &configProposalRecord{}
	controls.applyRuntimeControlsToRecord(record)
	if record.CanaryPercent != 25 || record.CanaryAutoReviewer != "ops-bot" {
		t.Fatalf("expected controls to apply to record, got %+v", record)
	}
	if got := controls.responseFields()["canary_auto"]; got != true {
		t.Fatalf("expected response fields to expose canary_auto=true, got %v", got)
	}
}

func TestManagedConfigProposalDraftFromRequestBuildsDraft(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                                true,
				RequireNotBeforeForHighImpactProposals: true,
				MinApproversForHighImpactProposals:     2,
			},
		},
	}
	api := &ManagementAPI{gateway: mustTestGateway(t, cfg)}
	req := httptest.NewRequest("POST", "/api/v1/services?proposal=true", nil)
	q := url.Values{}
	q.Set("proposer", "deploy-bot")
	q.Set("environment", "prod")
	q.Set("label", "rollout")
	q.Set("note", "promote after staging")
	q.Set("change_ref", "CHG-42")
	q.Set("not_before", "2026-05-18T10:00:00Z")
	q.Set("canary_percent", "25")
	req.URL.RawQuery = q.Encode()

	summary := map[string]interface{}{"action": "replace"}
	draft, controls, err := api.managedConfigProposalDraftFromRequest(req, "services_replace", "replace", summary, cfg)
	if err != nil {
		t.Fatalf("expected proposal draft, got %v", err)
	}
	if draft.Action != "services_replace" || draft.Strategy != "replace" || draft.Proposer != "deploy-bot" || draft.Environment != "prod" {
		t.Fatalf("unexpected proposal draft identity: %+v", draft)
	}
	if draft.Label != "rollout" || draft.Note != "promote after staging" || draft.ChangeRef != "CHG-42" {
		t.Fatalf("unexpected proposal draft metadata: %+v", draft)
	}
	if draft.NotBefore.Format(time.RFC3339) != "2026-05-18T10:00:00Z" {
		t.Fatalf("unexpected proposal draft schedule: %s", draft.NotBefore.Format(time.RFC3339))
	}
	if draft.RequiredApprovals != 2 {
		t.Fatalf("expected high-impact proposal to require 2 approvals, got %d", draft.RequiredApprovals)
	}
	if controls.Percent != 25 || draft.CanaryPercent != 25 {
		t.Fatalf("expected canary percent to be applied, controls=%+v draft=%+v", controls, draft)
	}
}

func TestEnforceProposalReviewerRejectsSelfApprovalWhenPolicyEnabled(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                              true,
				RequireDifferentReviewerForProposals: true,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := &ManagementAPI{gateway: gw}

	err = api.enforceProposalReviewer(&configProposalRecord{CreatedBy: "ops-lead"}, "ops-lead")
	if err == nil {
		t.Fatalf("expected self-approval to be rejected")
	}
}

func TestEnforceProposalReviewerAllowsDifferentReviewer(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                              true,
				RequireDifferentReviewerForProposals: true,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := &ManagementAPI{gateway: gw}

	if err := api.enforceProposalReviewer(&configProposalRecord{CreatedBy: "deploy-bot"}, "ops-lead"); err != nil {
		t.Fatalf("expected different reviewer to be allowed, got %v", err)
	}
}

func TestProposalApprovalCountCountsDistinctReviewers(t *testing.T) {
	record := &configProposalRecord{
		Approvals: []proposalApproval{
			{Reviewer: "ops-lead"},
			{Reviewer: "OPS-LEAD"},
			{Reviewer: "platform-admin"},
		},
	}
	if got := proposalApprovalCount(nil, record); got != 2 {
		t.Fatalf("expected 2 distinct approvals, got %d", got)
	}
}

func TestRequiredProposalApproversUsesPolicyForHighImpact(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	record := &configProposalRecord{Action: "services_replace"}
	if got := requiredProposalApprovers(cfg, record); got != 2 {
		t.Fatalf("expected required approvers to be 2, got %d", got)
	}
}

func TestProposalStatusAfterApprovalBecomesApprovedWhenThresholdMet(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	record := &configProposalRecord{
		Action: "services_replace",
		Approvals: []proposalApproval{
			{Reviewer: "ops-lead"},
			{Reviewer: "platform-admin"},
		},
	}
	if status := proposalStatusAfterApproval(cfg, record); status != "approved" {
		t.Fatalf("expected approved status, got %q", status)
	}
}

func TestProposalNotBeforeFromRequestParsesRFC3339(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/services?proposal=true", nil)
	q := url.Values{}
	q.Set("not_before", "2026-05-18T10:00:00Z")
	req.URL.RawQuery = q.Encode()

	got, err := proposalNotBeforeFromRequest(req)
	if err != nil {
		t.Fatalf("expected valid not_before, got %v", err)
	}
	if got.Format(time.RFC3339) != "2026-05-18T10:00:00Z" {
		t.Fatalf("unexpected parsed not_before: %s", got.Format(time.RFC3339))
	}
}

func TestEnforceProposalScheduleRequiresNotBeforeForHighImpactWhenEnabled(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                                true,
				RequireNotBeforeForHighImpactProposals: true,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := &ManagementAPI{gateway: gw}

	err = api.enforceProposalSchedule("services_replace", time.Time{})
	if err == nil {
		t.Fatalf("expected missing not_before to be rejected")
	}
}

func TestMutationWindowAppliesDefaultsToHighImpact(t *testing.T) {
	if !mutationWindowApplies("services_replace", nil) {
		t.Fatalf("expected empty blackout scopes to apply to high-impact action")
	}
	if mutationWindowApplies("service_update", nil) {
		t.Fatalf("did not expect empty blackout scopes to apply to non-high-impact action")
	}
}

func TestIsWithinBlockedApplyWindowMatchesSameDayWindow(t *testing.T) {
	now := time.Date(2026, time.May, 18, 2, 30, 0, 0, time.UTC)
	active, err := isWithinBlockedApplyWindow(now, config.MutationApplyWindow{
		Name:     "maintenance-freeze",
		Days:     []string{"mon"},
		Start:    "02:00",
		End:      "04:00",
		Timezone: "UTC",
	})
	if err != nil {
		t.Fatalf("expected blackout window evaluation to succeed, got %v", err)
	}
	if !active {
		t.Fatalf("expected blackout window to be active")
	}
}

func TestIsWithinBlockedApplyWindowMatchesOvernightWindow(t *testing.T) {
	now := time.Date(2026, time.May, 19, 1, 30, 0, 0, time.UTC)
	active, err := isWithinBlockedApplyWindow(now, config.MutationApplyWindow{
		Name:     "overnight-freeze",
		Days:     []string{"mon"},
		Start:    "22:00",
		End:      "03:00",
		Timezone: "UTC",
	})
	if err != nil {
		t.Fatalf("expected overnight blackout window evaluation to succeed, got %v", err)
	}
	if !active {
		t.Fatalf("expected overnight blackout window to remain active after midnight")
	}
}

func TestEnforceProposalBlackoutWindowRejectsBlockedApply(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				BlockedApplyWindows: []config.MutationApplyWindow{
					{
						Name:     "freeze",
						Days:     []string{"mon"},
						Start:    "00:00",
						End:      "23:59",
						Timezone: "UTC",
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	err = api.enforceProposalBlackoutWindow("services_replace", time.Date(2026, time.May, 18, 12, 0, 0, 0, time.UTC))
	if err == nil {
		t.Fatalf("expected blackout window to block apply")
	}
}

func TestProposalApprovalCountRespectsApprovalFreshness(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				MaxApprovalAge: "1h",
			},
		},
	}
	record := &configProposalRecord{
		Approvals: []proposalApproval{
			{Reviewer: "ops-a", CreatedAt: time.Now().UTC().Add(-30 * time.Minute)},
			{Reviewer: "ops-b", CreatedAt: time.Now().UTC().Add(-2 * time.Hour)},
		},
	}

	if got := proposalApprovalCount(cfg, record); got != 1 {
		t.Fatalf("expected only one fresh approval, got %d", got)
	}
}

func TestEnforceProposalExpirationMarksProposalExpired(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				MaxProposalAge: "1h",
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	record := &configProposalRecord{
		ID:        "prp-expired",
		Action:    "services_replace",
		Status:    "approved",
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		Config:    &config.Config{Server: config.ServerConfig{Port: 8080}},
	}

	err = api.enforceProposalExpiration(record, time.Now().UTC())
	if err == nil {
		t.Fatalf("expected proposal expiration to be enforced")
	}
	if record.Status != "expired" {
		t.Fatalf("expected proposal status to become expired, got %q", record.Status)
	}
}

func TestPromoteProposalClonesEnvironmentAndLineage(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{Enabled: true},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	originalID, err := saveConfigProposal(
		"services_replace",
		"replace",
		"deploy-bot",
		"staging",
		"",
		"",
		nil,
		nil,
		nil,
		0,
		nil,
		0,
		0,
		"",
		false,
		"",
		"",
		"tenant-cutover",
		"Promote after staging signoff",
		"CHG-1001",
		time.Time{},
		2,
		map[string]interface{}{"action": "replace"},
		cfg,
	)
	if err != nil {
		t.Fatalf("failed to save original proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+originalID+"/promote", nil)
	q := url.Values{}
	q.Set("environment", "prod")
	q.Set("proposer", "platform-admin")
	q.Set("not_before", "2026-05-18T02:00:00Z")
	req.URL.RawQuery = q.Encode()
	req = mux.SetURLVars(req, map[string]string{"id": originalID})
	w := httptest.NewRecorder()

	api.promoteProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	proposals, err := listConfigProposals()
	if err != nil {
		t.Fatalf("failed to list proposals: %v", err)
	}
	if len(proposals) < 2 {
		t.Fatalf("expected promoted proposal to be created, got %d proposals", len(proposals))
	}

	newest, err := loadConfigProposal(proposals[0]["id"].(string))
	if err != nil {
		t.Fatalf("failed to load promoted proposal: %v", err)
	}
	if newest.PromotedFrom != originalID {
		t.Fatalf("expected promoted_from %q, got %q", originalID, newest.PromotedFrom)
	}
	if newest.Environment != "prod" {
		t.Fatalf("expected environment prod, got %q", newest.Environment)
	}
	if newest.CreatedBy != "platform-admin" {
		t.Fatalf("expected proposer platform-admin, got %q", newest.CreatedBy)
	}
	if len(newest.Approvals) != 0 {
		t.Fatalf("expected promoted proposal to reset approvals, got %d", len(newest.Approvals))
	}
}

func TestBuildProposalVerificationMatchesPromotedSource(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	sourceID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "stage approved", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save source proposal: %v", err)
	}
	sourceRecord, err := loadConfigProposal(sourceID)
	if err != nil {
		t.Fatalf("failed to load source proposal: %v", err)
	}
	promotedID, err := saveConfigProposal("services_replace", "replace", "platform-admin", "prod", sourceID, sourceRecord.ConfigHash, nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "prod scheduled", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save promoted proposal: %v", err)
	}
	record, err := loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to load promoted proposal: %v", err)
	}

	result, err := api.buildProposalVerification(record)
	if err != nil {
		t.Fatalf("expected proposal verification to succeed, got %v", err)
	}
	if integrityOK, _ := result["integrity_ok"].(bool); !integrityOK {
		t.Fatalf("expected integrity check to pass, got %v", result["integrity_ok"])
	}
	if matchesSource, _ := result["matches_source"].(bool); !matchesSource {
		t.Fatalf("expected promoted proposal to match source, got %v", result["matches_source"])
	}
}

func TestEnforceProposalVerificationRejectsDriftedPromotedProposal(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	baseCfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				RequireVerificationForPromotedHighImpactProposals: true,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: baseCfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	sourceID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "stage approved", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, baseCfg)
	if err != nil {
		t.Fatalf("failed to save source proposal: %v", err)
	}
	sourceRecord, err := loadConfigProposal(sourceID)
	if err != nil {
		t.Fatalf("failed to load source proposal: %v", err)
	}

	driftedCfg, err := cloneConfig(baseCfg)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	driftedCfg.Server.Port = 9090
	promotedID, err := saveConfigProposal("services_replace", "replace", "platform-admin", "prod", sourceID, sourceRecord.ConfigHash, nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "prod scheduled", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, driftedCfg)
	if err != nil {
		t.Fatalf("failed to save promoted proposal: %v", err)
	}
	record, err := loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to load promoted proposal: %v", err)
	}

	err = api.enforceProposalVerification(record)
	if err == nil {
		t.Fatalf("expected drifted promoted proposal to be rejected")
	}
}

func TestEnforceProposalVerificationRejectsUnhealthyShadowEvaluation(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	baseCfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				RequireVerificationForPromotedHighImpactProposals:     true,
				RequireShadowEvaluationForPromotedHighImpactProposals: true,
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []config.RouterConfig{{
					Path:                  "/auth/{rest:.*}",
					Methods:               []string{"GET"},
					ShadowTrafficPercent:  10,
					ShadowMinRequests:     1,
					ShadowMaxLatencyDelta: "10ms",
					Backends: []config.Backend{{
						URLPattern: "/api/{rest:.*}",
					}},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: baseCfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	route := baseCfg.GetAllRoutesFromServices(logging.NewLogger(false))[0]
	backend := route.Backends[0]
	destination := strings.TrimSpace(route.ServiceHost)
	gw.RecordBackendSuccessForTest(route, backend, destination, http.StatusOK, 100*time.Millisecond, time.Now().UTC())
	gw.RecordShadowResultForTest(route, backend, destination, http.StatusOK, 140*time.Millisecond, nil)

	sourceID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "stage approved", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, baseCfg)
	if err != nil {
		t.Fatalf("failed to save source proposal: %v", err)
	}
	sourceRecord, err := loadConfigProposal(sourceID)
	if err != nil {
		t.Fatalf("failed to load source proposal: %v", err)
	}
	promotedID, err := saveConfigProposal("services_replace", "replace", "platform-admin", "prod", sourceID, sourceRecord.ConfigHash, nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "prod scheduled", "CHG-1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, baseCfg)
	if err != nil {
		t.Fatalf("failed to save promoted proposal: %v", err)
	}
	record, err := loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to load promoted proposal: %v", err)
	}

	err = api.enforceProposalVerification(record)
	if err == nil || !strings.Contains(err.Error(), "shadow evaluation") {
		t.Fatalf("expected unhealthy shadow evaluation to be rejected, got %v", err)
	}
}

func TestPromotedProposalRequiresHealthyShadowVerificationStreak(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	baseCfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				RequireVerificationForPromotedHighImpactProposals:           true,
				RequireShadowEvaluationForPromotedHighImpactProposals:       true,
				MinShadowHealthyVerificationsForPromotedHighImpactProposals: 2,
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []config.RouterConfig{{
					Path:                  "/auth/{rest:.*}",
					Methods:               []string{"GET"},
					ShadowTrafficPercent:  10,
					ShadowMinRequests:     1,
					ShadowMaxLatencyDelta: "50ms",
					Backends: []config.Backend{{
						URLPattern: "/api/{rest:.*}",
					}},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: baseCfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	route := baseCfg.GetAllRoutesFromServices(logging.NewLogger(false))[0]
	backend := route.Backends[0]
	destination := strings.TrimSpace(route.ServiceHost)
	gw.RecordBackendSuccessForTest(route, backend, destination, http.StatusOK, 100*time.Millisecond, time.Now().UTC())
	gw.RecordShadowResultForTest(route, backend, destination, http.StatusOK, 120*time.Millisecond, nil)

	sourceID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "stage approved", "CHG-2", time.Time{}, 1, map[string]interface{}{"action": "replace"}, baseCfg)
	if err != nil {
		t.Fatalf("failed to save source proposal: %v", err)
	}
	sourceRecord, err := loadConfigProposal(sourceID)
	if err != nil {
		t.Fatalf("failed to load source proposal: %v", err)
	}
	promotedID, err := saveConfigProposal("services_replace", "replace", "platform-admin", "prod", sourceID, sourceRecord.ConfigHash, nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "prod scheduled", "CHG-2", time.Time{}, 1, map[string]interface{}{"action": "replace"}, baseCfg)
	if err != nil {
		t.Fatalf("failed to save promoted proposal: %v", err)
	}
	record, err := loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to load promoted proposal: %v", err)
	}

	if err := api.enforceProposalVerification(record); err == nil || !strings.Contains(err.Error(), "current streak: 1") {
		t.Fatalf("expected first healthy shadow verification to be insufficient, got %v", err)
	}

	record, err = loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to reload proposal after first verification: %v", err)
	}
	if record.ShadowVerificationPasses != 1 {
		t.Fatalf("expected first healthy shadow verification streak to be 1, got %d", record.ShadowVerificationPasses)
	}

	if err := api.enforceProposalVerification(record); err != nil {
		t.Fatalf("expected verification to pass after second consecutive healthy check, got %v", err)
	}

	record, err = loadConfigProposal(promotedID)
	if err != nil {
		t.Fatalf("failed to reload proposal after second verification: %v", err)
	}
	if record.ShadowVerificationPasses != 2 {
		t.Fatalf("expected second healthy shadow verification streak to be 2, got %d", record.ShadowVerificationPasses)
	}
	if !record.ShadowReady || record.ShadowReadyAt.IsZero() {
		t.Fatalf("expected proposal to become shadow-ready after required streak, got ready=%v at=%v", record.ShadowReady, record.ShadowReadyAt)
	}
}

func TestBuildCanaryApplyConfigLimitsChangesToSelectedService(t *testing.T) {
	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
				{
					Name: "billing",
					Host: "http://billing-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/invoices", Method: "GET", Backends: []config.Backend{{URLPattern: "/invoices"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone current config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"
	proposalCfg.Services[0].Services[1].Host = "http://billing-v2:8080"

	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	record := &configProposalRecord{
		Action:         "services_replace",
		Config:         proposalCfg,
		CanaryServices: []string{"identity"},
	}

	nextCfg, summary, err := api.buildCanaryApplyConfig(record)
	if err != nil {
		t.Fatalf("expected canary config build to succeed, got %v", err)
	}
	services := flattenServices(nextCfg)
	if services[0].Host != "http://identity-v2:8080" {
		t.Fatalf("expected identity service to use canary host, got %q", services[0].Host)
	}
	if services[1].Host != "http://billing-v1:8080" {
		t.Fatalf("expected billing service to stay unchanged, got %q", services[1].Host)
	}
	if canary, _ := summary["canary"].(bool); !canary {
		t.Fatalf("expected summary to mark canary apply")
	}
}

func TestBuildCanaryApplyConfigCreatesHeaderScopedCanaryService(t *testing.T) {
	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone current config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	record := &configProposalRecord{
		Action:         "services_replace",
		Config:         proposalCfg,
		CanaryServices: []string{"identity"},
		CanaryHeaders:  []string{"X-Iket-Canary=identity-v2"},
	}

	nextCfg, summary, err := api.buildCanaryApplyConfig(record)
	if err != nil {
		t.Fatalf("expected header-scoped canary config build to succeed, got %v", err)
	}
	services := flattenServices(nextCfg)
	if len(services) != 2 {
		t.Fatalf("expected stable and canary services, got %d", len(services))
	}
	if services[0].Host != "http://identity-v1:8080" {
		t.Fatalf("expected stable service to remain unchanged, got %q", services[0].Host)
	}
	if services[1].Name != "identity__canary" {
		t.Fatalf("expected canary service name identity__canary, got %q", services[1].Name)
	}
	if services[1].Host != "http://identity-v2:8080" {
		t.Fatalf("expected canary service to use proposed host, got %q", services[1].Host)
	}
	if services[1].Routes[0].MatchHeaders["X-Iket-Canary"] != "identity-v2" {
		t.Fatalf("expected canary route to carry header matcher, got %v", services[1].Routes[0].MatchHeaders)
	}
	if strategy, _ := summary["canary_strategy"].(string); strategy != "header_scoped" {
		t.Fatalf("expected header_scoped canary strategy, got %q", strategy)
	}
}

func TestBuildCanaryApplyConfigCreatesPercentageScopedCanaryService(t *testing.T) {
	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone current config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	record := &configProposalRecord{
		Action:         "services_replace",
		Config:         proposalCfg,
		CanaryServices: []string{"identity"},
		CanaryPercent:  25,
	}

	nextCfg, summary, err := api.buildCanaryApplyConfig(record)
	if err != nil {
		t.Fatalf("expected percentage canary config build to succeed, got %v", err)
	}
	services := flattenServices(nextCfg)
	if len(services) != 2 {
		t.Fatalf("expected stable and canary services, got %d", len(services))
	}
	if services[1].Routes[0].MatchPercent != 25 {
		t.Fatalf("expected canary route to carry 25 percent match, got %d", services[1].Routes[0].MatchPercent)
	}
	if strategy, _ := summary["canary_strategy"].(string); strategy != "percentage" {
		t.Fatalf("expected percentage canary strategy, got %q", strategy)
	}
}

func TestApplyProposalWithCanaryTransitionsToCanaryActive(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
				{
					Name: "billing",
					Host: "http://billing-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/invoices", Method: "GET", Backends: []config.Backend{{URLPattern: "/invoices"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"
	proposalCfg.Services[0].Services[1].Host = "http://billing-v2:8080"

	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "canary start", "CHG-2", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()

	api.applyProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load proposal: %v", err)
	}
	if record.Status != "canary_active" {
		t.Fatalf("expected proposal status canary_active, got %q", record.Status)
	}

	services := flattenServices(gw.GetConfig())
	if services[0].Host != "http://identity-v2:8080" {
		t.Fatalf("expected identity to be updated during canary apply, got %q", services[0].Host)
	}
	if services[1].Host != "http://billing-v1:8080" {
		t.Fatalf("expected billing to remain unchanged during canary apply, got %q", services[1].Host)
	}
}

func TestCompleteProposalCanaryAppliesFullProposal(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v2:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
				{
					Name: "billing",
					Host: "http://billing-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/invoices", Method: "GET", Backends: []config.Backend{{URLPattern: "/invoices"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[1].Host = "http://billing-v2:8080"

	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "canary finish", "CHG-3", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}
	proposalRecord, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load proposal: %v", err)
	}
	proposalRecord.Status = "canary_active"
	if err := saveConfigProposalRecord(proposalRecord); err != nil {
		t.Fatalf("failed to persist canary-active status: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/canary/complete?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()

	api.completeProposalCanary(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	proposalRecord, err = loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	if proposalRecord.Status != "applied" {
		t.Fatalf("expected proposal status applied, got %q", proposalRecord.Status)
	}

	services := flattenServices(gw.GetConfig())
	if services[1].Host != "http://billing-v2:8080" {
		t.Fatalf("expected billing to be updated on canary completion, got %q", services[1].Host)
	}
}

func TestEvaluateProposalCanaryAndBlockCompletionWhenThresholdsFail(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	logger := logging.NewLogger(false)
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logger}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logger, nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 10, nil, 1, 0.10, "500ms", false, "", "", "rollout", "guarded canary", "CHG-4", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	applyReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	applyReq = mux.SetURLVars(applyReq, map[string]string{"id": proposalID})
	applyResp := httptest.NewRecorder()
	api.applyProposal(applyResp, applyReq)
	if applyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from initial guarded canary apply, got %d: %s", applyResp.Code, applyResp.Body.String())
	}

	logger.Info("HTTP request",
		logging.String("service_name", "identity__canary"),
		logging.String("route_name", "/auth"),
		logging.Int("status_code", 500),
		logging.Duration("duration", 800*time.Millisecond),
	)

	evalReq := httptest.NewRequest("GET", "/api/v1/proposals/"+proposalID+"/canary/evaluate", nil)
	evalReq = mux.SetURLVars(evalReq, map[string]string{"id": proposalID})
	evalResp := httptest.NewRecorder()
	api.evaluateProposalCanary(evalResp, evalReq)
	if evalResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from canary evaluation, got %d: %s", evalResp.Code, evalResp.Body.String())
	}
	if !strings.Contains(evalResp.Body.String(), `"healthy":false`) {
		t.Fatalf("expected unhealthy canary evaluation, got %s", evalResp.Body.String())
	}

	completeReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/canary/complete?reviewer=ops-lead", nil)
	completeReq = mux.SetURLVars(completeReq, map[string]string{"id": proposalID})
	completeResp := httptest.NewRecorder()
	api.completeProposalCanary(completeResp, completeReq)
	if completeResp.Code != http.StatusOK {
		t.Fatalf("expected 200 with rollback payload when guarded canary fails thresholds, got %d: %s", completeResp.Code, completeResp.Body.String())
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal after rollback: %v", err)
	}
	if record.Status != "canary_aborted" {
		t.Fatalf("expected proposal status canary_aborted after rollback, got %q", record.Status)
	}
	services := flattenServices(gw.GetConfig())
	if services[0].Host != "http://identity-v1:8080" {
		t.Fatalf("expected rollback to restore identity-v1, got %q", services[0].Host)
	}
}

func TestAdvanceProposalCanaryMovesToNextStep(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	logger := logging.NewLogger(false)
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logger}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logger, nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 10, []int{10, 25, 100}, 0, 0, "", false, "", "", "rollout", "step canary", "CHG-5", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	applyReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	applyReq = mux.SetURLVars(applyReq, map[string]string{"id": proposalID})
	applyResp := httptest.NewRecorder()
	api.applyProposal(applyResp, applyReq)
	if applyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from initial canary apply, got %d: %s", applyResp.Code, applyResp.Body.String())
	}

	advanceReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/canary/advance?reviewer=ops-lead", nil)
	advanceReq = mux.SetURLVars(advanceReq, map[string]string{"id": proposalID})
	advanceResp := httptest.NewRecorder()
	api.advanceProposalCanary(advanceResp, advanceReq)
	if advanceResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from canary advance, got %d: %s", advanceResp.Code, advanceResp.Body.String())
	}

	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	if record.CanaryPercent != 25 {
		t.Fatalf("expected canary percent 25 after advance, got %d", record.CanaryPercent)
	}

	services := flattenServices(gw.GetConfig())
	found := false
	for _, svc := range services {
		if svc.Name != "identity__canary" {
			continue
		}
		found = true
		if len(svc.Routes) == 0 || svc.Routes[0].MatchPercent != 25 {
			t.Fatalf("expected canary route matchPercent 25, got %+v", svc.Routes)
		}
	}
	if !found {
		t.Fatalf("expected identity__canary service to exist after advance")
	}
}

func TestReconcileProposalCanaryAdvancesHealthyStep(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	logger := logging.NewLogger(false)
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logger}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logger, nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 10, []int{10, 25, 100}, 0, 0, "", false, "", "", "rollout", "step canary", "CHG-6", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	applyReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	applyReq = mux.SetURLVars(applyReq, map[string]string{"id": proposalID})
	applyResp := httptest.NewRecorder()
	api.applyProposal(applyResp, applyReq)
	if applyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from initial canary apply, got %d: %s", applyResp.Code, applyResp.Body.String())
	}

	reconcileReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/canary/reconcile?reviewer=ops-lead", nil)
	reconcileReq = mux.SetURLVars(reconcileReq, map[string]string{"id": proposalID})
	reconcileResp := httptest.NewRecorder()
	api.reconcileProposalCanary(reconcileResp, reconcileReq)
	if reconcileResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from canary reconcile, got %d: %s", reconcileResp.Code, reconcileResp.Body.String())
	}
	if !strings.Contains(reconcileResp.Body.String(), `"action_taken":"advance"`) {
		t.Fatalf("expected reconcile to advance canary, got %s", reconcileResp.Body.String())
	}

	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	if record.CanaryPercent != 25 {
		t.Fatalf("expected canary percent 25 after reconcile, got %d", record.CanaryPercent)
	}
}

func TestReconcileProposalCanaryRollsBackUnhealthyCanary(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	logger := logging.NewLogger(false)
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logger}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logger, nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 10, []int{10, 25, 100}, 1, 0.10, "500ms", false, "", "", "rollout", "guarded canary", "CHG-7", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	applyReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	applyReq = mux.SetURLVars(applyReq, map[string]string{"id": proposalID})
	applyResp := httptest.NewRecorder()
	api.applyProposal(applyResp, applyReq)
	if applyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from initial canary apply, got %d: %s", applyResp.Code, applyResp.Body.String())
	}

	logger.Info("HTTP request",
		logging.String("service_name", "identity__canary"),
		logging.String("route_name", "/auth"),
		logging.Int("status_code", 500),
		logging.Duration("duration", 800*time.Millisecond),
	)

	reconcileReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/canary/reconcile?reviewer=ops-lead", nil)
	reconcileReq = mux.SetURLVars(reconcileReq, map[string]string{"id": proposalID})
	reconcileResp := httptest.NewRecorder()
	api.reconcileProposalCanary(reconcileResp, reconcileReq)
	if reconcileResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from canary reconcile rollback, got %d: %s", reconcileResp.Code, reconcileResp.Body.String())
	}
	if !strings.Contains(reconcileResp.Body.String(), `"action_taken":"rollback"`) {
		t.Fatalf("expected reconcile to roll back canary, got %s", reconcileResp.Body.String())
	}

	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal after rollback: %v", err)
	}
	if record.Status != "canary_aborted" {
		t.Fatalf("expected proposal status canary_aborted after reconcile rollback, got %q", record.Status)
	}
	services := flattenServices(gw.GetConfig())
	if services[0].Host != "http://identity-v1:8080" {
		t.Fatalf("expected rollback to restore identity-v1, got %q", services[0].Host)
	}
}

func TestAutoReconcileCanaryAdvancesWhenDue(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name: "identity",
					Host: "http://identity-v1:8080",
					Routes: []config.RouterConfig{
						{Path: "/auth", Method: "GET", Backends: []config.Backend{{URLPattern: "/auth"}}},
					},
				},
			},
		}},
	}
	proposalCfg, err := cloneConfig(current)
	if err != nil {
		t.Fatalf("failed to clone config: %v", err)
	}
	proposalCfg.Services[0].Services[0].Host = "http://identity-v2:8080"

	logger := logging.NewLogger(false)
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: current, Logger: logger}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logger, nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", []string{"identity"}, nil, nil, 10, []int{10, 25, 100}, 0, 0, "", true, "1s", "ops-bot", "rollout", "auto step canary", "CHG-8", time.Time{}, 1, map[string]interface{}{"action": "replace"}, proposalCfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	applyReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/apply?reviewer=ops-lead", nil)
	applyReq = mux.SetURLVars(applyReq, map[string]string{"id": proposalID})
	applyResp := httptest.NewRecorder()
	api.applyProposal(applyResp, applyReq)
	if applyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from initial canary apply, got %d: %s", applyResp.Code, applyResp.Body.String())
	}

	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	if record.CanaryNextReconcile.IsZero() {
		t.Fatalf("expected active auto canary to schedule next reconcile")
	}

	api.reconcileAutoCanaries(record.CanaryNextReconcile.Add(10 * time.Millisecond))

	record, err = loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal after auto reconcile: %v", err)
	}
	if record.CanaryPercent != 25 {
		t.Fatalf("expected canary percent 25 after automatic reconcile, got %d", record.CanaryPercent)
	}
	if record.ReviewedBy != "ops-bot" {
		t.Fatalf("expected automatic reconcile reviewer ops-bot, got %q", record.ReviewedBy)
	}
}

func TestApproveProposalEmitsNotificationWebhook(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	eventCh := make(chan map[string]interface{}, 1)
	headerCh := make(chan http.Header, 1)
	bodyCh := make(chan []byte, 1)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read webhook body: %v", err)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		headerCh <- r.Header.Clone()
		bodyCh <- rawBody
		eventCh <- payload
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:             server.URL,
					Events:          []string{"proposal.approved"},
					Timeout:         "2s",
					SigningSecret:   "super-secret",
					SignatureHeader: "X-Test-Signature",
					TimestampHeader: "X-Test-Timestamp",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "notify approval", "CHG-N1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead&review_note=Approved", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	select {
	case payload := <-eventCh:
		headers := <-headerCh
		rawBody := <-bodyCh
		if payload["event"] != "proposal.approved" {
			t.Fatalf("expected proposal.approved event, got %v", payload["event"])
		}
		if payload["proposal_id"] != proposalID {
			t.Fatalf("expected proposal id %s, got %v", proposalID, payload["proposal_id"])
		}
		if payload["reviewer"] != "ops-lead" {
			t.Fatalf("expected reviewer ops-lead, got %v", payload["reviewer"])
		}
		timestamp := headers.Get("X-Test-Timestamp")
		if timestamp == "" {
			t.Fatalf("expected X-Test-Timestamp header to be set")
		}
		expectedSignature := signNotificationWebhook("super-secret", timestamp, rawBody)
		if headers.Get("X-Test-Signature") != expectedSignature {
			t.Fatalf("expected signed webhook header %q, got %q", expectedSignature, headers.Get("X-Test-Signature"))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for webhook event")
	}
}

func TestApproveProposalEmitsSlackFormattedNotification(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	bodyCh := make(chan map[string]interface{}, 1)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode slack webhook payload: %v", err)
		}
		bodyCh <- payload
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Format: "slack",
					Events: []string{"proposal.approved"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "notify slack", "CHG-N2", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	select {
	case payload := <-bodyCh:
		text, _ := payload["text"].(string)
		if !strings.Contains(text, "proposal.approved") {
			t.Fatalf("expected slack text to contain event, got %q", text)
		}
		if !strings.Contains(text, proposalID) {
			t.Fatalf("expected slack text to contain proposal id, got %q", text)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for slack webhook event")
	}
}

func TestApproveProposalRetriesWebhookAndPersistsDeliveryHistory(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "ops-events",
					URL:          server.URL,
					Events:       []string{"proposal.approved"},
					RetryCount:   1,
					RetryBackoff: "1ms",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "retry delivery", "CHG-N3", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if requests != 2 {
		t.Fatalf("expected webhook retry to send 2 requests, got %d", requests)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 persisted delivery record, got %d", len(deliveries))
	}
	if deliveries[0]["success"] != true {
		t.Fatalf("expected persisted delivery to be successful, got %v", deliveries[0]["success"])
	}
	if deliveries[0]["attempts"] != float64(2) && deliveries[0]["attempts"] != 2 {
		t.Fatalf("expected persisted delivery attempts to be 2, got %v", deliveries[0]["attempts"])
	}
}

func TestReplayNotificationDeliveryCreatesNewDeliveryRecord(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "ops-events",
					URL:    server.URL,
					Events: []string{"proposal.approved"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "replay delivery", "CHG-N4", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	approveReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	approveReq = mux.SetURLVars(approveReq, map[string]string{"id": proposalID})
	approveResp := httptest.NewRecorder()
	api.approveProposal(approveResp, approveReq)
	if approveResp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", approveResp.Code, approveResp.Body.String())
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 delivery before replay, got %d", len(deliveries))
	}
	sourceID, _ := deliveries[0]["id"].(string)
	if sourceID == "" {
		t.Fatalf("expected delivery id in persisted record")
	}

	replayReq := httptest.NewRequest("POST", "/api/v1/notifications/deliveries/"+sourceID+"/replay", nil)
	replayReq = mux.SetURLVars(replayReq, map[string]string{"id": sourceID})
	replayResp := httptest.NewRecorder()
	api.replayNotificationDelivery(replayResp, replayReq)
	if replayResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from replay, got %d: %s", replayResp.Code, replayResp.Body.String())
	}

	if requests != 2 {
		t.Fatalf("expected webhook server to receive 2 requests after replay, got %d", requests)
	}

	deliveries, err = listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries after replay: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 deliveries after replay, got %d", len(deliveries))
	}
	foundReplay := false
	for _, delivery := range deliveries {
		if delivery["replay_of"] == sourceID {
			foundReplay = true
			break
		}
	}
	if !foundReplay {
		t.Fatalf("expected replay delivery linked back to source %s", sourceID)
	}
}

func TestListNotificationDeliveriesAppliesFilters(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-a",
		Event:         "proposal.approved",
		ProposalID:    "prp-1",
		WebhookName:   "ops-events",
		WebhookURL:    "https://ops.example.com/a",
		WebhookFormat: "slack",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       true,
		Attempts:      1,
	})
	if err != nil {
		t.Fatalf("failed to save first delivery record: %v", err)
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-b",
		Event:         "proposal.canary_aborted",
		ProposalID:    "prp-2",
		WebhookName:   "pager",
		WebhookURL:    "https://ops.example.com/b",
		WebhookFormat: "generic",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       false,
		Attempts:      2,
		LastError:     "webhook responded with status 500",
	})
	if err != nil {
		t.Fatalf("failed to save second delivery record: %v", err)
	}

	api := NewManagementAPI(mustTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}}), logging.NewLogger(false), nil)
	req := httptest.NewRequest("GET", "/api/v1/notifications/deliveries?event=proposal.canary_aborted&success=false&webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.listNotificationDeliveries(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	deliveries, ok := payload["deliveries"].([]interface{})
	if !ok {
		t.Fatalf("expected deliveries array, got %T", payload["deliveries"])
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 filtered delivery, got %d", len(deliveries))
	}
	item := deliveries[0].(map[string]interface{})
	if item["id"] != "ntf-b" {
		t.Fatalf("expected filtered delivery ntf-b, got %v", item["id"])
	}
}

func TestReplayFailedNotificationDeliveriesReplaysMatchingFailures(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	payload := managementWebhookEvent{
		Event:      "proposal.canary_aborted",
		OccurredAt: time.Now().UTC(),
		ProposalID: "prp-2",
	}
	webhook := config.NotificationWebhook{
		Name:   "pager",
		URL:    server.URL,
		Events: []string{"proposal.canary_aborted"},
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-failed",
		Event:         payload.Event,
		ProposalID:    payload.ProposalID,
		WebhookName:   webhook.Name,
		WebhookURL:    webhook.URL,
		WebhookFormat: webhook.Format,
		OccurredAt:    payload.OccurredAt,
		DeliveredAt:   time.Now().UTC(),
		Success:       false,
		Attempts:      1,
		LastError:     "webhook responded with status 500",
		Webhook:       webhook,
		Payload:       payload,
	})
	if err != nil {
		t.Fatalf("failed to save failed delivery record: %v", err)
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-success",
		Event:         "proposal.approved",
		ProposalID:    "prp-1",
		WebhookName:   "ops-events",
		WebhookURL:    "https://ops.example.com/a",
		WebhookFormat: "slack",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       true,
		Attempts:      1,
	})
	if err != nil {
		t.Fatalf("failed to save success delivery record: %v", err)
	}

	api := NewManagementAPI(mustTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}}), logging.NewLogger(false), nil)
	req := httptest.NewRequest("POST", "/api/v1/notifications/deliveries/replay-failed?event=proposal.canary_aborted&webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.replayFailedNotificationDeliveries(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if requests != 1 {
		t.Fatalf("expected 1 replayed webhook request, got %d", requests)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list deliveries after bulk replay: %v", err)
	}
	if len(deliveries) != 3 {
		t.Fatalf("expected 3 delivery records after replay, got %d", len(deliveries))
	}
}

func TestNotifyProposalQueueDigestEmitsDigestAndSLABreachEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N1", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?status=pending&urgency=overdue", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected 2 notification events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "proposal.digest") || !strings.Contains(strings.Join(receivedEvents, ","), "proposal.sla_breach") {
		t.Fatalf("expected proposal.digest and proposal.sla_breach events, got %v", receivedEvents)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 persisted delivery records, got %d", len(deliveries))
	}
}

func TestReconcileProposalQueueDigestNotificationsDebouncesUnchangedDigests(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					Notifications: config.ProposalQueueNotificationPolicy{
						Enabled:                 true,
						Interval:                "1m",
						MinNotificationInterval: "30s",
						OnlyOnChange:            true,
						Environments:            []string{"prod"},
					},
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N2", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	now := time.Now().UTC()
	api.reconcileProposalQueueDigestNotifications(now)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected first reconcile to emit 2 events, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.reconcileProposalQueueDigestNotifications(now.Add(2 * time.Minute))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected unchanged digest to be suppressed, got %d events (%v)", len(receivedEvents), receivedEvents)
	}

	secondID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked second", "CHG-N3", time.Now().UTC().Add(time.Hour), 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save second blocked proposal: %v", err)
	}
	secondRecord, err := loadConfigProposal(secondID)
	if err != nil {
		t.Fatalf("failed to load second blocked proposal: %v", err)
	}
	secondRecord.CreatedAt = time.Now().UTC().Add(-3 * time.Hour)
	if err := saveConfigProposalRecord(secondRecord); err != nil {
		t.Fatalf("failed to persist second blocked proposal: %v", err)
	}

	api.reconcileProposalQueueDigestNotifications(now.Add(4 * time.Minute))
	if len(receivedEvents) != 4 {
		t.Fatalf("expected changed digest to emit another 2 events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 3)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(r.Header.Get("X-Iket-Event")))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "digest-all",
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
				{
					Name:              "sla-high-threshold",
					URL:               server.URL,
					Events:            []string{"proposal.sla_breach"},
					MinSLABreachCount: 2,
					Environments:      []string{"prod"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N4", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	digestCount := 0
	slaCount := 0
	for _, event := range received {
		if strings.Contains(event, "proposal.digest") {
			digestCount++
		}
		if strings.Contains(event, "proposal.sla_breach") {
			slaCount++
		}
	}
	if digestCount != 1 {
		t.Fatalf("expected exactly one digest delivery, got %d (%v)", digestCount, received)
	}
	if slaCount != 1 {
		t.Fatalf("expected only the low-threshold webhook to receive proposal.sla_breach, got %d (%v)", slaCount, received)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSustainedSLABreachThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	generalReceived := make([]string, 0, 4)
	escalationReceived := make([]string, 0, 2)
	generalServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode general webhook payload: %v", err)
		}
		generalReceived = append(generalReceived, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer generalServer.Close()
	escalationServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode escalation webhook payload: %v", err)
		}
		escalationReceived = append(escalationReceived, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer escalationServer.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "digest-all",
					URL:    generalServer.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
				{
					Name:                      "sla-sustained",
					URL:                       escalationServer.URL,
					Events:                    []string{"proposal.sla_breach"},
					Environments:              []string{"prod"},
					MinConsecutiveSLABreaches: 2,
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N5", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(escalationReceived) != 0 {
		t.Fatalf("expected sustained escalation webhook to stay quiet on first breach, got %v", escalationReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	generalSLACount := 0
	for _, event := range generalReceived {
		if event == "proposal.sla_breach" {
			generalSLACount++
		}
	}
	if generalSLACount != 2 {
		t.Fatalf("expected general webhook to receive two proposal.sla_breach events, got %d (%v)", generalSLACount, generalReceived)
	}
	if len(escalationReceived) != 1 || escalationReceived[0] != "proposal.sla_breach" {
		t.Fatalf("expected sustained escalation webhook to receive exactly one proposal.sla_breach after the second breach, got %v", escalationReceived)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachTierThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	elevatedReceived := make([]string, 0, 2)
	criticalReceived := make([]string, 0, 2)
	elevatedServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode elevated webhook payload: %v", err)
		}
		elevatedReceived = append(elevatedReceived, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer elevatedServer.Close()
	criticalServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode critical webhook payload: %v", err)
		}
		criticalReceived = append(criticalReceived, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer criticalServer.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:             "sla-elevated",
					URL:              elevatedServer.URL,
					Events:           []string{"proposal.sla_breach"},
					Environments:     []string{"prod"},
					MinSLABreachTier: "elevated",
				},
				{
					Name:             "sla-critical",
					URL:              criticalServer.URL,
					Events:           []string{"proposal.sla_breach"},
					Environments:     []string{"prod"},
					MinSLABreachTier: "critical",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N6", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(elevatedReceived) != 0 || len(criticalReceived) != 0 {
		t.Fatalf("expected no tiered escalation on first warning breach, got elevated=%v critical=%v", elevatedReceived, criticalReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(elevatedReceived) != 1 || elevatedReceived[0] != "proposal.sla_breach:elevated" {
		t.Fatalf("expected elevated webhook to receive one elevated event after second breach, got %v", elevatedReceived)
	}
	if len(criticalReceived) != 0 {
		t.Fatalf("expected critical webhook to stay quiet after elevated-only breach, got %v", criticalReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected third notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(criticalReceived) != 1 || criticalReceived[0] != "proposal.sla_breach:critical" {
		t.Fatalf("expected critical webhook to receive one critical event after third breach, got %v", criticalReceived)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachCooldownWithTierBypass(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode cooldown webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:              "sla-cooldown",
					URL:               server.URL,
					Events:            []string{"proposal.sla_breach"},
					Environments:      []string{"prod"},
					MinSLABreachTier:  "warning",
					SLABreachCooldown: "1h",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N7", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	for i := 0; i < 4; i++ {
		resp := httptest.NewRecorder()
		api.notifyProposalQueueDigest(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("expected notify %d to return 200, got %d: %s", i+1, resp.Code, resp.Body.String())
		}
	}

	expected := []string{
		"proposal.sla_breach:warning",
		"proposal.sla_breach:elevated",
		"proposal.sla_breach:critical",
	}
	if !reflect.DeepEqual(received, expected) {
		t.Fatalf("expected cooldown webhook to suppress repeated same-tier critical alert while allowing tier rises, got %v want %v", received, expected)
	}
}

func TestNotifyProposalQueueDigestEmitsSLAResolvedForSameIncident(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode lifecycle webhook payload: %v", err)
		}
		event := strings.TrimSpace(fmt.Sprint(payload["event"]))
		data, _ := payload["data"].(map[string]interface{})
		incidentID := ""
		if event == "proposal.sla_breach" {
			if state, ok := data["sla_breach_state"].(map[string]interface{}); ok {
				incidentID = strings.TrimSpace(fmt.Sprint(state["incident_id"]))
			}
		}
		if event == "proposal.sla_resolved" {
			incidentID = strings.TrimSpace(fmt.Sprint(data["incident_id"]))
		}
		received = append(received, webhookRecord{Event: event, IncidentID: incidentID})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "lifecycle",
					URL:          server.URL,
					Events:       []string{"proposal.sla_breach", "proposal.sla_resolved"},
					Environments: []string{"prod"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N8", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected breach notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	record, err = loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC()
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist resolved proposal: %v", err)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected resolved notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	breachIncident := ""
	resolvedIncident := ""
	for _, item := range received {
		if item.Event == "proposal.sla_breach" && breachIncident == "" {
			breachIncident = item.IncidentID
		}
		if item.Event == "proposal.sla_resolved" && resolvedIncident == "" {
			resolvedIncident = item.IncidentID
		}
	}
	if strings.TrimSpace(breachIncident) == "" {
		t.Fatalf("expected proposal.sla_breach with incident id, got %v", received)
	}
	if strings.TrimSpace(resolvedIncident) == "" {
		t.Fatalf("expected proposal.sla_resolved with incident id, got %v", received)
	}
	if breachIncident != resolvedIncident {
		t.Fatalf("expected resolved incident id to match breach incident id, got breach=%q resolved=%q", breachIncident, resolvedIncident)
	}
}

func TestNotifyProposalQueueDigestEmitsSLAStageChangedProgression(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type stageRecord struct {
		Previous   string
		Current    string
		IncidentID string
	}
	stages := make([]stageRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode stage webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) != "proposal.sla_stage_changed" {
			w.WriteHeader(http.StatusOK)
			return
		}
		data, _ := payload["data"].(map[string]interface{})
		stages = append(stages, stageRecord{
			Previous:   strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:    strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "stage-events",
					URL:          server.URL,
					Events:       []string{"proposal.sla_stage_changed"},
					Environments: []string{"prod"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N9", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first stage notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second stage notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	if len(stages) != 2 {
		t.Fatalf("expected two stage change events, got %d (%v)", len(stages), stages)
	}
	if stages[0].Previous != "" || stages[0].Current != "warning" {
		t.Fatalf("expected first stage change to open warning incident, got %+v", stages[0])
	}
	if stages[1].Previous != "warning" || stages[1].Current != "elevated" {
		t.Fatalf("expected second stage change to elevate warning -> elevated, got %+v", stages[1])
	}
	if strings.TrimSpace(stages[0].IncidentID) == "" || stages[0].IncidentID != stages[1].IncidentID {
		t.Fatalf("expected both stage changes to share one incident id, got %+v", stages)
	}
}

func TestGetGatewayBackendsReturnsBackendStatuses(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/auth/{rest:.*}",
					Methods: []string{"GET"},
					Backends: []config.Backend{
						{
							URLPattern:      "/v1/{rest:.*}",
							Host:            "http://identity-v1:8080",
							Weight:          2,
							HealthCheckPath: "/health",
						},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest("GET", "/api/v1/gateway/backends", nil)
	resp := httptest.NewRecorder()
	api.getGatewayBackends(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	backends, ok := payload["backends"].([]interface{})
	if !ok || len(backends) != 1 {
		t.Fatalf("expected one backend status entry, got %T len=%d", payload["backends"], len(backends))
	}
	entry := backends[0].(map[string]interface{})
	if entry["service_name"] != "identity" {
		t.Fatalf("expected service_name identity, got %v", entry["service_name"])
	}
	if entry["health_check_path"] != "/health" {
		t.Fatalf("expected health_check_path /health, got %v", entry["health_check_path"])
	}
}

func TestGetGatewayRoutePolicyReturnsResolvedInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		AIPolicyPresets: map[string]config.AIPolicyPreset{
			"org-safe": {
				AllowedModels: []string{"gpt-4.1-mini"},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				AIPolicyPresets: map[string]config.AIPolicyPreset{
					"service-strict": {
						RequiredRequestHeaders: []string{"X-Agent-Session"},
					},
				},
				Routes: []config.RouterConfig{{
					Path:                "/ai/chat",
					Methods:             []string{"POST"},
					AIPolicyPresetChain: []string{"org-safe"},
					AIPolicyPreset:      "service-strict",
					AllowedModels:       []string{"gpt-4.1"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy?path=/ai/chat&method=POST&bucket_key=inspect", nil)
	resp := httptest.NewRecorder()
	api.getGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			ServiceName      string                   `json:"service_name"`
			RoutePath        string                   `json:"route_path"`
			Method           string                   `json:"method"`
			AppliedPresets   []map[string]interface{} `json:"applied_presets"`
			EffectivePolicy  map[string]interface{}   `json:"effective_policy"`
			FieldSources     map[string]string        `json:"field_sources"`
			AvailablePresets []string                 `json:"available_presets"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.ServiceName != "agent" || payload.Inspection.RoutePath != "/ai/chat" || payload.Inspection.Method != "POST" {
		t.Fatalf("unexpected inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if payload.Inspection.FieldSources["AllowedModels"] != "route" {
		t.Fatalf("expected AllowedModels source route, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["RequiredRequestHeaders"] != "preset:service-strict" {
		t.Fatalf("expected RequiredRequestHeaders source preset:service-strict, got %+v", payload.Inspection.FieldSources)
	}
	models, ok := payload.Inspection.EffectivePolicy["AllowedModels"].([]interface{})
	if !ok || len(models) != 1 || models[0] != "gpt-4.1" {
		t.Fatalf("expected route override models, got %+v", payload.Inspection.EffectivePolicy["AllowedModels"])
	}
}

func TestGetGatewayRoutePolicyCanResolveGraphQLOperation(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:          "/graphql",
					Methods:       []string{"POST"},
					Protocol:      "graphql",
					AllowedModels: []string{"gpt-4.1-mini"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							AllowedModels:        []string{"gpt-4.1"},
							RequireAgentActionID: true,
							AgentActionRisk:      "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy?path=/graphql&method=POST&operation_name=toolmutation", nil)
	resp := httptest.NewRecorder()
	api.getGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			GraphQLOperation        string                 `json:"graphql_operation"`
			GraphQLOperationMatched bool                   `json:"graphql_operation_matched"`
			EffectivePolicy         map[string]interface{} `json:"effective_policy"`
			FieldSources            map[string]string      `json:"field_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.GraphQLOperation != "ToolMutation" || !payload.Inspection.GraphQLOperationMatched {
		t.Fatalf("expected matched canonical operation, got %+v", payload.Inspection)
	}
	if payload.Inspection.FieldSources["AllowedModels"] != "graphql_operation:ToolMutation" {
		t.Fatalf("expected operation source attribution, got %+v", payload.Inspection.FieldSources)
	}
	models, ok := payload.Inspection.EffectivePolicy["AllowedModels"].([]interface{})
	if !ok || len(models) != 1 || models[0] != "gpt-4.1" {
		t.Fatalf("expected operation models in effective policy, got %+v", payload.Inspection.EffectivePolicy["AllowedModels"])
	}
	if payload.Inspection.EffectivePolicy["RequireAgentActionID"] != true {
		t.Fatalf("expected operation action id requirement, got %+v", payload.Inspection.EffectivePolicy)
	}
}

func TestGetGatewayRoutePolicyCanRequireGraphQLOperationMatch(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentActionID: true,
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy?path=/graphql&method=POST&operation_name=MissingMutation&require_operation_match=true", nil)
	resp := httptest.NewRecorder()
	api.getGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeValidationError || !strings.Contains(payload.Error.Message, "MissingMutation") {
		t.Fatalf("expected unmatched operation validation error, got %+v", payload.Error)
	}
}

func TestDiffGatewayRoutePolicyReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:          "/ai/chat",
						Methods:       []string{"POST"},
						RequireAuth:   true,
						AllowedModels: []string{"gpt-4.1"},
						IdentityProjection: &config.IdentityProjectionConfig{
							SubjectHeader: "X-Subject",
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
					{
						Path:                   "/ai/search",
						Methods:                []string{"POST"},
						RequireAuth:            true,
						AllowedModels:          []string{"gpt-4.1-mini"},
						RequiredRequestHeaders: []string{"X-Agent-Session"},
						IdentityProjection: &config.IdentityProjectionConfig{
							SubjectHeader: "X-Agent-Subject",
							TenantHeader:  "X-Tenant",
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/ai/chat&from_method=POST&to_path=/ai/search&to_method=POST", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			ChangedFieldCount                   int `json:"changed_field_count"`
			ChangedIdentityProjectionFieldCount int `json:"changed_identity_projection_field_count"`
			ChangedFields                       []struct {
				Field string `json:"field"`
			} `json:"changed_fields"`
			ChangedIdentityProjectionFields []struct {
				Field string `json:"field"`
			} `json:"changed_identity_projection_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.ChangedFieldCount < 2 {
		t.Fatalf("expected at least two changed fields, got %+v", payload.Diff)
	}
	fieldNames := make(map[string]struct{}, len(payload.Diff.ChangedFields))
	for _, entry := range payload.Diff.ChangedFields {
		fieldNames[entry.Field] = struct{}{}
	}
	if _, ok := fieldNames["AllowedModels"]; !ok {
		t.Fatalf("expected AllowedModels diff, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := fieldNames["RequiredRequestHeaders"]; !ok {
		t.Fatalf("expected RequiredRequestHeaders diff, got %+v", payload.Diff.ChangedFields)
	}
	if payload.Diff.ChangedIdentityProjectionFieldCount != 2 {
		t.Fatalf("expected two identity projection diffs, got %+v", payload.Diff.ChangedIdentityProjectionFields)
	}
	identityFieldNames := make(map[string]struct{}, len(payload.Diff.ChangedIdentityProjectionFields))
	for _, entry := range payload.Diff.ChangedIdentityProjectionFields {
		identityFieldNames[entry.Field] = struct{}{}
	}
	if _, ok := identityFieldNames["SubjectHeader"]; !ok {
		t.Fatalf("expected SubjectHeader identity projection diff, got %+v", payload.Diff.ChangedIdentityProjectionFields)
	}
	if _, ok := identityFieldNames["TenantHeader"]; !ok {
		t.Fatalf("expected TenantHeader identity projection diff, got %+v", payload.Diff.ChangedIdentityProjectionFields)
	}
}

func TestDiffGatewayRoutePolicyCanCompareGraphQLOperations(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
							AgentActionRisk:      "privileged",
						},
						"ChatQuery": {
							AllowedModels:   []string{"gpt-4.1-mini"},
							AgentActionRisk: "read_only",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=ToolMutation&to_path=/graphql&to_method=POST&to_operation_name=ChatQuery", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				GraphQLOperation string `json:"graphql_operation"`
			} `json:"from"`
			To struct {
				GraphQLOperation string `json:"graphql_operation"`
			} `json:"to"`
			ChangedGraphQLOperationFieldCount int `json:"changed_graphql_operation_field_count"`
			ChangedGraphQLOperationFields     []struct {
				Field     string      `json:"field"`
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_graphql_operation_fields"`
			ChangedFields []struct {
				Field      string      `json:"field"`
				FromValue  interface{} `json:"from_value"`
				ToValue    interface{} `json:"to_value"`
				FromSource string      `json:"from_source"`
				ToSource   string      `json:"to_source"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.GraphQLOperation != "ToolMutation" || payload.Diff.To.GraphQLOperation != "ChatQuery" {
		t.Fatalf("expected operation names in diff, got %+v", payload.Diff)
	}
	if payload.Diff.ChangedGraphQLOperationFieldCount != 1 {
		t.Fatalf("expected one GraphQL operation context diff, got %+v", payload.Diff.ChangedGraphQLOperationFields)
	}
	if payload.Diff.ChangedGraphQLOperationFields[0].Field != "GraphQLOperation" || payload.Diff.ChangedGraphQLOperationFields[0].FromValue != "ToolMutation" || payload.Diff.ChangedGraphQLOperationFields[0].ToValue != "ChatQuery" {
		t.Fatalf("expected GraphQL operation context diff, got %+v", payload.Diff.ChangedGraphQLOperationFields)
	}
	for _, entry := range payload.Diff.ChangedFields {
		if entry.Field != "AgentActionRisk" {
			continue
		}
		if entry.FromValue != "privileged" || entry.ToValue != "read_only" {
			t.Fatalf("expected operation risk diff, got %+v", entry)
		}
		if entry.FromSource != "graphql_operation:ToolMutation" || entry.ToSource != "graphql_operation:ChatQuery" {
			t.Fatalf("expected operation source attribution, got %+v", entry)
		}
		return
	}
	t.Fatalf("expected AgentActionRisk diff, got %+v", payload.Diff.ChangedFields)
}

func TestDiffGatewayRoutePolicyCanReturnGateSummary(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
							AgentActionRisk:      "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=ToolMutation&to_path=/graphql&to_method=POST&to_operation_name=ToolMutation&fail_on_graphql_operation_change=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Gate struct {
			Enabled       bool     `json:"enabled"`
			Blocked       bool     `json:"blocked"`
			EnabledGates  []string `json:"enabled_gates"`
			ChangeSummary struct {
				GraphQLOperation int `json:"graphql_operation"`
			} `json:"change_summary"`
		} `json:"gate"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Gate.Enabled || payload.Gate.Blocked {
		t.Fatalf("expected enabled non-blocking gate, got %+v", payload.Gate)
	}
	if len(payload.Gate.EnabledGates) != 1 || payload.Gate.EnabledGates[0] != "graphql_operation" {
		t.Fatalf("expected graphql_operation gate, got %+v", payload.Gate.EnabledGates)
	}
	if payload.Gate.ChangeSummary.GraphQLOperation != 0 {
		t.Fatalf("expected no GraphQL operation diff, got %+v", payload.Gate.ChangeSummary)
	}
}

func TestDiffGatewayRoutePolicyCanFailGateOnGraphQLOperationChange(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
							AgentActionRisk:      "privileged",
						},
						"ChatQuery": {
							AllowedModels:   []string{"gpt-4.1-mini"},
							AgentActionRisk: "read_only",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=ToolMutation&to_path=/graphql&to_method=POST&to_operation_name=ChatQuery&fail_on_graphql_operation_change=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeConflict {
		t.Fatalf("expected conflict error, got %+v", payload.Error)
	}
	gate, ok := payload.Error.Details["gate"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected gate details, got %+v", payload.Error.Details)
	}
	if blocked, _ := gate["blocked"].(bool); !blocked {
		t.Fatalf("expected blocked gate, got %+v", gate)
	}
	reasons, _ := gate["blocked_reasons"].([]interface{})
	if len(reasons) != 1 || reasons[0] != "graphql_operation" {
		t.Fatalf("expected graphql_operation blocked reason, got %+v", gate)
	}
	summary, ok := gate["change_summary"].(map[string]interface{})
	if !ok || summary["graphql_operation"] != float64(1) {
		t.Fatalf("expected GraphQL operation change summary, got %+v", gate)
	}
}

func TestDiffGatewayRoutePolicyCanFailAnyGateOnUnmatchedGraphQLOperation(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=MissingMutation&to_path=/graphql&to_method=POST&to_operation_name=MissingMutation&fail_on_change=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	gate, ok := payload.Error.Details["gate"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected gate details, got %+v", payload.Error.Details)
	}
	reasons, _ := gate["blocked_reasons"].([]interface{})
	if len(reasons) != 1 || reasons[0] != "any" {
		t.Fatalf("expected any blocked reason, got %+v", gate)
	}
	summary, ok := gate["change_summary"].(map[string]interface{})
	if !ok || summary["unmatched_graphql_operation"] != float64(2) || summary["graphql_operation"] != float64(0) {
		t.Fatalf("expected unmatched GraphQL operation change summary, got %+v", gate)
	}
}

func TestDiffGatewayRoutePolicyCanUseConfiguredGateProfile(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
							AgentActionRisk:      "privileged",
						},
						"ChatQuery": {
							AllowedModels:   []string{"gpt-4.1-mini"},
							AgentActionRisk: "read_only",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			RoutePolicyDiffGateProfiles: map[string]config.RoutePolicyDiffGateProfile{
				"agent-prod": {
					FailOnGraphQLOperationChange: true,
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=ToolMutation&to_path=/graphql&to_method=POST&to_operation_name=ChatQuery&gate_profile=agent-prod", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	gate, ok := payload.Error.Details["gate"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected gate details, got %+v", payload.Error.Details)
	}
	profiles, _ := gate["gate_profiles"].([]interface{})
	if len(profiles) != 1 || profiles[0] != "agent-prod" {
		t.Fatalf("expected gate profile in response, got %+v", gate)
	}
	reasons, _ := gate["blocked_reasons"].([]interface{})
	if len(reasons) != 1 || reasons[0] != "graphql_operation" {
		t.Fatalf("expected graphql_operation blocked reason, got %+v", gate)
	}
}

func TestDiffGatewayRoutePolicyCanFailGateOnPresetCatalogChange(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						AIPolicyPresets: map[string]config.AIPolicyPreset{
							"chat-safe": {
								AllowedModels: []string{"gpt-4.1-mini"},
							},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
					{
						Path:    "/ai/tool",
						Methods: []string{"POST"},
						AIPolicyPresets: map[string]config.AIPolicyPreset{
							"tool-safe": {
								AllowedToolNames: []string{"search"},
							},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/ai/chat&from_method=POST&to_path=/ai/tool&to_method=POST&fail_on_preset_catalog_change=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	gate, ok := payload.Error.Details["gate"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected gate details, got %+v", payload.Error.Details)
	}
	reasons, _ := gate["blocked_reasons"].([]interface{})
	if len(reasons) != 1 || reasons[0] != "preset_catalog" {
		t.Fatalf("expected preset_catalog blocked reason, got %+v", gate)
	}
	summary, ok := gate["change_summary"].(map[string]interface{})
	if !ok || summary["preset_catalog"] != float64(2) {
		t.Fatalf("expected preset catalog change summary, got %+v", gate)
	}
}

func TestDiffGatewayRoutePolicyCanFailGateOnGraphQLOperationCatalogChange(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:     "/graphql-a",
						Methods:  []string{"POST"},
						Protocol: "graphql",
						GraphQLOperationPresets: map[string]config.GraphQLOperationPolicy{
							"tool-risk": {
								AgentActionRisk: "privileged",
							},
						},
						GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
							"ToolMutation": {
								RequireAgentApproval: true,
							},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
					{
						Path:     "/graphql-b",
						Methods:  []string{"POST"},
						Protocol: "graphql",
						GraphQLOperationPresets: map[string]config.GraphQLOperationPolicy{
							"chat-risk": {
								AgentActionRisk: "read_only",
							},
						},
						GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
							"ChatQuery": {
								AllowedModels: []string{"gpt-4.1-mini"},
							},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql-a&from_method=POST&to_path=/graphql-b&to_method=POST&fail_on_graphql_operation_catalog_change=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	gate, ok := payload.Error.Details["gate"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected gate details, got %+v", payload.Error.Details)
	}
	reasons, _ := gate["blocked_reasons"].([]interface{})
	if len(reasons) != 1 || reasons[0] != "graphql_operation_catalog" {
		t.Fatalf("expected graphql_operation_catalog blocked reason, got %+v", gate)
	}
	summary, ok := gate["change_summary"].(map[string]interface{})
	if !ok || summary["graphql_operation_catalog"] != float64(4) {
		t.Fatalf("expected GraphQL operation catalog change summary, got %+v", gate)
	}
}

func TestDiffGatewayRoutePolicyRejectsUnknownGateProfile(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/chat&from_method=POST&to_path=/chat&to_method=POST&gate_profile=missing", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeValidationError || !strings.Contains(payload.Error.Message, "missing") {
		t.Fatalf("expected unknown gate profile validation error, got %+v", payload.Error)
	}
}

func TestDiffGatewayRoutePolicyCanRequireGraphQLOperationMatch(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/graphql&from_method=POST&from_operation_name=MissingMutation&to_path=/graphql&to_method=POST&to_operation_name=ToolMutation&require_operation_match=true", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeValidationError || !strings.Contains(payload.Error.Message, "from GraphQL operation") || !strings.Contains(payload.Error.Message, "MissingMutation") {
		t.Fatalf("expected unmatched from operation validation error, got %+v", payload.Error)
	}
}

func TestSelfTestGatewayConfigIncludesIdentityProjectionSummary(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders:8080",
				IdentityProjectionPresets: map[string]config.IdentityProjectionPreset{
					"minimal_user": {
						SubjectHeader:  "X-Iket-Subject",
						ClientIDHeader: "X-Iket-Client-ID",
					},
				},
				Routes: []config.RouterConfig{{
					Path:                     "/orders",
					Methods:                  []string{"GET"},
					RequireAuth:              true,
					AuthPlugin:               "jwt",
					IdentityProjectionPreset: "minimal_user",
					Backends: []config.Backend{
						{URLPattern: "/orders"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/config/self-test?path=/orders&method=GET", nil)
	resp := httptest.NewRecorder()
	api.selfTestGatewayConfig(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Routes []struct {
			Matched                            bool                               `json:"matched"`
			EffectiveIdentityProjection        map[string]interface{}             `json:"effective_identity_projection"`
			IdentityProjectionFieldSources     map[string]string                  `json:"identity_projection_field_sources"`
			AppliedIdentityProjectionPresets   []gatewaypkg.RoutePolicyPresetStep `json:"applied_identity_projection_presets"`
			AvailableIdentityProjectionPresets []string                           `json:"available_identity_projection_presets"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Routes) != 1 || !payload.Routes[0].Matched {
		t.Fatalf("expected one matched route, got %+v", payload.Routes)
	}
	if got := payload.Routes[0].EffectiveIdentityProjection["SubjectHeader"]; got != "X-Iket-Subject" {
		t.Fatalf("expected effective identity projection header, got %#v", got)
	}
	if got := payload.Routes[0].IdentityProjectionFieldSources["SubjectHeader"]; got != "preset:minimal_user" {
		t.Fatalf("expected identity projection field source preset:minimal_user, got %q", got)
	}
	if len(payload.Routes[0].AppliedIdentityProjectionPresets) != 1 || payload.Routes[0].AppliedIdentityProjectionPresets[0].Name != "minimal_user" {
		t.Fatalf("expected applied identity projection preset minimal_user, got %+v", payload.Routes[0].AppliedIdentityProjectionPresets)
	}
}

func TestSelfTestGatewayConfigUsesHeadersAndBucketKey(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			TLS: config.TLSConfig{Enabled: false},
		},
		Storage: config.StorageConfig{Mode: "file"},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []config.RouterConfig{{
					Path:         "/orders",
					Methods:      []string{http.MethodGet},
					MatchHeaders: map[string]string{"X-Tenant": "alpha"},
					MatchPercent: 100,
					Backends: []config.Backend{{
						URLPattern: "/orders",
					}},
				}},
			}},
		}},
	}
	gw := mustTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/config/self-test?path=/orders&method=GET&header=X-Tenant:alpha&bucket_key=tenant-a", nil)
	rec := httptest.NewRecorder()
	api.selfTestGatewayConfig(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		SampleHeaders map[string][]string   `json:"sample_headers"`
		BucketKey     string                `json:"bucket_key"`
		Routes        []ConfigSelfTestRoute `json:"routes"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.BucketKey != "tenant-a" {
		t.Fatalf("expected bucket key tenant-a, got %q", payload.BucketKey)
	}
	if got := payload.SampleHeaders["X-Tenant"]; len(got) != 1 || got[0] != "alpha" {
		t.Fatalf("expected sample header X-Tenant=alpha, got %#v", payload.SampleHeaders)
	}
	if len(payload.Routes) != 1 || !payload.Routes[0].Matched {
		t.Fatalf("expected one matched route, got %#v", payload.Routes)
	}
	if !payload.Routes[0].Selected || payload.Routes[0].MatchReason != "selected" {
		t.Fatalf("expected selected route explanation, got %#v", payload.Routes[0])
	}
}

func TestSelfTestGatewayConfigEvaluatesSamplePrincipal(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"user_jwt": {
					Type:             "oidc_jwt",
					Provider:         "main",
					AllowedAudiences: []string{"gateway"},
				},
			},
		},
		Identity: config.IdentityConfig{
			Providers: map[string]config.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
		},
		Authorization: config.AuthorizationConfig{
			Policies: map[string]config.AuthorizationPolicyConfig{
				"orders_read": {
					ScopesAny: []string{"orders.read"},
					Tenants:   []string{"acme"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name:   "orders",
				Host:   "http://orders:8080",
				Group:  "ops",
				Scopes: []string{"orders.read"},
				Routes: []config.RouterConfig{{
					Path:                "/orders",
					Methods:             []string{http.MethodGet},
					RequireAuth:         true,
					AuthStrategy:        "user_jwt",
					AuthorizationPolicy: "orders_read",
					Backends: []config.Backend{{
						URLPattern: "/orders",
					}},
				}},
			}},
		}},
	}
	gw := mustTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/config/self-test?path=/orders&method=GET&principal_source=jwt&principal_subject=user-123&principal_issuer=https://iam.example.com/realms/prod&principal_client_id=client-a&principal_tenant=acme&principal_group=ops&principal_scope=orders.read&principal_audience=gateway", nil)
	rec := httptest.NewRecorder()
	api.selfTestGatewayConfig(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		SamplePrincipal *ConfigSelfTestPrincipal `json:"sample_principal"`
		Routes          []ConfigSelfTestRoute    `json:"routes"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.SamplePrincipal == nil || payload.SamplePrincipal.Subject != "user-123" {
		t.Fatalf("expected sample principal summary, got %#v", payload.SamplePrincipal)
	}
	if len(payload.Routes) != 1 {
		t.Fatalf("expected one route, got %#v", payload.Routes)
	}
	if payload.Routes[0].AccessOutcome != "allowed" || payload.Routes[0].AccessReason != "sample_principal_satisfies_route" {
		t.Fatalf("expected route to be allowed for sample principal, got %#v", payload.Routes[0])
	}
	if payload.Routes[0].AccessAudit == nil || !payload.Routes[0].AccessAudit.Authenticated || payload.Routes[0].AccessAudit.Principal == nil || payload.Routes[0].AccessAudit.Principal.Subject != "user-123" || payload.Routes[0].AccessAudit.Principal.Tenant != "acme" {
		t.Fatalf("expected self-test access audit with sample principal context, got %#v", payload.Routes[0].AccessAudit)
	}
	if payload.Routes[0].AccessAudit.Controls == nil || payload.Routes[0].AccessAudit.Controls.StrategyName != "user_jwt" || payload.Routes[0].AccessAudit.Controls.AuthorizationPolicy != "orders_read" {
		t.Fatalf("expected self-test access audit controls, got %#v", payload.Routes[0].AccessAudit.Controls)
	}
}

func TestSelfTestGatewayConfigIncludesSelectedBackendSummary(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			TLS: config.TLSConfig{Enabled: false},
		},
		Storage: config.StorageConfig{Mode: "file"},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/orders",
					Methods: []string{http.MethodGet},
					Backends: []config.Backend{
						{Host: "http://orders-v1:8080", URLPattern: "/v1/orders", Weight: 1},
						{Host: "http://orders-v2:8080", URLPattern: "/v2/orders", Weight: 3},
					},
				}},
			}},
		}},
	}
	gw := mustTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/config/self-test?path=/orders&method=GET&bucket_key=sticky-client", nil)
	rec := httptest.NewRecorder()
	api.selfTestGatewayConfig(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Routes []ConfigSelfTestRoute `json:"routes"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Routes) != 1 || !payload.Routes[0].Matched {
		t.Fatalf("expected one matched route, got %#v", payload.Routes)
	}
	if payload.Routes[0].SelectedBackendHost == "" {
		t.Fatalf("expected selected backend host, got %#v", payload.Routes[0])
	}
	if payload.Routes[0].SelectedBackendTotalWeight != 4 {
		t.Fatalf("expected selected backend total weight 4, got %#v", payload.Routes[0])
	}
	if payload.Routes[0].RuntimeBackendMode != "live_gateway_state" {
		t.Fatalf("expected runtime backend mode live_gateway_state, got %#v", payload.Routes[0])
	}
	if payload.Routes[0].RuntimeBackendHost == "" {
		t.Fatalf("expected runtime backend host, got %#v", payload.Routes[0])
	}
	if len(payload.Routes[0].BackendCandidates) != 2 {
		t.Fatalf("expected backend candidates, got %#v", payload.Routes[0])
	}
	if payload.Routes[0].AccessOutcome == "" || payload.Routes[0].AccessReason == "" {
		t.Fatalf("expected access explanation, got %#v", payload.Routes[0])
	}
}

func TestGetGatewayLimitClassDigestProfileReturnsResolvedInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestHiddenStrategyPolicyPresets: map[string]config.LimitClassDigestHiddenStrategyPolicy{
				"base-hidden":  {MinReasons: 2, PriorityCap: 3},
				"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestTypes:                  []string{"alert"},
					LimitClassDigestMinSeverity:            "warning",
					LimitClassDigestMinBucketClassPriority: 4,
				},
				"overlay": {
					LimitClassDigestTypes: []string{"snooze"},
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
				},
				"strict": {
					LimitClassDigestMinSeverity:                                    "elevated",
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset: "shared-exact",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base", "overlay"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile?webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			WebhookName       string                   `json:"webhook_name"`
			ProfileChain      []string                 `json:"profile_chain"`
			Profile           string                   `json:"profile"`
			AppliedProfiles   []map[string]interface{} `json:"applied_profiles"`
			EffectiveProfile  map[string]interface{}   `json:"effective_profile"`
			FieldSources      map[string]string        `json:"field_sources"`
			AvailableProfiles []string                 `json:"available_profiles"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.WebhookName != "pager" || strings.Join(payload.Inspection.ProfileChain, ",") != "base,overlay" || payload.Inspection.Profile != "strict" {
		t.Fatalf("unexpected inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedProfiles) != 3 {
		t.Fatalf("expected three applied profiles, got %+v", payload.Inspection.AppliedProfiles)
	}
	if payload.Inspection.FieldSources["limitClassDigestTypes"] != "profile_chain:overlay" {
		t.Fatalf("expected limitClassDigestTypes source profile_chain:overlay, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestMinSeverity"] != "profile:strict" {
		t.Fatalf("expected limitClassDigestMinSeverity source profile:strict, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestMaxBucketClasses"] != "webhook" {
		t.Fatalf("expected limitClassDigestMaxBucketClasses source webhook, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"] != "profile:strict" {
		t.Fatalf("expected exact severity policy source profile:strict, got %+v", payload.Inspection.FieldSources)
	}
	types, ok := payload.Inspection.EffectiveProfile["limitClassDigestTypes"].([]interface{})
	if !ok || len(types) != 1 || types[0] != "snooze" {
		t.Fatalf("expected resolved digest types snooze, got %+v", payload.Inspection.EffectiveProfile["limitClassDigestTypes"])
	}
	policy, ok := payload.Inspection.EffectiveProfile["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"].(map[string]interface{})
	if !ok || policy["dominantMode"] != "weighted_score" {
		t.Fatalf("expected resolved exact severity policy from preset, got %+v", payload.Inspection.EffectiveProfile["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"])
	}
	if len(payload.Inspection.AvailableProfiles) != 3 {
		t.Fatalf("expected three available profiles, got %+v", payload.Inspection.AvailableProfiles)
	}
}

func TestInspectGatewayLimitClassDigestAssertionPresetReturnsResolvedChain(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset?preset=prod-strict", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			PresetName     string                   `json:"preset_name"`
			PresetChain    []string                 `json:"preset_chain"`
			AppliedPresets []map[string]interface{} `json:"applied_presets"`
			RuleSources    []string                 `json:"rule_sources"`
			GroupSources   []string                 `json:"group_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.PresetName != "prod-strict" || strings.Join(payload.Inspection.PresetChain, ",") != "base-safety" {
		t.Fatalf("unexpected preset inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if len(payload.Inspection.RuleSources) != 1 || payload.Inspection.RuleSources[0] != "preset:base-safety" {
		t.Fatalf("expected inherited rule source, got %+v", payload.Inspection.RuleSources)
	}
	if len(payload.Inspection.GroupSources) != 1 || payload.Inspection.GroupSources[0] != "preset:prod-strict" {
		t.Fatalf("expected group source from prod-strict, got %+v", payload.Inspection.GroupSources)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetReturnsRulesTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain?preset=prod-strict&kind=rules", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Kind       string        `json:"kind"`
			FinalValue []interface{} `json:"final_value"`
			Stages     []struct {
				Stage   string        `json:"stage"`
				Value   []interface{} `json:"value"`
				Changed bool          `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Kind != "rules" || len(payload.Explanation.FinalValue) != 2 {
		t.Fatalf("unexpected assertion preset explanation: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 2 || payload.Explanation.Stages[0].Stage != "preset:base-safety" || payload.Explanation.Stages[1].Stage != "preset:prod-strict" {
		t.Fatalf("unexpected preset explain stages: %+v", payload.Explanation.Stages)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetReturnsInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset?preset=strict-groups", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			PresetName     string                   `json:"preset_name"`
			PresetChain    []string                 `json:"preset_chain"`
			AppliedPresets []map[string]interface{} `json:"applied_presets"`
			GroupSources   []string                 `json:"group_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.PresetName != "strict-groups" || strings.Join(payload.Inspection.PresetChain, ",") != "base-groups" {
		t.Fatalf("unexpected assertion group preset inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied group presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if len(payload.Inspection.GroupSources) != 2 || payload.Inspection.GroupSources[0] != "preset:base-groups" || payload.Inspection.GroupSources[1] != "preset:strict-groups" {
		t.Fatalf("unexpected group sources: %+v", payload.Inspection.GroupSources)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetReturnsInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
					Rules:         []string{"exists"},
				},
				"strict-audit": {
					PresetChain: []string{"base-audit"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset?preset=strict-audit", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			PresetName          string                   `json:"preset_name"`
			PresetChain         []string                 `json:"preset_chain"`
			AppliedPresets      []map[string]interface{} `json:"applied_presets"`
			ExpectedValueSource string                   `json:"expected_value_source"`
			RuleSources         []string                 `json:"rule_sources"`
			GroupSources        []string                 `json:"group_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.PresetName != "strict-audit" || strings.Join(payload.Inspection.PresetChain, ",") != "base-audit" {
		t.Fatalf("unexpected assertion explain preset inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied assertion explain presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if payload.Inspection.ExpectedValueSource != "preset:base-audit" {
		t.Fatalf("unexpected expected value source: %+v", payload.Inspection.ExpectedValueSource)
	}
	if len(payload.Inspection.RuleSources) != 1 || payload.Inspection.RuleSources[0] != "preset:base-audit" {
		t.Fatalf("unexpected rule sources: %+v", payload.Inspection.RuleSources)
	}
	if len(payload.Inspection.GroupSources) != 1 || payload.Inspection.GroupSources[0] != "preset:strict-audit" {
		t.Fatalf("unexpected group sources: %+v", payload.Inspection.GroupSources)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/diff?from_preset=strict-groups&to_preset=base-groups", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				PresetName string `json:"preset_name"`
			} `json:"from"`
			To struct {
				PresetName string `json:"preset_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.PresetName != "strict-groups" || payload.Diff.To.PresetName != "base-groups" {
		t.Fatalf("unexpected assertion group preset diff identity: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedFields["groups"]; !ok {
		t.Fatalf("expected groups diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
					Rules:         []string{"exists"},
				},
				"strict-audit": {
					PresetChain: []string{"base-audit"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/diff?from_preset=strict-audit&to_preset=base-audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				PresetName string `json:"preset_name"`
			} `json:"from"`
			To struct {
				PresetName string `json:"preset_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.PresetName != "strict-audit" || payload.Diff.To.PresetName != "base-audit" {
		t.Fatalf("unexpected assertion explain preset diff identity: %+v", payload.Diff)
	}
	if len(payload.Diff.ChangedFields) != 1 {
		t.Fatalf("expected one changed field, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["groups"]; !ok {
		t.Fatalf("expected groups changed field, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetReturnsRulesTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					Rules: []string{"exists"},
				},
				"strict-audit": {
					PresetChain: []string{"base-audit"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain?preset=strict-audit&kind=rules", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Kind       string        `json:"kind"`
			FinalValue []interface{} `json:"final_value"`
			Stages     []struct {
				Stage   string        `json:"stage"`
				Value   []interface{} `json:"value"`
				Changed bool          `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Kind != "rules" || len(payload.Explanation.FinalValue) != 2 {
		t.Fatalf("unexpected assertion explain preset explanation: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 2 || payload.Explanation.Stages[0].Stage != "preset:base-audit" || payload.Explanation.Stages[1].Stage != "preset:strict-audit" {
		t.Fatalf("unexpected assertion explain preset stages: %+v", payload.Explanation.Stages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetBundleReturnsMultipleKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
					Rules:         []string{"exists"},
				},
				"strict-audit": {
					PresetChain: []string{"base-audit"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/bundle?preset=strict-audit&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Kinds        []string `json:"kinds"`
			Explanations map[string]struct {
				Kind string `json:"kind"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Kinds) != 2 || payload.Bundle.Kinds[0] != "expected_value" || payload.Bundle.Kinds[1] != "groups" {
		t.Fatalf("unexpected assertion explain preset bundle kinds: %+v", payload.Bundle.Kinds)
	}
	if payload.Bundle.Explanations["expected_value"].Kind != "expected_value" || payload.Bundle.Explanations["groups"].Kind != "groups" {
		t.Fatalf("unexpected assertion explain preset bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetBundleReturnsChangedKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles:             []string{"core"},
					AllowedChangedKinds: []string{"groups"},
					AssertFromPresets: map[string][]string{
						"groups":         {"groups-strict-exact"},
						"expected_value": {"expected-strict-contains"},
					},
					AssertToPresets: map[string][]string{
						"groups": {"groups-missing-check"},
					},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
					Rules:         []string{"exists"},
				},
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
				"groups-missing-check": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^missing"},
					}},
				},
				"strict-audit": {
					PresetChain: []string{"base-audit"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/bundle/diff?from_preset=strict-audit&to_preset=base-audit&diff_profile=audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles           []string `json:"diff_profiles"`
			Bundles                []string `json:"bundles"`
			Kinds                  []string `json:"kinds"`
			ChangedKinds           []string `json:"changed_kinds"`
			UnexpectedChangedKinds []string `json:"unexpected_changed_kinds"`
			AssertionFailures      []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
			KindDiffs map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"kind_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "audit" {
		t.Fatalf("unexpected assertion explain preset bundle diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion explain preset bundle diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Kinds) != 2 || payload.Diff.Kinds[0] != "expected_value" || payload.Diff.Kinds[1] != "groups" {
		t.Fatalf("unexpected assertion explain preset bundle diff kinds: %+v", payload.Diff.Kinds)
	}
	if len(payload.Diff.ChangedKinds) != 2 {
		t.Fatalf("expected two changed kinds, got %+v", payload.Diff.ChangedKinds)
	}
	if len(payload.Diff.UnexpectedChangedKinds) != 1 || payload.Diff.UnexpectedChangedKinds[0] != "expected_value" {
		t.Fatalf("unexpected assertion explain preset bundle unexpected kinds: %+v", payload.Diff.UnexpectedChangedKinds)
	}
	if len(payload.Diff.AssertionFailures) != 3 {
		t.Fatalf("expected three assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	if payload.Diff.KindDiffs["expected_value"].FinalChanged || !payload.Diff.KindDiffs["groups"].FinalChanged {
		t.Fatalf("unexpected assertion explain preset bundle diff details: %+v", payload.Diff.KindDiffs)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileResolvesPresetAssertions(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups":         {"groups-strict-exact"},
						"expected_value": {"expected-strict-contains"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile?profile=audit", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			ProfileName       string                 `json:"profile_name"`
			ConfiguredProfile map[string]interface{} `json:"configured_profile"`
			EffectiveProfile  struct {
				Bundles            []string            `json:"bundles"`
				Kinds              []string            `json:"kinds"`
				ExpectedFromValues map[string]string   `json:"expectedFromValues"`
				AssertFromRules    map[string][]string `json:"assertFromRules"`
			} `json:"effective_profile"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.ProfileName != "audit" {
		t.Fatalf("unexpected inspected profile: %+v", payload.Inspection)
	}
	if _, ok := payload.Inspection.ConfiguredProfile["assertFromPresets"]; !ok {
		t.Fatalf("expected configured profile to retain preset refs, got %+v", payload.Inspection.ConfiguredProfile)
	}
	if len(payload.Inspection.EffectiveProfile.Bundles) != 1 || payload.Inspection.EffectiveProfile.Bundles[0] != "core" {
		t.Fatalf("unexpected resolved bundles: %+v", payload.Inspection.EffectiveProfile.Bundles)
	}
	if len(payload.Inspection.EffectiveProfile.Kinds) != 2 || payload.Inspection.EffectiveProfile.Kinds[0] != "expected_value" || payload.Inspection.EffectiveProfile.Kinds[1] != "groups" {
		t.Fatalf("unexpected resolved kinds: %+v", payload.Inspection.EffectiveProfile.Kinds)
	}
	if payload.Inspection.EffectiveProfile.ExpectedFromValues["groups"] != `[{"operator":"allOf","rules":["regex:^strict$"]}]` {
		t.Fatalf("unexpected resolved expectedFromValues: %+v", payload.Inspection.EffectiveProfile.ExpectedFromValues)
	}
	if len(payload.Inspection.EffectiveProfile.AssertFromRules["expected_value"]) != 1 || payload.Inspection.EffectiveProfile.AssertFromRules["expected_value"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected resolved assertFromRules: %+v", payload.Inspection.EffectiveProfile.AssertFromRules)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileResolvesAssertions(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"expectedFromValues", "assertFromRules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"strict-checks": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"expectedFromValues"},
					ExpectedFromValues: map[string]string{
						"expectedFromValues": `{"groups":"expected"}`,
					},
					AssertToPresets: map[string][]string{
						"assertFromRules": {"strict-checks"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile?profile=audit", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			ConfiguredProfile map[string]interface{} `json:"configured_profile"`
			EffectiveProfile  struct {
				Bundles              []string            `json:"bundles"`
				Fields               []string            `json:"fields"`
				AllowedChangedFields []string            `json:"allowedChangedFields"`
				ExpectedFromValues   map[string]string   `json:"expectedFromValues"`
				AssertToRules        map[string][]string `json:"assertToRules"`
			} `json:"effective_profile"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if _, ok := payload.Inspection.ConfiguredProfile["assertToPresets"]; !ok {
		t.Fatalf("expected configured profile to retain preset refs, got %+v", payload.Inspection.ConfiguredProfile)
	}
	if len(payload.Inspection.EffectiveProfile.Bundles) != 1 || payload.Inspection.EffectiveProfile.Bundles[0] != "core" {
		t.Fatalf("unexpected resolved bundles: %+v", payload.Inspection.EffectiveProfile.Bundles)
	}
	if len(payload.Inspection.EffectiveProfile.Fields) != 2 || payload.Inspection.EffectiveProfile.Fields[0] != "expectedFromValues" || payload.Inspection.EffectiveProfile.Fields[1] != "assertFromRules" {
		t.Fatalf("unexpected resolved fields: %+v", payload.Inspection.EffectiveProfile.Fields)
	}
	if len(payload.Inspection.EffectiveProfile.AllowedChangedFields) != 1 || payload.Inspection.EffectiveProfile.AllowedChangedFields[0] != "expectedFromValues" {
		t.Fatalf("unexpected resolved allowedChangedFields: %+v", payload.Inspection.EffectiveProfile.AllowedChangedFields)
	}
	if payload.Inspection.EffectiveProfile.ExpectedFromValues["expectedFromValues"] != `{"groups":"expected"}` {
		t.Fatalf("unexpected resolved expectedFromValues: %+v", payload.Inspection.EffectiveProfile.ExpectedFromValues)
	}
	if len(payload.Inspection.EffectiveProfile.AssertToRules["assertFromRules"]) != 1 || payload.Inspection.EffectiveProfile.AssertToRules["assertFromRules"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected resolved assertToRules: %+v", payload.Inspection.EffectiveProfile.AssertToRules)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"expectedFromValues"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					ExpectedFromValues: map[string]string{
						"expectedFromValues": `{"groups":"expected"}`,
					},
				},
				"relaxed": {
					Bundles: []string{"core"},
					ExpectedFromValues: map[string]string{
						"expectedFromValues": `{"groups":"different"}`,
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/diff?from_profile=audit&to_profile=relaxed", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			ChangedFields map[string]struct{} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.ChangedFields) != 1 {
		t.Fatalf("expected one changed field, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["expectedFromValues"]; !ok {
		t.Fatalf("expected expectedFromValues diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileReturnsResolvedInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile?profile=audit", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			ConfiguredProfile map[string]interface{} `json:"configured_profile"`
			EffectiveProfile  struct {
				Bundles              []string            `json:"bundles"`
				Fields               []string            `json:"fields"`
				AllowedChangedFields []string            `json:"allowedChangedFields"`
				AssertToRules        map[string][]string `json:"assertToRules"`
			} `json:"effective_profile"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if _, ok := payload.Inspection.ConfiguredProfile["assertToPresets"]; !ok {
		t.Fatalf("expected configured profile to retain preset refs, got %+v", payload.Inspection.ConfiguredProfile)
	}
	if len(payload.Inspection.EffectiveProfile.Bundles) != 1 || payload.Inspection.EffectiveProfile.Bundles[0] != "core" {
		t.Fatalf("unexpected resolved bundles: %+v", payload.Inspection.EffectiveProfile.Bundles)
	}
	if len(payload.Inspection.EffectiveProfile.Fields) != 2 || payload.Inspection.EffectiveProfile.Fields[0] != "allowedChangedFields" || payload.Inspection.EffectiveProfile.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected resolved fields: %+v", payload.Inspection.EffectiveProfile.Fields)
	}
	if len(payload.Inspection.EffectiveProfile.AllowedChangedFields) != 1 || payload.Inspection.EffectiveProfile.AllowedChangedFields[0] != "allowedChangedFields" {
		t.Fatalf("unexpected resolved allowedChangedFields: %+v", payload.Inspection.EffectiveProfile.AllowedChangedFields)
	}
	if len(payload.Inspection.EffectiveProfile.AssertToRules["assertToRules"]) != 1 || payload.Inspection.EffectiveProfile.AssertToRules["assertToRules"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected resolved assertToRules: %+v", payload.Inspection.EffectiveProfile.AssertToRules)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					ExpectedFromValues: map[string]string{
						"allowedChangedFields": `["a"]`,
					},
				},
				"relaxed": {
					ExpectedFromValues: map[string]string{
						"allowedChangedFields": `["b"]`,
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/diff?from_profile=audit&to_profile=relaxed", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			ChangedFields map[string]struct{} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.ChangedFields) != 1 {
		t.Fatalf("expected one changed field, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["expectedFromValues"]; !ok {
		t.Fatalf("expected expectedFromValues diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileReturnsStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain?profile=audit&field=assertToRules", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Field      string              `json:"field"`
			FinalValue map[string][]string `json:"final_value"`
			Stages     []struct {
				Stage string `json:"stage"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Field != "assertToRules" {
		t.Fatalf("unexpected explained field: %+v", payload.Explanation)
	}
	if len(payload.Explanation.FinalValue["assertToRules"]) != 1 || payload.Explanation.FinalValue["assertToRules"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected final value: %+v", payload.Explanation.FinalValue)
	}
	if len(payload.Explanation.Stages) != 1 || payload.Explanation.Stages[0].Stage != "assert_to_preset:assertToRules:strict-to-rule" {
		t.Fatalf("unexpected explanation stages: %+v", payload.Explanation.Stages)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplanationReturnsChangedStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
				"relaxed-to-rule": {
					Rules: []string{"contains:exists"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
				"relaxed": {
					Bundles: []string{"core"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"relaxed-to-rule"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff?from_profile=audit&to_profile=relaxed&field=assertToRules", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfileExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Field         string `json:"field"`
			FinalChanged  bool   `json:"final_changed"`
			ChangedStages map[string]struct {
				FromSource string `json:"from_source"`
				ToSource   string `json:"to_source"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Field != "assertToRules" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected field diff payload: %+v", payload.Diff)
	}
	stage, ok := payload.Diff.ChangedStages["assert_to_preset:assertToRules:strict-to-rule"]
	if !ok || stage.FromSource != "preset:strict-to-rule" {
		t.Fatalf("expected strict preset stage diff, got %+v", payload.Diff.ChangedStages)
	}
	stage, ok = payload.Diff.ChangedStages["assert_to_preset:assertToRules:relaxed-to-rule"]
	if !ok || stage.ToSource != "preset:relaxed-to-rule" {
		t.Fatalf("expected relaxed preset stage diff, got %+v", payload.Diff.ChangedStages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileReturnsMultipleFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle?profile=audit&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Fields       []string `json:"fields"`
			Explanations map[string]struct {
				Field string `json:"field"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Fields) != 2 || payload.Bundle.Fields[0] != "allowedChangedFields" || payload.Bundle.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected bundle fields: %+v", payload.Bundle.Fields)
	}
	if payload.Bundle.Explanations["allowedChangedFields"].Field != "allowedChangedFields" || payload.Bundle.Explanations["assertToRules"].Field != "assertToRules" {
		t.Fatalf("unexpected bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule":  {Rules: []string{"contains:regex:^strict"}},
				"relaxed-to-rule": {Rules: []string{"contains:exists"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
				"relaxed": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"changed"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"relaxed-to-rule"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Bundles       []string `json:"bundles"`
			Fields        []string `json:"fields"`
			ChangedFields []string `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "allowedChangedFields" || payload.Diff.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 2 {
		t.Fatalf("expected two changed fields, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"policy": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToRules: map[string][]string{
						"allowedChangedFields": {"contains:missing"},
					},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToRules: map[string][]string{
						"assertToRules": {"contains:regex:^strict"},
					},
				},
				"relaxed": {
					AllowedChangedFields: []string{"changed"},
					AssertToRules: map[string][]string{
						"assertToRules": {"contains:exists"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&diff_profile=policy", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles            []string `json:"diff_profiles"`
			Bundles                 []string `json:"bundles"`
			Fields                  []string `json:"fields"`
			ChangedFields           []string `json:"changed_fields"`
			UnexpectedChangedFields []string `json:"unexpected_changed_fields"`
			AssertionFailures       []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "policy" {
		t.Fatalf("unexpected diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "allowedChangedFields" || payload.Diff.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 2 {
		t.Fatalf("expected two changed fields, got %+v", payload.Diff.ChangedFields)
	}
	if len(payload.Diff.UnexpectedChangedFields) != 1 || payload.Diff.UnexpectedChangedFields[0] != "assertToRules" {
		t.Fatalf("unexpected unexpected_changed_fields: %+v", payload.Diff.UnexpectedChangedFields)
	}
	if len(payload.Diff.AssertionFailures) != 1 || payload.Diff.AssertionFailures[0].Side != "to" || payload.Diff.AssertionFailures[0].Field != "allowedChangedFields" || payload.Diff.AssertionFailures[0].Rule != "contains:missing" {
		t.Fatalf("unexpected assertion failures: %+v", payload.Diff.AssertionFailures)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileReturnsResolvedInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"base-policy": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
				"policy": {
					ProfileChain: []string{"base-policy"},
					Fields:       []string{"expectedFromValues"},
					ExpectedFromValues: map[string]string{
						"expectedFromValues": `{"strict":true}`,
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff-profile?profile=policy", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			ConfiguredProfile map[string]interface{} `json:"configured_profile"`
			EffectiveProfile  struct {
				Bundles              []string            `json:"bundles"`
				Fields               []string            `json:"fields"`
				AllowedChangedFields []string            `json:"allowedChangedFields"`
				AssertToRules        map[string][]string `json:"assertToRules"`
			} `json:"effective_profile"`
			AvailableProfiles []string `json:"available_profiles"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if _, ok := payload.Inspection.ConfiguredProfile["profileChain"]; !ok {
		t.Fatalf("expected configured profile to retain profile chain, got %+v", payload.Inspection.ConfiguredProfile)
	}
	if len(payload.Inspection.EffectiveProfile.Bundles) != 1 || payload.Inspection.EffectiveProfile.Bundles[0] != "core" {
		t.Fatalf("unexpected resolved bundles: %+v", payload.Inspection.EffectiveProfile.Bundles)
	}
	if len(payload.Inspection.EffectiveProfile.Fields) != 3 || payload.Inspection.EffectiveProfile.Fields[0] != "expectedFromValues" || payload.Inspection.EffectiveProfile.Fields[1] != "allowedChangedFields" || payload.Inspection.EffectiveProfile.Fields[2] != "assertToRules" {
		t.Fatalf("unexpected resolved fields: %+v", payload.Inspection.EffectiveProfile.Fields)
	}
	if len(payload.Inspection.EffectiveProfile.AllowedChangedFields) != 1 || payload.Inspection.EffectiveProfile.AllowedChangedFields[0] != "allowedChangedFields" {
		t.Fatalf("unexpected resolved allowedChangedFields: %+v", payload.Inspection.EffectiveProfile.AllowedChangedFields)
	}
	if len(payload.Inspection.EffectiveProfile.AssertToRules["assertToRules"]) != 1 || payload.Inspection.EffectiveProfile.AssertToRules["assertToRules"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected resolved assertToRules: %+v", payload.Inspection.EffectiveProfile.AssertToRules)
	}
	if len(payload.Inspection.AvailableProfiles) != 2 || payload.Inspection.AvailableProfiles[0] != "base-policy" || payload.Inspection.AvailableProfiles[1] != "policy" {
		t.Fatalf("unexpected available profiles: %+v", payload.Inspection.AvailableProfiles)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"policy": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
				},
				"relaxed-policy": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"changed"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff-profile/diff?from_profile=policy&to_profile=relaxed-policy", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			ChangedFields map[string]struct{} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.ChangedFields) != 1 {
		t.Fatalf("expected one changed field, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["allowedChangedFields"]; !ok {
		t.Fatalf("expected allowedChangedFields diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileReturnsStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"assertToRules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"strict-checks": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-checks"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain?profile=audit&field=assertToRules", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Field      string              `json:"field"`
			FinalValue map[string][]string `json:"final_value"`
			Stages     []struct {
				Stage string `json:"stage"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Field != "assertToRules" {
		t.Fatalf("unexpected explained field: %+v", payload.Explanation)
	}
	if len(payload.Explanation.FinalValue["assertToRules"]) != 1 || payload.Explanation.FinalValue["assertToRules"][0] != "contains:regex:^strict" {
		t.Fatalf("unexpected final value: %+v", payload.Explanation.FinalValue)
	}
	if len(payload.Explanation.Stages) != 1 || payload.Explanation.Stages[0].Stage != "assert_to_preset:assertToRules:strict-checks" {
		t.Fatalf("unexpected explanation stages: %+v", payload.Explanation.Stages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileBundleReturnsMultipleFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"strict-checks": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-checks"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle?profile=audit&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Fields       []string `json:"fields"`
			Explanations map[string]struct {
				Field string `json:"field"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Fields) != 2 || payload.Bundle.Fields[0] != "allowedChangedFields" || payload.Bundle.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected bundle fields: %+v", payload.Bundle.Fields)
	}
	if payload.Bundle.Explanations["allowedChangedFields"].Field != "allowedChangedFields" || payload.Bundle.Explanations["assertToRules"].Field != "assertToRules" {
		t.Fatalf("unexpected bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileBundleReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"strict-checks": {
					Rules: []string{"contains:regex:^strict"},
				},
				"relaxed-checks": {
					Rules: []string{"contains:exists"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-checks"},
					},
				},
				"relaxed": {
					AllowedChangedFields: []string{"changed"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"relaxed-checks"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Bundles       []string `json:"bundles"`
			Fields        []string `json:"fields"`
			ChangedFields []string `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "allowedChangedFields" || payload.Diff.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 2 {
		t.Fatalf("expected two changed fields, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileBundleSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"allowedChangedFields", "assertToRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"strict-to-rule": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"allowedChangedFields"},
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-to-rule"},
					},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					AllowedChangedFields: []string{"allowedChangedFields"},
				},
				"relaxed": {
					AllowedChangedFields: []string{"changed"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&diff_profile=audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles            []string `json:"diff_profiles"`
			Bundles                 []string `json:"bundles"`
			Fields                  []string `json:"fields"`
			ChangedFields           []string `json:"changed_fields"`
			UnexpectedChangedFields []string `json:"unexpected_changed_fields"`
			AssertionFailures       []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "audit" {
		t.Fatalf("unexpected diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "allowedChangedFields" || payload.Diff.Fields[1] != "assertToRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 1 || payload.Diff.ChangedFields[0] != "allowedChangedFields" {
		t.Fatalf("unexpected changed fields: %+v", payload.Diff.ChangedFields)
	}
	if len(payload.Diff.UnexpectedChangedFields) != 0 {
		t.Fatalf("unexpected unexpected_changed_fields: %+v", payload.Diff.UnexpectedChangedFields)
	}
	if len(payload.Diff.AssertionFailures) != 1 || payload.Diff.AssertionFailures[0].Side != "to" || payload.Diff.AssertionFailures[0].Field != "assertToRules" || payload.Diff.AssertionFailures[0].Rule != "contains:regex:^strict" {
		t.Fatalf("unexpected assertion failures: %+v", payload.Diff.AssertionFailures)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplanationReturnsChangedStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"strict-checks": {
					Rules: []string{"contains:regex:^strict"},
				},
				"relaxed-checks": {
					Rules: []string{"contains:exists"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					AssertToPresets: map[string][]string{
						"assertToRules": {"strict-checks"},
					},
				},
				"relaxed": {
					AssertToPresets: map[string][]string{
						"assertToRules": {"relaxed-checks"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/diff?from_profile=audit&to_profile=relaxed&field=assertToRules", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfileExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Field         string `json:"field"`
			FinalChanged  bool   `json:"final_changed"`
			ChangedStages map[string]struct {
				FromSource string `json:"from_source"`
				ToSource   string `json:"to_source"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Field != "assertToRules" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected diff summary: %+v", payload.Diff)
	}
	stage, ok := payload.Diff.ChangedStages["assert_to_preset:assertToRules:strict-checks"]
	if !ok {
		t.Fatalf("expected changed stage for strict preset, got %+v", payload.Diff.ChangedStages)
	}
	if stage.FromSource != "preset:strict-checks" {
		t.Fatalf("unexpected changed stage sources: %+v", stage)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups": {"groups-strict-exact"},
					},
				},
				"relaxed": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"expected_value": {"expected-strict-contains"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/diff?from_profile=audit&to_profile=relaxed", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			ChangedFields map[string]struct{} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.ChangedFields) != 3 {
		t.Fatalf("expected three changed fields, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["expectedFromValues"]; !ok {
		t.Fatalf("expected expectedFromValues diff, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["assertFromRules"]; !ok {
		t.Fatalf("expected assertFromRules diff, got %+v", payload.Diff.ChangedFields)
	}
	if _, ok := payload.Diff.ChangedFields["assertFromGroups"]; !ok {
		t.Fatalf("expected assertFromGroups diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileReturnsPresetStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups": {"groups-strict-exact"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain?profile=audit&field=expectedFromValues", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Field      string            `json:"field"`
			FinalValue map[string]string `json:"final_value"`
			Stages     []struct {
				Stage string `json:"stage"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Field != "expectedFromValues" {
		t.Fatalf("unexpected explained field: %+v", payload.Explanation)
	}
	if payload.Explanation.FinalValue["groups"] != `[{"operator":"allOf","rules":["regex:^strict$"]}]` {
		t.Fatalf("unexpected final value: %+v", payload.Explanation.FinalValue)
	}
	if len(payload.Explanation.Stages) != 1 || payload.Explanation.Stages[0].Stage != "assert_from_preset:groups:groups-strict-exact" {
		t.Fatalf("unexpected explanation stages: %+v", payload.Explanation.Stages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileBundleReturnsMultipleFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"expectedFromValues", "assertFromRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups":         {"groups-strict-exact"},
						"expected_value": {"expected-strict-contains"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/bundle?profile=audit&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Fields       []string `json:"fields"`
			Explanations map[string]struct {
				Field string `json:"field"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Fields) != 2 || payload.Bundle.Fields[0] != "expectedFromValues" || payload.Bundle.Fields[1] != "assertFromRules" {
		t.Fatalf("unexpected bundle fields: %+v", payload.Bundle.Fields)
	}
	if payload.Bundle.Explanations["expectedFromValues"].Field != "expectedFromValues" || payload.Bundle.Explanations["assertFromRules"].Field != "assertFromRules" {
		t.Fatalf("unexpected bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanationBundleReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"expectedFromValues", "assertFromRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"groups-relaxed-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					AssertFromPresets: map[string][]string{
						"groups": {"groups-strict-exact"},
					},
				},
				"relaxed": {
					AssertFromPresets: map[string][]string{
						"groups":         {"groups-relaxed-exact"},
						"expected_value": {"expected-strict-contains"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Bundles       []string `json:"bundles"`
			Fields        []string `json:"fields"`
			ChangedFields []string `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "expectedFromValues" || payload.Diff.Fields[1] != "assertFromRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 2 {
		t.Fatalf("expected two changed fields, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanationBundleSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"core": {Fields: []string{"expectedFromValues", "assertFromRules"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffProfiles: map[string]config.LimitClassDigestExplainBundleDiffProfile{
				"audit": {
					Bundles:              []string{"core"},
					AllowedChangedFields: []string{"expectedFromValues"},
					ExpectedFromValues: map[string]string{
						"expectedFromValues": `{"groups":"expected"}`,
					},
					AssertToRules: map[string][]string{
						"assertFromRules": {"contains:regex:^strict"},
					},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"groups-relaxed-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
				},
				"expected-strict-contains": {
					Rules: []string{"contains:regex:^strict"},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					AssertFromPresets: map[string][]string{
						"groups": {"groups-strict-exact"},
					},
				},
				"relaxed": {
					AssertFromPresets: map[string][]string{
						"groups":         {"groups-relaxed-exact"},
						"expected_value": {"expected-strict-contains"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/bundle/diff?from_profile=audit&to_profile=relaxed&diff_profile=audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles            []string `json:"diff_profiles"`
			Bundles                 []string `json:"bundles"`
			Fields                  []string `json:"fields"`
			ChangedFields           []string `json:"changed_fields"`
			UnexpectedChangedFields []string `json:"unexpected_changed_fields"`
			AssertionFailures       []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "audit" {
		t.Fatalf("unexpected diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Fields) != 2 || payload.Diff.Fields[0] != "expectedFromValues" || payload.Diff.Fields[1] != "assertFromRules" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 2 || payload.Diff.ChangedFields[0] != "expectedFromValues" || payload.Diff.ChangedFields[1] != "assertFromRules" {
		t.Fatalf("unexpected changed fields: %+v", payload.Diff.ChangedFields)
	}
	if len(payload.Diff.UnexpectedChangedFields) != 1 || payload.Diff.UnexpectedChangedFields[0] != "assertFromRules" {
		t.Fatalf("unexpected unexpected_changed_fields: %+v", payload.Diff.UnexpectedChangedFields)
	}
	if len(payload.Diff.AssertionFailures) != 2 {
		t.Fatalf("expected two assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	if payload.Diff.AssertionFailures[0].Side != "from" || payload.Diff.AssertionFailures[0].Field != "expectedFromValues" {
		t.Fatalf("unexpected first assertion failure: %+v", payload.Diff.AssertionFailures[0])
	}
	if payload.Diff.AssertionFailures[1].Side != "to" || payload.Diff.AssertionFailures[1].Field != "assertFromRules" || payload.Diff.AssertionFailures[1].Rule != "contains:regex:^strict" {
		t.Fatalf("unexpected second assertion failure: %+v", payload.Diff.AssertionFailures[1])
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanationReturnsChangedStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionBundle{
				"core": {Kinds: []string{"expected_value", "groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"groups-strict-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
				"groups-relaxed-exact": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
				},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionDiffProfile{
				"audit": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups": {"groups-strict-exact"},
					},
				},
				"relaxed": {
					Bundles: []string{"core"},
					AssertFromPresets: map[string][]string{
						"groups": {"groups-relaxed-exact"},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/diff?from_profile=audit&to_profile=relaxed&field=expectedFromValues", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Field         string `json:"field"`
			FinalChanged  bool   `json:"final_changed"`
			ChangedStages map[string]struct {
				FromValue map[string]string `json:"from_value"`
				ToValue   map[string]string `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Field != "expectedFromValues" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected explanation diff summary: %+v", payload.Diff)
	}
	stage, ok := payload.Diff.ChangedStages["assert_from_preset:groups:groups-strict-exact"]
	if !ok {
		t.Fatalf("expected changed stage for strict preset, got %+v", payload.Diff.ChangedStages)
	}
	if stage.FromValue["groups"] != `[{"operator":"allOf","rules":["regex:^strict$"]}]` {
		t.Fatalf("unexpected from stage value: %+v", stage)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplanationReturnsChangedStages(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["exists"]}]`,
				},
				"strict-audit": {
					PresetChain:   []string{"base-audit"},
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/diff?from_preset=strict-audit&to_preset=base-audit&kind=expected_value", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Kind          string `json:"kind"`
			FinalChanged  bool   `json:"final_changed"`
			ChangedStages map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Kind != "expected_value" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected assertion explain preset diff: %+v", payload.Diff)
	}
	if len(payload.Diff.ChangedStages) != 1 {
		t.Fatalf("expected one changed stage, got %+v", payload.Diff.ChangedStages)
	}
	if _, ok := payload.Diff.ChangedStages["preset:strict-audit"]; !ok {
		t.Fatalf("expected strict-audit stage change, got %+v", payload.Diff.ChangedStages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetReturnsTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain?preset=strict-groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Kind       string        `json:"kind"`
			FinalValue []interface{} `json:"final_value"`
			Stages     []struct {
				Stage   string        `json:"stage"`
				Value   []interface{} `json:"value"`
				Changed bool          `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Kind != "groups" || len(payload.Explanation.FinalValue) != 2 {
		t.Fatalf("unexpected assertion group preset explanation: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 2 || payload.Explanation.Stages[0].Stage != "preset:base-groups" || payload.Explanation.Stages[1].Stage != "preset:strict-groups" {
		t.Fatalf("unexpected assertion group preset explain stages: %+v", payload.Explanation.Stages)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/diff?from_preset=strict-groups&to_preset=base-groups", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Kind         string `json:"kind"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue []interface{} `json:"from_value"`
				ToValue   []interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Kind != "groups" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected assertion group preset explain diff: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedStages["preset:strict-groups"]; !ok {
		t.Fatalf("expected strict-groups stage diff, got %+v", payload.Diff.ChangedStages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetBundleReturnsMultiplePresets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainBundle{
				"core": {
					Presets: []string{"base-groups", "strict-groups"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle?bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Bundles      []string `json:"bundles"`
			Presets      []string `json:"presets"`
			Explanations map[string]struct {
				Kind string `json:"kind"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Bundles) != 1 || payload.Bundle.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion group preset bundle names: %+v", payload.Bundle.Bundles)
	}
	if len(payload.Bundle.Presets) != 2 {
		t.Fatalf("expected two group presets in bundle, got %+v", payload.Bundle.Presets)
	}
	if payload.Bundle.Explanations["base-groups"].Kind != "groups" || payload.Bundle.Explanations["strict-groups"].Kind != "groups" {
		t.Fatalf("unexpected group preset bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplanationBundleReturnsChangedPresets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainBundle{
				"base": {
					Presets: []string{"base-groups"},
				},
				"strict": {
					Presets: []string{"strict-groups"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff?from_bundle=base&to_bundle=strict", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Presets        []string `json:"presets"`
			ChangedPresets []string `json:"changed_presets"`
			PresetDiffs    map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"preset_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Presets) != 2 {
		t.Fatalf("expected two presets in diff, got %+v", payload.Diff.Presets)
	}
	if len(payload.Diff.ChangedPresets) != 2 {
		t.Fatalf("expected two changed presets, got %+v", payload.Diff.ChangedPresets)
	}
	if !payload.Diff.PresetDiffs["base-groups"].FinalChanged || !payload.Diff.PresetDiffs["strict-groups"].FinalChanged {
		t.Fatalf("unexpected group preset bundle diff detail: %+v", payload.Diff.PresetDiffs)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplanationBundleSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainBundle{
				"base":   {Presets: []string{"base-groups"}},
				"strict": {Presets: []string{"strict-groups"}},
			},
			LimitClassDigestAssertionGroupPresetExplainAssertionPresets: map[string]config.LimitClassDigestAssertionGroupPresetExplainAssertionPreset{
				"base-audit": {
					Rules: []string{"contains:regex:^strict"},
				},
				"strict-audit": {
					ExpectedValue: `[{"operator":"allOf","rules":["regex:^strict$"]}]`,
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict$"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainDiffProfiles: map[string]config.LimitClassDigestAssertionGroupPresetExplainDiffProfile{
				"group-audit": {
					FromBundles:           []string{"base"},
					ToBundles:             []string{"strict"},
					AllowedChangedPresets: []string{"strict-groups"},
					ExpectedToValues: map[string]string{
						"base-groups": `[{"operator":"allOf","rules":["exists"]}]`,
					},
					AssertFromPresets: map[string][]string{
						"base-groups":   {"base-audit"},
						"strict-groups": {"strict-audit"},
					},
					AssertToRules: map[string][]string{
						"strict-groups": {"contains:regex:^missing"},
					},
					AssertToGroups: map[string][]config.LimitClassDigestAssertionGroup{
						"base-groups": {{
							Operator: "allOf",
							Rules:    []string{"contains:regex:^strict"},
						}},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff?diff_profile=group-audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles             []string `json:"diff_profiles"`
			ChangedPresets           []string `json:"changed_presets"`
			UnexpectedChangedPresets []string `json:"unexpected_changed_presets"`
			AssertionFailures        []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "group-audit" {
		t.Fatalf("unexpected group preset diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.ChangedPresets) != 2 {
		t.Fatalf("expected two changed presets, got %+v", payload.Diff.ChangedPresets)
	}
	if len(payload.Diff.UnexpectedChangedPresets) != 1 || payload.Diff.UnexpectedChangedPresets[0] != "base-groups" {
		t.Fatalf("unexpected group preset unexpected changes: %+v", payload.Diff.UnexpectedChangedPresets)
	}
	if len(payload.Diff.AssertionFailures) != 6 {
		t.Fatalf("expected six assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/diff?from_preset=prod-strict&to_preset=base-safety", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				PresetName string `json:"preset_name"`
			} `json:"from"`
			To struct {
				PresetName string `json:"preset_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.PresetName != "prod-strict" || payload.Diff.To.PresetName != "base-safety" {
		t.Fatalf("unexpected assertion preset diff identity: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedFields["groups"]; !ok {
		t.Fatalf("expected groups diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/diff?from_preset=prod-strict&to_preset=base-safety&kind=rules", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Kind         string `json:"kind"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue []interface{} `json:"from_value"`
				ToValue   []interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Kind != "rules" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected assertion preset explanation diff: %+v", payload.Diff)
	}
	if len(payload.Diff.From.FinalValue) != 2 || len(payload.Diff.To.FinalValue) != 1 {
		t.Fatalf("unexpected final values in assertion preset explanation diff: %+v", payload.Diff)
	}
	stage, ok := payload.Diff.ChangedStages["preset:prod-strict"]
	if !ok {
		t.Fatalf("expected prod-strict changed stage, got %+v", payload.Diff.ChangedStages)
	}
	if len(stage.FromValue) != 1 || len(stage.ToValue) != 0 {
		t.Fatalf("unexpected changed stage values: %+v", stage)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetBundleReturnsKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?preset=prod-strict&kind=rules&kind=groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Inspection struct {
				PresetName string `json:"preset_name"`
			} `json:"inspection"`
			Kinds        []string `json:"kinds"`
			Explanations map[string]struct {
				Kind string `json:"kind"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Bundle.Inspection.PresetName != "prod-strict" {
		t.Fatalf("unexpected preset bundle inspection: %+v", payload.Bundle.Inspection)
	}
	if len(payload.Bundle.Kinds) != 2 || payload.Bundle.Kinds[0] != "rules" || payload.Bundle.Kinds[1] != "groups" {
		t.Fatalf("unexpected preset bundle kinds: %+v", payload.Bundle.Kinds)
	}
	if payload.Bundle.Explanations["rules"].Kind != "rules" || payload.Bundle.Explanations["groups"].Kind != "groups" {
		t.Fatalf("unexpected preset bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetBundleResolvesNamedBundles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"prod-strict": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?preset=prod-strict&bundle=core&kind=groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Kinds []string `json:"kinds"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Kinds) != 2 || payload.Bundle.Kinds[0] != "rules" || payload.Bundle.Kinds[1] != "groups" {
		t.Fatalf("unexpected named preset bundle kinds: %+v", payload.Bundle.Kinds)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationBundleReturnsChangedKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules", "groups"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?from_preset=prod-strict&to_preset=base-safety&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Bundles      []string `json:"bundles"`
			Kinds        []string `json:"kinds"`
			ChangedKinds []string `json:"changed_kinds"`
			KindDiffs    map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"kind_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion preset bundle diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Kinds) != 2 || payload.Diff.Kinds[0] != "rules" || payload.Diff.Kinds[1] != "groups" {
		t.Fatalf("unexpected assertion preset bundle diff kinds: %+v", payload.Diff.Kinds)
	}
	if len(payload.Diff.ChangedKinds) != 1 || payload.Diff.ChangedKinds[0] != "rules" {
		t.Fatalf("unexpected assertion preset bundle diff changed kinds: %+v", payload.Diff.ChangedKinds)
	}
	if !payload.Diff.KindDiffs["rules"].FinalChanged || payload.Diff.KindDiffs["groups"].FinalChanged {
		t.Fatalf("unexpected assertion preset bundle diff detail: %+v", payload.Diff.KindDiffs)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationBundleSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules", "groups"}},
			},
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"shared-rules-check": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:not_contains:warning"},
					}},
				},
				"strict-groups-check": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionExplainDiffProfiles: map[string]config.LimitClassDigestAssertionExplainDiffProfile{
				"preset-audit": {
					Bundles:             []string{"core"},
					AllowedChangedKinds: []string{"rules"},
					ExpectedFromValues: map[string]string{
						"groups": `[{"operator":"allOf","rules":["regex:^strict"]}]`,
					},
					ExpectedToValues: map[string]string{
						"rules": `["exists","not_contains:warning"]`,
					},
					AssertFromRules: map[string][]string{
						"rules": {"contains:not_contains:warning"},
					},
					AssertToRules: map[string][]string{
						"groups": {"contains:regex:^strict"},
					},
					AssertFromGroupPresets: map[string][]string{
						"rules": {"shared-rules-check"},
					},
					AssertToGroupPresets: map[string][]string{
						"groups": {"strict-groups-check"},
					},
					AssertFromGroups: map[string][]config.LimitClassDigestAssertionGroup{
						"rules": {{
							Operator: "allOf",
							Rules:    []string{"exists", "contains:not_contains:warning"},
						}},
					},
					AssertToGroups: map[string][]config.LimitClassDigestAssertionGroup{
						"groups": {{
							Operator: "allOf",
							Rules:    []string{"contains:regex:^strict"},
						}},
					},
				},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?from_preset=prod-strict&to_preset=base-safety&diff_profile=preset-audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles           []string `json:"diff_profiles"`
			Bundles                []string `json:"bundles"`
			Kinds                  []string `json:"kinds"`
			ChangedKinds           []string `json:"changed_kinds"`
			UnexpectedChangedKinds []string `json:"unexpected_changed_kinds"`
			AssertionFailures      []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "preset-audit" {
		t.Fatalf("unexpected assertion preset diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion preset diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Kinds) != 2 {
		t.Fatalf("unexpected assertion preset diff kinds: %+v", payload.Diff.Kinds)
	}
	if len(payload.Diff.ChangedKinds) != 2 {
		t.Fatalf("unexpected assertion preset diff changed kinds: %+v", payload.Diff.ChangedKinds)
	}
	if len(payload.Diff.UnexpectedChangedKinds) != 1 || payload.Diff.UnexpectedChangedKinds[0] != "groups" {
		t.Fatalf("unexpected assertion preset diff unexpected kinds: %+v", payload.Diff.UnexpectedChangedKinds)
	}
	if len(payload.Diff.AssertionFailures) != 5 {
		t.Fatalf("expected five assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
}

func TestDiffGatewayLimitClassDigestProfileSupportsWebhookAndProfileTargets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestHiddenStrategyPolicyPresets: map[string]config.LimitClassDigestHiddenStrategyPolicy{
				"shared-exact": {
					DominantMode:   "weighted_score",
					PriorityWeight: 7,
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestTypes:                  []string{"alert"},
					LimitClassDigestMinSeverity:            "warning",
					LimitClassDigestMinBucketClassPriority: 4,
				},
				"strict": {
					LimitClassDigestTypes:       []string{"snooze"},
					LimitClassDigestMinSeverity: "critical",
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset: "shared-exact",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/diff?from_webhook=pager&to_profile=base", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				TargetType  string `json:"target_type"`
				WebhookName string `json:"webhook_name"`
			} `json:"from"`
			To struct {
				TargetType  string `json:"target_type"`
				ProfileName string `json:"profile_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue  interface{} `json:"from_value"`
				ToValue    interface{} `json:"to_value"`
				FromSource string      `json:"from_source"`
				ToSource   string      `json:"to_source"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.TargetType != "webhook" || payload.Diff.From.WebhookName != "pager" {
		t.Fatalf("unexpected from inspection: %+v", payload.Diff.From)
	}
	if payload.Diff.To.TargetType != "profile" || payload.Diff.To.ProfileName != "base" {
		t.Fatalf("unexpected to inspection: %+v", payload.Diff.To)
	}
	if payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"].FromSource != "webhook" {
		t.Fatalf("expected webhook source for max bucket classes, got %+v", payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"])
	}
	if payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"].ToValue != nil {
		t.Fatalf("expected nil profile-side max bucket classes, got %+v", payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"])
	}
	if payload.Diff.ChangedFields["limitClassDigestMinSeverity"].FromSource != "profile:strict" || payload.Diff.ChangedFields["limitClassDigestMinSeverity"].ToSource != "profile:base" {
		t.Fatalf("expected strict vs base source attribution, got %+v", payload.Diff.ChangedFields["limitClassDigestMinSeverity"])
	}
	if _, ok := payload.Diff.ChangedFields["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"]; !ok {
		t.Fatalf("expected exact severity policy diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestProfileReturnsFieldTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain?webhook=pager&field=limitClassDigestMinSeverity", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Field       string      `json:"field"`
			FinalValue  interface{} `json:"final_value"`
			FinalSource string      `json:"final_source"`
			Stages      []struct {
				Stage   string      `json:"stage"`
				Source  string      `json:"source"`
				Value   interface{} `json:"value"`
				Changed bool        `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Field != "limitClassDigestMinSeverity" || payload.Explanation.FinalValue != "critical" || payload.Explanation.FinalSource != "webhook" {
		t.Fatalf("unexpected explanation identity: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 3 {
		t.Fatalf("expected three explanation stages, got %+v", payload.Explanation.Stages)
	}
	if payload.Explanation.Stages[0].Stage != "profile_chain:base" || payload.Explanation.Stages[0].Value != "warning" {
		t.Fatalf("unexpected first stage: %+v", payload.Explanation.Stages[0])
	}
	if payload.Explanation.Stages[1].Stage != "profile:strict" || payload.Explanation.Stages[1].Value != "elevated" {
		t.Fatalf("unexpected second stage: %+v", payload.Explanation.Stages[1])
	}
	if payload.Explanation.Stages[2].Stage != "webhook" || payload.Explanation.Stages[2].Value != "critical" {
		t.Fatalf("unexpected third stage: %+v", payload.Explanation.Stages[2])
	}
}

func TestDiffGatewayLimitClassDigestProfileExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/diff?from_webhook=pager&to_profile=base&field=limitClassDigestMinSeverity", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Field        string `json:"field"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Field != "limitClassDigestMinSeverity" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected explanation diff summary: %+v", payload.Diff)
	}
	if payload.Diff.From.FinalValue != "critical" || payload.Diff.To.FinalValue != "warning" {
		t.Fatalf("unexpected final values: %+v", payload.Diff)
	}
	if stage := payload.Diff.ChangedStages["profile:strict"]; stage.FromValue != "elevated" || stage.ToValue != nil {
		t.Fatalf("unexpected strict stage diff: %+v", stage)
	}
	if stage := payload.Diff.ChangedStages["webhook"]; stage.FromValue != "critical" || stage.ToValue != nil {
		t.Fatalf("unexpected webhook stage diff: %+v", stage)
	}
}

func TestExplainGatewayLimitClassDigestProfileBundleReturnsMultipleFieldTraces(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity"},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
					LimitClassDigestTypes:       []string{"alert"},
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
					LimitClassDigestTypes:       []string{"snooze"},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle?webhook=pager&bundle=ops-core&field=limitClassDigestTypes", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Inspection struct {
				WebhookName string `json:"webhook_name"`
			} `json:"inspection"`
			Bundles      []string `json:"bundles"`
			Fields       []string `json:"fields"`
			Explanations map[string]struct {
				Field      string      `json:"field"`
				FinalValue interface{} `json:"final_value"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Bundle.Inspection.WebhookName != "pager" {
		t.Fatalf("unexpected inspection webhook: %+v", payload.Bundle.Inspection)
	}
	if len(payload.Bundle.Bundles) != 1 || payload.Bundle.Bundles[0] != "ops-core" {
		t.Fatalf("unexpected bundle list: %+v", payload.Bundle.Bundles)
	}
	if len(payload.Bundle.Fields) != 2 || payload.Bundle.Fields[0] != "limitClassDigestMinSeverity" || payload.Bundle.Fields[1] != "limitClassDigestTypes" {
		t.Fatalf("unexpected field list: %+v", payload.Bundle.Fields)
	}
	if payload.Bundle.Explanations["limitClassDigestMinSeverity"].FinalValue != "critical" {
		t.Fatalf("unexpected min severity explanation: %+v", payload.Bundle.Explanations["limitClassDigestMinSeverity"])
	}
	types, ok := payload.Bundle.Explanations["limitClassDigestTypes"].FinalValue.([]interface{})
	if !ok || len(types) != 1 || types[0] != "snooze" {
		t.Fatalf("unexpected types explanation: %+v", payload.Bundle.Explanations["limitClassDigestTypes"])
	}
}

func TestDiffGatewayLimitClassDigestProfileExplainBundleReturnsFieldDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity", "limitClassDigestTypes", "limitClassDigestMaxBucketClasses"},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					FromRole:             "baseline",
					ToRole:               "pager",
					Bundles:              []string{"ops-core"},
					AllowedChangedFields: []string{"limitClassDigestMinSeverity"},
					ExpectedFromValues: map[string]string{
						"limitClassDigestMinSeverity": `"critical"`,
					},
					ExpectedToValues: map[string]string{
						"limitClassDigestTypes": `["snooze"]`,
					},
					AssertFromRules: map[string][]string{
						"limitClassDigestTypes": {"contains:vip-only"},
					},
					AssertToRules: map[string][]string{
						"limitClassDigestMaxBucketClasses": {"lte:0"},
					},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity:      "warning",
					LimitClassDigestTypes:            []string{"alert"},
					LimitClassDigestMaxBucketClasses: 3,
				},
				"strict": {
					LimitClassDigestMinSeverity:      "elevated",
					LimitClassDigestTypes:            []string{"snooze"},
					LimitClassDigestMaxBucketClasses: 1,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMinSeverity:      "critical",
				LimitClassDigestTypes:            []string{"alert"},
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?from_webhook=pager&to_profile=base&diff_profile=pager-audit&from_role=baseline&to_role=pager", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles            []string `json:"diff_profiles"`
			Bundles                 []string `json:"bundles"`
			Fields                  []string `json:"fields"`
			ChangedFields           []string `json:"changed_fields"`
			UnexpectedChangedFields []string `json:"unexpected_changed_fields"`
			AssertionFailures       []struct {
				Side     string      `json:"side"`
				Field    string      `json:"field"`
				Rule     string      `json:"rule"`
				Expected interface{} `json:"expected"`
				Actual   interface{} `json:"actual"`
			} `json:"assertion_failures"`
			FieldDiffs map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"field_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "ops-core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "pager-audit" {
		t.Fatalf("unexpected diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Fields) != 3 || payload.Diff.Fields[0] != "limitClassDigestMinSeverity" || payload.Diff.Fields[1] != "limitClassDigestTypes" || payload.Diff.Fields[2] != "limitClassDigestMaxBucketClasses" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 3 {
		t.Fatalf("expected three changed fields, got %+v", payload.Diff.ChangedFields)
	}
	if len(payload.Diff.UnexpectedChangedFields) != 2 || payload.Diff.UnexpectedChangedFields[0] != "limitClassDigestTypes" || payload.Diff.UnexpectedChangedFields[1] != "limitClassDigestMaxBucketClasses" {
		t.Fatalf("expected unexpected change on limitClassDigestTypes, got %+v", payload.Diff.UnexpectedChangedFields)
	}
	if len(payload.Diff.AssertionFailures) != 3 {
		t.Fatalf("expected three assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	var foundFromContains, foundToExact, foundToLTE bool
	for _, failure := range payload.Diff.AssertionFailures {
		if failure.Side == "from" && failure.Field == "limitClassDigestTypes" && failure.Rule == "contains:vip-only" {
			foundFromContains = true
		}
		if failure.Side == "to" && failure.Field == "limitClassDigestTypes" && failure.Rule == "" {
			foundToExact = true
		}
		if failure.Side == "to" && failure.Field == "limitClassDigestMaxBucketClasses" && failure.Rule == "lte:0" {
			foundToLTE = true
		}
	}
	if !foundFromContains || !foundToExact || !foundToLTE {
		t.Fatalf("expected contains, exact, and lte assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	if !payload.Diff.FieldDiffs["limitClassDigestMinSeverity"].FinalChanged || !payload.Diff.FieldDiffs["limitClassDigestTypes"].FinalChanged || !payload.Diff.FieldDiffs["limitClassDigestMaxBucketClasses"].FinalChanged {
		t.Fatalf("expected final changes for all fields, got %+v", payload.Diff.FieldDiffs)
	}
}

func TestDiffGatewayLimitClassDigestProfileExplainBundleRejectsRoleMismatch(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity"},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					FromRole: "baseline",
					ToRole:   "pager",
					Bundles:  []string{"ops-core"},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {LimitClassDigestMinSeverity: "warning"},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?from_webhook=pager&to_profile=base&diff_profile=pager-audit&from_role=pager&to_role=baseline", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
}

func TestEvaluateLimitClassDigestAssertionRuleSupportsRegexExistsAndNotContains(t *testing.T) {
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("exists", "critical"); !passed || expected != "exists" || actual != "critical" {
		t.Fatalf("expected exists rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("exists", ""); passed {
		t.Fatalf("expected exists rule to fail on empty string")
	}
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("regex:^crit", "critical"); !passed || expected != "^crit" || actual != "critical" {
		t.Fatalf("expected regex rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("regex:^crit", "warning"); passed {
		t.Fatalf("expected regex rule to fail on non-matching string")
	}
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("not_contains:alert", []interface{}{"snooze", "vip"}); !passed || expected != "alert" || !reflect.DeepEqual(actual, []interface{}{"snooze", "vip"}) {
		t.Fatalf("expected not_contains rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("not_contains:alert", []interface{}{"alert", "vip"}); passed {
		t.Fatalf("expected not_contains rule to fail when value is present")
	}
}

func TestEvaluateLimitClassDigestAssertionGroupSupportsAllOfAndAnyOf(t *testing.T) {
	allOf := config.LimitClassDigestAssertionGroup{
		Operator: "allOf",
		Rules:    []string{"exists", "regex:^crit"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(allOf, "critical"); !result.Passed {
		t.Fatalf("expected allOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(allOf, "warning"); result.Passed || result.Expected != "allOf(exists,regex:^crit)" {
		t.Fatalf("expected allOf group to fail with formatted expectation, got %+v", result)
	}

	anyOf := config.LimitClassDigestAssertionGroup{
		Operator: "anyOf",
		Rules:    []string{"contains:vip", "contains:gold"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(anyOf, []interface{}{"gold", "standard"}); !result.Passed {
		t.Fatalf("expected anyOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(anyOf, []interface{}{"silver", "standard"}); result.Passed || result.Expected != "anyOf(contains:vip,contains:gold)" {
		t.Fatalf("expected anyOf group to fail with formatted expectation, got %+v", result)
	}

	noneOf := config.LimitClassDigestAssertionGroup{
		Operator: "noneOf",
		Rules:    []string{"contains:blocked", "regex:^deny"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(noneOf, "allowed-value"); !result.Passed {
		t.Fatalf("expected noneOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(noneOf, "deny-this"); result.Passed || result.Expected != "noneOf(contains:blocked,regex:^deny)" {
		t.Fatalf("expected noneOf group to fail with formatted expectation, got %+v", result)
	}

	nested := config.LimitClassDigestAssertionGroup{
		Operator: "allOf",
		Rules:    []string{"exists"},
		Groups: []config.LimitClassDigestAssertionGroup{
			{
				Operator: "anyOf",
				Rules:    []string{"regex:^crit", "contains:vip"},
			},
		},
	}
	if result := evaluateLimitClassDigestAssertionGroup(nested, "critical"); !result.Passed {
		t.Fatalf("expected nested group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(nested, "standard"); result.Passed || result.Expected != "allOf(exists,anyOf(regex:^crit,contains:vip))" {
		t.Fatalf("expected nested group to fail with formatted expectation, got %+v", result)
	}
}

func TestResolveLimitClassDigestExplainBundleDiffInputsMergesAssertionPresets(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"strict-severity": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					AssertFromPresets: map[string][]string{
						"limitClassDigestMinSeverity": {"strict-severity"},
					},
					AssertFromRules: map[string][]string{
						"limitClassDigestMinSeverity": {"not_contains:warning"},
					},
				},
			},
		},
	}

	_, _, _, _, _, fromRules, _, fromGroups, _, _, _, ok := resolveLimitClassDigestExplainBundleDiffInputs(cfg, []string{"pager-audit"}, nil, nil)
	if !ok {
		t.Fatalf("expected resolveLimitClassDigestExplainBundleDiffInputs to succeed")
	}
	if got := fromRules["limitClassDigestMinSeverity"]; len(got) != 2 || got[0] != "exists" || got[1] != "not_contains:warning" {
		t.Fatalf("expected preset and inline rules to merge for limitClassDigestMinSeverity, got %+v", got)
	}
	if got := fromGroups["limitClassDigestMinSeverity"]; len(got) != 1 || got[0].Operator != "allOf" || len(got[0].Rules) != 1 || got[0].Rules[0] != "regex:^crit" {
		t.Fatalf("expected preset groups to merge for limitClassDigestMinSeverity, got %+v", got)
	}
}

func TestUpdateGatewayConfigReturnsManagedErrorWhenConfigUnavailable(t *testing.T) {
	api := &ManagementAPI{
		gateway: &gatewaypkg.Gateway{},
		logger:  logging.NewLogger(false),
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config", strings.NewReader(`{"server":{"port":8080}}`))
	resp := httptest.NewRecorder()
	api.updateGatewayConfig(resp, req)

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeConfigNotAvailable {
		t.Fatalf("expected code %s, got %s", coreerrors.CodeConfigNotAvailable, payload.Error.Code)
	}
}

func TestEnrollmentEndpointsReturnManagedErrorWhenConfigUnavailable(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	api := &ManagementAPI{
		gateway: &gatewaypkg.Gateway{},
		logger:  logging.NewLogger(false),
	}
	tokenRecord := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "iket",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := saveEnrollmentTokenRecord(tokenRecord); err != nil {
		t.Fatalf("failed to save test enrollment token: %v", err)
	}

	tests := []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		{
			name:    "create token",
			handler: api.createEnrollmentToken,
			request: httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(`{"name":"iket"}`)),
		},
		{
			name:    "redeem token",
			handler: api.enrollClientCertificate,
			request: httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/certificates", strings.NewReader(`{"token":"tok.secret","csr_pem":"not-a-csr"}`)),
		},
		{
			name:    "list tokens",
			handler: api.listEnrollmentTokens,
			request: httptest.NewRequest(http.MethodGet, "/api/v1/enrollment/tokens", nil),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			tt.handler(resp, tt.request)
			if resp.Code != http.StatusInternalServerError {
				t.Fatalf("expected 500, got %d: %s", resp.Code, resp.Body.String())
			}
			var payload ErrorResponse
			if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}
			if payload.Error.Code != coreerrors.CodeConfigNotAvailable {
				t.Fatalf("expected code %s, got %s", coreerrors.CodeConfigNotAvailable, payload.Error.Code)
			}
		})
	}
}

func TestBuildGatewayConfigCandidateReplaceClearsOmittedFields(t *testing.T) {
	current := gatewayConfigCandidateTestConfig()

	candidate, err := buildGatewayConfigCandidate(current, "replace", map[string]interface{}{
		"server": map[string]interface{}{"port": 9090},
	})
	if err != nil {
		t.Fatalf("failed to build replacement candidate: %v", err)
	}
	if candidate.Server.Port != 9090 {
		t.Fatalf("expected replacement port 9090, got %d", candidate.Server.Port)
	}
	if len(candidate.Services) != 0 {
		t.Fatalf("replace candidate kept omitted services: %+v", candidate.Services)
	}
	if len(current.Services) == 0 {
		t.Fatalf("source config was mutated")
	}
}

func TestBuildGatewayConfigCandidateMergeKeepsOmittedFields(t *testing.T) {
	current := gatewayConfigCandidateTestConfig()

	candidate, err := buildGatewayConfigCandidate(current, "merge", map[string]interface{}{
		"server": map[string]interface{}{"port": 9090},
	})
	if err != nil {
		t.Fatalf("failed to build merged candidate: %v", err)
	}
	if candidate.Server.Port != 9090 {
		t.Fatalf("expected merged port 9090, got %d", candidate.Server.Port)
	}
	if len(candidate.Services) != 1 || len(candidate.Services[0].Services) != 1 {
		t.Fatalf("merge candidate dropped omitted services: %+v", candidate.Services)
	}
	if current.Server.Port != 8080 {
		t.Fatalf("source config was mutated: port %d", current.Server.Port)
	}
}

func TestAddClientMutationPolicyFailureDoesNotMutateLiveConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"key-b","group":"ops","scopes":["read"],"tags":["blue"]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled client add")
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add mutated live config despite policy rejection; got %d clients", got)
	}
}

func TestRemoveClientMutationPolicyFailureDoesNotMutateLiveConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled client removal")
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal mutated live config despite policy rejection; got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original client key to remain, got %q", got)
	}
}

func TestAddClientGeneratesAPIKeyWhenOmitted(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_generated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","group":"ops","scopes":["read"]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["api_key"] != "iket_live_generated_test_key" {
		t.Fatalf("expected generated api key to be returned once, got %+v", data)
	}
	if data["generated_key"] != true || data["one_time_secret"] != true {
		t.Fatalf("expected generated one-time secret metadata, got %+v", data)
	}
	if data["key_fingerprint"] != apiKeyFingerprint("iket_live_generated_test_key") {
		t.Fatalf("expected generated key fingerprint in response, got %+v", data)
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 2 {
		t.Fatalf("expected generated client to be persisted, got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 1); got != "" {
		t.Fatalf("expected generated key plaintext to stay out of config, got %q", got)
	}
	if got := apikeyClientHashAt(t, liveCfg, 1); got != credentials.APIKeyHash("iket_live_generated_test_key") {
		t.Fatalf("expected generated key hash to be persisted for plugin runtime, got %q", got)
	}
	if hook.beforeAdd.Operation != ClientLifecycleOperationAdd || hook.beforeAdd.ClientID != "client-b" {
		t.Fatalf("expected lifecycle hook to receive generated client add event, got %+v", hook.beforeAdd)
	}
	assertClientLifecycleIdentity(t, hook.beforeAdd, "client-b")
	if !hook.beforeAdd.GeneratedKey || hook.beforeAdd.KeyFingerprint != apiKeyFingerprint("iket_live_generated_test_key") {
		t.Fatalf("expected lifecycle event to carry generated key fingerprint only, got %+v", hook.beforeAdd)
	}
	if hook.afterAdd.ClientID != "client-b" {
		t.Fatalf("expected lifecycle hook to observe successful client add, got %+v", hook.afterAdd)
	}
	assertClientLifecycleIdentity(t, hook.afterAdd, "client-b")
}

func TestListClientsRedactsAPIKeys(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	resp := httptest.NewRecorder()
	api.listClients(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Clients []map[string]interface{} `json:"clients"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode client list: %v", err)
	}
	if len(payload.Clients) != 1 {
		t.Fatalf("expected one client, got %+v", payload.Clients)
	}
	client := payload.Clients[0]
	if _, ok := client["key"]; ok {
		t.Fatalf("expected client key to be redacted, got %+v", client)
	}
	if client["key_fingerprint"] != apiKeyFingerprint("key-a") || client["key_redacted"] != true {
		t.Fatalf("expected redacted key metadata, got %+v", client)
	}
}

func TestListClientsRequiresInventoryCapability(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	registry := plugin.NewRegistry()
	if err := registry.Register(&failingAPIKeyPlugin{}); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	resp := httptest.NewRecorder()
	api.listClients(resp, req)

	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodePluginUnsupported {
		t.Fatalf("expected unsupported plugin code, got %+v", payload.Error)
	}
}

func TestGetClientReturnsRedactedInventoryRecord(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+fingerprint, nil)
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["id"] != "client-a" || data["key_fingerprint"] != fingerprint || data["key_redacted"] != true {
		t.Fatalf("expected redacted client profile, got %+v", data)
	}
	if _, ok := data["key"]; ok {
		t.Fatalf("expected get client response to omit raw key, got %+v", data)
	}
	if _, ok := data["key_hash"]; ok {
		t.Fatalf("expected get client response to omit key hash, got %+v", data)
	}
}

func TestGetClientReturnsNotFoundForUnknownCredential(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/missing", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "missing"})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeClientNotFound {
		t.Fatalf("expected client not found code, got %+v", payload.Error)
	}
}

func TestGetClientIncludesRuntimeUsageTelemetry(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusNoContent)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/key-a", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["request_count"] != float64(1) {
		t.Fatalf("expected runtime request count in client response, got %+v", data)
	}
	if stringValue(data["last_used_at"]) == "" {
		t.Fatalf("expected runtime last_used_at in client response, got %+v", data)
	}
}

func TestAddClientRejectsKeyWhenGenerateKeyRequested(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"manual-key","generate_key":true}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("conflicting generated key request mutated config; got %d clients", got)
	}
}

func TestAddClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeAddErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription is not active"),
	}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_generated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	body := strings.NewReader(`{"id":"client-b","name":"Client B"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add persisted config despite billing hook rejection; got %d clients", got)
	}
	if hook.beforeAdd.ClientID != "client-b" {
		t.Fatalf("expected hook to receive client add event before rejection, got %+v", hook.beforeAdd)
	}
	if hook.afterAdd.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected provisioning, got %+v", hook.afterAdd)
	}
}

func TestAddClientRuntimeFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newFailingAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"key-b"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected runtime failure 503, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add persisted config despite runtime failure; got %d clients", got)
	}
}

func TestRemoveClientRuntimeFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newFailingAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected runtime failure 503, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal persisted config despite runtime failure; got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original client key to remain, got %q", got)
	}
}

func TestRemoveClientAcceptsKeyFingerprint(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/"+fingerprint+"?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, api.gateway.GetConfig()); got != 0 {
		t.Fatalf("expected fingerprint removal to persist, got %d clients", got)
	}
}

func TestRotateClientGeneratesHashedReplacementKey(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_rotated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(`{}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["api_key"] != "iket_live_rotated_test_key" || data["one_time_secret"] != true {
		t.Fatalf("expected rotated one-time secret, got %+v", data)
	}
	if data["old_key_fingerprint"] != credentials.APIKeyFingerprint("key-a") {
		t.Fatalf("expected old fingerprint, got %+v", data)
	}
	if data["key_fingerprint"] != credentials.APIKeyFingerprint("iket_live_rotated_test_key") {
		t.Fatalf("expected new fingerprint, got %+v", data)
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 1 {
		t.Fatalf("expected one rotated client, got %d", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 0); got != "" {
		t.Fatalf("expected rotated key plaintext to stay out of config, got %q", got)
	}
	if got := apikeyClientHashAt(t, liveCfg, 0); got != credentials.APIKeyHash("iket_live_rotated_test_key") {
		t.Fatalf("expected rotated key hash to be persisted, got %q", got)
	}
	if hook.beforeRotate.OldKeyFingerprint != credentials.APIKeyFingerprint("key-a") ||
		hook.beforeRotate.KeyFingerprint != credentials.APIKeyFingerprint("iket_live_rotated_test_key") {
		t.Fatalf("expected lifecycle hook to receive rotation fingerprints, got %+v", hook.beforeRotate)
	}
	assertClientLifecycleIdentity(t, hook.beforeRotate, "client-a")
	if hook.afterRotate.ClientID != "client-a" {
		t.Fatalf("expected lifecycle hook to observe successful rotation, got %+v", hook.afterRotate)
	}
	assertClientLifecycleIdentity(t, hook.afterRotate, "client-a")
}

func TestRotateClientAcceptsFingerprintLookup(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+fingerprint+"/rotate?label=client-test", strings.NewReader(`{"key":"manual-rotated-key"}`))
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientHashAt(t, api.gateway.GetConfig(), 0); got != credentials.APIKeyHash("manual-rotated-key") {
		t.Fatalf("expected manual rotated key hash, got %q", got)
	}
}

func TestUpdateClientProfilePreservesSecretAndRefreshesRuntime(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	body := strings.NewReader(`{"name":"Client A Prime","group":"billing","scopes":["read","write"],"tags":["gold","beta"]}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/key-a?label=client-test", body)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.updateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected update 200, got %d: %s", resp.Code, resp.Body.String())
	}
	liveCfg := api.gateway.GetConfig()
	client := apikeyClientAt(t, liveCfg, 0)
	if got := stringValue(client["name"]); got != "Client A Prime" {
		t.Fatalf("expected updated client name, got %q", got)
	}
	if got := stringValue(client["group"]); got != "billing" {
		t.Fatalf("expected updated client group, got %q", got)
	}
	if got := stringSliceValue(client["scopes"]); !reflect.DeepEqual(got, []string{"read", "write"}) {
		t.Fatalf("expected updated scopes, got %+v", got)
	}
	if got := stringSliceValue(client["tags"]); !reflect.DeepEqual(got, []string{"gold", "beta"}) {
		t.Fatalf("expected updated tags, got %+v", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 0); got != "key-a" {
		t.Fatalf("expected profile update to preserve existing key, got %q", got)
	}
	if hook.beforeUpdate.Operation != ClientLifecycleOperationUpdate || hook.beforeUpdate.ClientID != "client-a" {
		t.Fatalf("expected update lifecycle event, got %+v", hook.beforeUpdate)
	}
	if hook.beforeUpdate.PreviousGroup != "ops" || hook.beforeUpdate.Group != "billing" {
		t.Fatalf("expected lifecycle event to include previous and next group, got %+v", hook.beforeUpdate)
	}
	if !reflect.DeepEqual(hook.beforeUpdate.PreviousScopes, []string{"read"}) ||
		!reflect.DeepEqual(hook.beforeUpdate.Scopes, []string{"read", "write"}) {
		t.Fatalf("expected lifecycle event to include previous and next scopes, got %+v", hook.beforeUpdate)
	}
	if hook.afterUpdate.ClientID != "client-a" {
		t.Fatalf("expected lifecycle hook to observe successful update, got %+v", hook.afterUpdate)
	}
	assertAPIKeyRuntimeClient(t, api, "key-a", "billing", []string{"read", "write"})
}

func TestUpdateClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeUpdateErr: coreerrors.New(coreerrors.CodeForbidden, "billing account metadata is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/key-a?label=client-test", strings.NewReader(`{"group":"billing"}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.updateClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	client := apikeyClientAt(t, cfg, 0)
	if got := stringValue(client["group"]); got != "ops" {
		t.Fatalf("update persisted config despite billing hook rejection, got group %q", got)
	}
	if hook.afterUpdate.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected update, got %+v", hook.afterUpdate)
	}
}

func TestRotateClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeRotateErr: coreerrors.New(coreerrors.CodeForbidden, "billing key mapping is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_rotated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(`{}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original key to remain after rejected rotation, got %q", got)
	}
	if hook.afterRotate.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected rotation, got %+v", hook.afterRotate)
	}
}

func TestDisableAndEnableClientUpdateRuntimeWithoutDeletingMetadata(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	disableReq := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/disable?label=client-test", nil)
	disableReq = mux.SetURLVars(disableReq, map[string]string{"key": "key-a"})
	disableResp := httptest.NewRecorder()
	api.disableClient(disableResp, disableReq)

	if disableResp.Code != http.StatusOK {
		t.Fatalf("expected disable 200, got %d: %s", disableResp.Code, disableResp.Body.String())
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 1 {
		t.Fatalf("expected disabled client metadata to remain, got %d clients", got)
	}
	if enabled := apikeyClientEnabledAt(t, liveCfg, 0); enabled {
		t.Fatalf("expected client to be disabled in live config")
	}
	if hook.beforeStatus.Operation != ClientLifecycleOperationDisable || hook.beforeStatus.Enabled {
		t.Fatalf("expected disable lifecycle event, got %+v", hook.beforeStatus)
	}
	if !hook.beforeStatus.PreviousEnabled {
		t.Fatalf("expected disable event to include previous enabled state, got %+v", hook.beforeStatus)
	}
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusForbidden)

	enableReq := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/enable?label=client-test", nil)
	enableReq = mux.SetURLVars(enableReq, map[string]string{"key": "key-a"})
	enableResp := httptest.NewRecorder()
	api.enableClient(enableResp, enableReq)

	if enableResp.Code != http.StatusOK {
		t.Fatalf("expected enable 200, got %d: %s", enableResp.Code, enableResp.Body.String())
	}
	if enabled := apikeyClientEnabledAt(t, api.gateway.GetConfig(), 0); !enabled {
		t.Fatalf("expected client to be enabled in live config")
	}
	if hook.afterStatus.Operation != ClientLifecycleOperationEnable || !hook.afterStatus.Enabled {
		t.Fatalf("expected enable lifecycle event, got %+v", hook.afterStatus)
	}
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusNoContent)
}

func TestDisableClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeStatusErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription status is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/disable?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.disableClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if enabled := apikeyClientEnabledAt(t, cfg, 0); !enabled {
		t.Fatalf("disable persisted config despite billing hook rejection")
	}
	if hook.afterStatus.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected status change, got %+v", hook.afterStatus)
	}
}

func TestListPluginsIncludesDiagnosticsSummary(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin list: %v", err)
	}
	plugins, ok := payload["plugins"].([]interface{})
	if !ok {
		t.Fatalf("expected plugin list payload, got %+v", payload)
	}
	var apiKeyInfo map[string]interface{}
	for _, item := range plugins {
		pluginInfo, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if stringValue(pluginInfo["name"]) == "apikey" {
			apiKeyInfo = pluginInfo
			break
		}
	}
	if apiKeyInfo == nil {
		t.Fatalf("expected API-key plugin in list, got %+v", plugins)
	}
	if stringValue(apiKeyInfo["type"]) != "auth" {
		t.Fatalf("expected typed API-key plugin type auth, got %+v", apiKeyInfo["type"])
	}
	expectedCapabilities := []string{"typed", "tagged", "middleware", "health", "status_reporter", "diagnostics", "client_usage_registrar"}
	if got := stringSliceValue(apiKeyInfo["capabilities"]); !reflect.DeepEqual(got, expectedCapabilities) {
		t.Fatalf("expected API-key capabilities %v, got %v", expectedCapabilities, got)
	}
	if !boolValue(apiKeyInfo["diagnostics_available"]) {
		t.Fatalf("expected diagnostics summary to be available, got %+v", apiKeyInfo)
	}
	if stringValue(apiKeyInfo["diagnostics_status"]) != "ok" {
		t.Fatalf("expected ok diagnostics status, got %+v", apiKeyInfo["diagnostics_status"])
	}
	if _, ok := apiKeyInfo["diagnostics"]; ok {
		t.Fatalf("expected plugin list to keep diagnostics compact, got full payload: %+v", apiKeyInfo["diagnostics"])
	}
	if warnings, ok := apiKeyInfo["diagnostics_warning_codes"]; ok {
		if warningCodes := stringSliceValue(warnings); len(warningCodes) != 0 {
			t.Fatalf("expected empty diagnostics warning codes, got %+v", warnings)
		}
	}
}

func TestListPluginsSupportsOperationalFilters(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	cfg.Plugins["diagnostics-only"] = map[string]interface{}{
		"enabled": false,
	}
	api := newPluginFilterManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins?type=auth&enabled=true&diagnostics_status=ok&capability=diagnostics&capabilities=client_usage_registrar,status_reporter", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected filtered plugin list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode filtered plugin list: %v", err)
	}
	if intValue(payload["total"]) != 1 {
		t.Fatalf("expected one filtered plugin, got %+v", payload)
	}
	plugins, ok := payload["plugins"].([]interface{})
	if !ok || len(plugins) != 1 {
		t.Fatalf("expected one filtered plugin entry, got %+v", payload["plugins"])
	}
	apiKeyInfo, ok := plugins[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin info map, got %T", plugins[0])
	}
	if stringValue(apiKeyInfo["name"]) != "apikey" {
		t.Fatalf("expected API-key plugin after filters, got %+v", apiKeyInfo)
	}
	filters, ok := payload["filters"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected applied filters in response, got %+v", payload)
	}
	if stringValue(filters["type"]) != "auth" ||
		!boolValue(filters["enabled"]) ||
		stringValue(filters["diagnostics_status"]) != "ok" ||
		!reflect.DeepEqual(stringSliceValue(filters["capabilities"]), []string{"diagnostics", "client_usage_registrar", "status_reporter"}) {
		t.Fatalf("unexpected applied filter summary: %+v", filters)
	}
	summary, ok := payload["summary"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin inventory summary, got %+v", payload)
	}
	if intValue(summary["total"]) != 2 ||
		intValue(summary["matched"]) != 1 ||
		intValue(summary["enabled"]) != 1 ||
		intValue(summary["disabled"]) != 1 {
		t.Fatalf("unexpected plugin summary counts: %+v", summary)
	}
	byType, _ := summary["by_type"].(map[string]interface{})
	if intValue(byType["auth"]) != 1 || intValue(byType["unknown"]) != 1 {
		t.Fatalf("unexpected plugin type facets: %+v", byType)
	}
	byDiagnosticsStatus, _ := summary["by_diagnostics_status"].(map[string]interface{})
	if intValue(byDiagnosticsStatus["ok"]) != 1 || intValue(byDiagnosticsStatus["degraded"]) != 1 {
		t.Fatalf("unexpected diagnostics status facets: %+v", byDiagnosticsStatus)
	}
	byCapability, _ := summary["by_capability"].(map[string]interface{})
	if intValue(byCapability["diagnostics"]) != 2 ||
		intValue(byCapability["client_usage_registrar"]) != 1 ||
		intValue(byCapability["status_reporter"]) != 1 {
		t.Fatalf("unexpected plugin capability facets: %+v", byCapability)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/plugins?enabled=false&capability=diagnostics&diagnostics_status=degraded", nil)
	resp = httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected diagnostics-only filtered list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	payload = map[string]interface{}{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode diagnostics-only filtered list: %v", err)
	}
	plugins, ok = payload["plugins"].([]interface{})
	if intValue(payload["total"]) != 1 || !ok || len(plugins) != 1 {
		t.Fatalf("expected one diagnostics-only plugin entry, got %+v", payload)
	}
	diagnosticsOnlyInfo, ok := plugins[0].(map[string]interface{})
	if !ok || stringValue(diagnosticsOnlyInfo["name"]) != "diagnostics-only" {
		t.Fatalf("expected diagnostics-only plugin after filters, got %+v", plugins[0])
	}
	if stringValue(diagnosticsOnlyInfo["diagnostics_status"]) != "degraded" {
		t.Fatalf("expected degraded diagnostics status, got %+v", diagnosticsOnlyInfo)
	}
}

func TestListPluginsRejectsInvalidEnabledFilter(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins?enabled=maybe", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid enabled filter 400, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode invalid filter response: %v", err)
	}
	if payload.Error.Message != "enabled filter must be true or false" {
		t.Fatalf("unexpected invalid filter message: %+v", payload.Error)
	}
}

func TestGetPluginDetailsIncludesTypedPluginAndDiagnostics(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/apikey", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "apikey"})
	resp := httptest.NewRecorder()
	api.getPluginDetails(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin details 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin details: %v", err)
	}
	if payload["type"] != "auth" {
		t.Fatalf("expected typed API-key plugin type auth, got %+v", payload["type"])
	}
	expectedCapabilities := []string{"typed", "tagged", "middleware", "health", "status_reporter", "diagnostics", "client_usage_registrar"}
	if got := stringSliceValue(payload["capabilities"]); !reflect.DeepEqual(got, expectedCapabilities) {
		t.Fatalf("expected API-key capabilities %v, got %v", expectedCapabilities, got)
	}
	diagnostics, ok := payload["diagnostics"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin diagnostics, got %+v", payload)
	}
	if diagnostics["status"] != "ok" {
		t.Fatalf("expected ok diagnostics status, got %+v", diagnostics["status"])
	}
	if warningCodes, ok := diagnostics["warning_codes"].([]interface{}); !ok || len(warningCodes) != 0 {
		t.Fatalf("expected empty diagnostics warning codes, got %+v", diagnostics["warning_codes"])
	}
	usageObservers, ok := diagnostics["usage_observers"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected usage observer diagnostics, got %+v", diagnostics)
	}
	if usageObservers["status"] != "ok" ||
		usageObservers["delivery_mode"] != "async" ||
		intValue(usageObservers["registered"]) != 0 ||
		intValue(usageObservers["named"]) != 0 ||
		intValue(usageObservers["unnamed"]) != 0 ||
		stringValue(usageObservers["timeout"]) != "250ms" ||
		intValue(usageObservers["async_max_in_flight"]) != 7 {
		t.Fatalf("unexpected usage observer diagnostics: %+v", usageObservers)
	}
	if names, ok := usageObservers["names"].([]interface{}); !ok || len(names) != 0 {
		t.Fatalf("expected empty usage observer names, got %+v", usageObservers["names"])
	}
	if warningCodes, ok := usageObservers["warning_codes"].([]interface{}); !ok || len(warningCodes) != 0 {
		t.Fatalf("expected empty usage observer warning codes, got %+v", usageObservers["warning_codes"])
	}
}

func TestGetPluginStatusSupportsDiagnosticsOnlyPlugins(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"diagnostics-only": {
				"enabled": true,
			},
		},
	}
	registry := plugin.NewRegistry()
	if err := registry.Register(&managementDiagnosticsOnlyPlugin{
		name: "diagnostics-only",
		diagnostics: map[string]interface{}{
			"status":        "degraded",
			"warning_codes": []string{"export_backlog"},
		},
	}); err != nil {
		t.Fatalf("failed to register diagnostics-only plugin: %v", err)
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/diagnostics-only/status", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "diagnostics-only"})
	resp := httptest.NewRecorder()
	api.getPluginStatus(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin status 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin status: %v", err)
	}
	if stringValue(payload["status"]) != "degraded" {
		t.Fatalf("expected diagnostics status fallback, got %+v", payload["status"])
	}
	if stringValue(payload["status_source"]) != "diagnostics" {
		t.Fatalf("expected diagnostics status source, got %+v", payload["status_source"])
	}
	diagnostics, ok := payload["diagnostics"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected diagnostics payload, got %+v", payload)
	}
	if warningCodes := stringSliceValue(diagnostics["warning_codes"]); !reflect.DeepEqual(warningCodes, []string{"export_backlog"}) {
		t.Fatalf("expected diagnostics warning codes, got %+v", diagnostics["warning_codes"])
	}
}

func apiKeyDiagnosticsTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"enabled":                            true,
				"usage_observer_async":               true,
				"usage_observer_timeout":             "250ms",
				"usage_observer_async_max_in_flight": 7,
				"clients": []interface{}{
					map[string]interface{}{
						"id":       "client-a",
						"name":     "Client A",
						"key_hash": credentials.APIKeyHash("secret"),
					},
				},
			},
		},
	}
}

func TestRemoveClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeRemoveErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal persisted config despite billing hook rejection; got %d clients", got)
	}
	if hook.beforeRemove.ClientID != "client-a" || hook.beforeRemove.KeyFingerprint != apiKeyFingerprint("key-a") {
		t.Fatalf("expected hook to receive removed client fingerprint, got %+v", hook.beforeRemove)
	}
	assertClientLifecycleIdentity(t, hook.beforeRemove, "client-a")
	if hook.afterRemove.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected removal, got %+v", hook.afterRemove)
	}
}

func TestUpdatePluginConfigPolicyFailureDoesNotMutateRuntime(t *testing.T) {
	cfg := pluginMutationPolicyTestConfig()
	api, statefulPlugin := newStatefulPluginManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config", strings.NewReader(`{"enabled":false}`))
	req = mux.SetURLVars(req, map[string]string{"name": "stateful"})
	resp := httptest.NewRecorder()
	api.updatePluginConfig(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled plugin config update")
	}
	if !statefulPlugin.enabled {
		t.Fatalf("plugin runtime was mutated despite policy rejection")
	}
	if statefulPlugin.initializeCalls != 1 {
		t.Fatalf("expected policy rejection to skip runtime initialize, got %d calls", statefulPlugin.initializeCalls)
	}
	if enabled, _ := cfg.Plugins["stateful"]["enabled"].(bool); !enabled {
		t.Fatalf("live plugin config was mutated despite policy rejection")
	}
}

func TestDisablePluginPolicyFailureDoesNotMutateRuntime(t *testing.T) {
	cfg := pluginMutationPolicyTestConfig()
	api, statefulPlugin := newStatefulPluginManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/stateful/disable", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "stateful"})
	resp := httptest.NewRecorder()
	api.disablePlugin(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled plugin disable")
	}
	if !statefulPlugin.enabled {
		t.Fatalf("plugin runtime was mutated despite policy rejection")
	}
	if statefulPlugin.initializeCalls != 1 {
		t.Fatalf("expected policy rejection to skip runtime initialize, got %d calls", statefulPlugin.initializeCalls)
	}
	if enabled, _ := cfg.Plugins["stateful"]["enabled"].(bool); !enabled {
		t.Fatalf("live plugin config was mutated despite policy rejection")
	}
}

type managementStatefulPlugin struct {
	name            string
	enabled         bool
	initializeCalls int
}

func (p *managementStatefulPlugin) Name() string {
	return p.name
}

func (p *managementStatefulPlugin) Initialize(pluginCfg map[string]interface{}) error {
	p.initializeCalls++
	enabled, ok := pluginCfg["enabled"].(bool)
	if !ok {
		enabled = true
	}
	p.enabled = enabled
	return nil
}

type managementDiagnosticsOnlyPlugin struct {
	name        string
	diagnostics map[string]interface{}
}

func (p *managementDiagnosticsOnlyPlugin) Name() string {
	return p.name
}

func (p *managementDiagnosticsOnlyPlugin) Initialize(map[string]interface{}) error {
	return nil
}

func (p *managementDiagnosticsOnlyPlugin) Diagnostics() map[string]interface{} {
	return p.diagnostics
}

func newPluginFilterManagementAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry()
	apiKeyPlugin := &apikeyplugin.APIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(apiKeyPlugin); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	if err := registry.Register(&managementDiagnosticsOnlyPlugin{
		name: "diagnostics-only",
		diagnostics: map[string]interface{}{
			"status":        "degraded",
			"warning_codes": []string{"export_backlog"},
		},
	}); err != nil {
		t.Fatalf("failed to register diagnostics-only plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)
}

func newStatefulPluginManagementAPI(t *testing.T, cfg *config.Config) (*ManagementAPI, *managementStatefulPlugin) {
	t.Helper()
	registry := plugin.NewRegistry()
	statefulPlugin := &managementStatefulPlugin{name: "stateful"}
	pluginCfg, _ := cfg.GetPluginConfig("stateful")
	if err := statefulPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize stateful plugin: %v", err)
	}
	if err := registry.Register(statefulPlugin); err != nil {
		t.Fatalf("failed to register stateful plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry), statefulPlugin
}

func pluginMutationPolicyTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				RequireLabel:   true,
				EnforcedScopes: []string{"plugins"},
			},
		},
		Plugins: map[string]map[string]interface{}{
			"stateful": {
				"enabled": true,
			},
		},
	}
}

func newAPIKeyManagementAPI(t *testing.T, cfg *config.Config, options ...ManagementAPIOption) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry()
	apiKeyPlugin := &apikeyplugin.APIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(apiKeyPlugin); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry, options...)
}

type fixedAPIKeyGenerator struct {
	key string
}

func (g fixedAPIKeyGenerator) GenerateAPIKey() (string, error) {
	return g.key, nil
}

type recordingClientLifecycleHook struct {
	beforeAdd       ClientLifecycleEvent
	afterAdd        ClientLifecycleEvent
	beforeStatus    ClientLifecycleEvent
	afterStatus     ClientLifecycleEvent
	beforeUpdate    ClientLifecycleEvent
	afterUpdate     ClientLifecycleEvent
	beforeRotate    ClientLifecycleEvent
	afterRotate     ClientLifecycleEvent
	beforeRemove    ClientLifecycleEvent
	afterRemove     ClientLifecycleEvent
	beforeAddErr    error
	beforeStatusErr error
	beforeUpdateErr error
	beforeRotateErr error
	beforeRemoveErr error
}

func assertClientLifecycleIdentity(t *testing.T, event ClientLifecycleEvent, clientID string) {
	t.Helper()
	if event.Identity == nil {
		t.Fatalf("expected lifecycle event identity for %s, got nil in %+v", clientID, event)
	}
	if event.Identity.Kind != authcontext.PrincipalIdentityClient ||
		event.Identity.Source != "apikey" ||
		event.Identity.Value != clientID ||
		event.Identity.Sensitive {
		t.Fatalf("expected API-key client lifecycle identity for %s, got %+v", clientID, event.Identity)
	}
}

func (h *recordingClientLifecycleHook) BeforeClientAdd(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeAdd = event
	return h.beforeAddErr
}

func (h *recordingClientLifecycleHook) AfterClientAdd(_ context.Context, event ClientLifecycleEvent) {
	h.afterAdd = event
}

func (h *recordingClientLifecycleHook) BeforeClientStatusChange(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeStatus = event
	return h.beforeStatusErr
}

func (h *recordingClientLifecycleHook) AfterClientStatusChange(_ context.Context, event ClientLifecycleEvent) {
	h.afterStatus = event
}

func (h *recordingClientLifecycleHook) BeforeClientUpdate(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeUpdate = event
	return h.beforeUpdateErr
}

func (h *recordingClientLifecycleHook) AfterClientUpdate(_ context.Context, event ClientLifecycleEvent) {
	h.afterUpdate = event
}

func (h *recordingClientLifecycleHook) BeforeClientRotate(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeRotate = event
	return h.beforeRotateErr
}

func (h *recordingClientLifecycleHook) AfterClientRotate(_ context.Context, event ClientLifecycleEvent) {
	h.afterRotate = event
}

func (h *recordingClientLifecycleHook) BeforeClientRemove(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeRemove = event
	return h.beforeRemoveErr
}

func (h *recordingClientLifecycleHook) AfterClientRemove(_ context.Context, event ClientLifecycleEvent) {
	h.afterRemove = event
}

type failingAPIKeyPlugin struct {
	initializeCalls int
}

func (p *failingAPIKeyPlugin) Name() string {
	return "apikey"
}

func (p *failingAPIKeyPlugin) Initialize(map[string]interface{}) error {
	p.initializeCalls++
	if p.initializeCalls > 1 {
		return fmt.Errorf("api key runtime reload failed")
	}
	return nil
}

func newFailingAPIKeyManagementAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry()
	apiKeyPlugin := &failingAPIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(apiKeyPlugin); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)
}

func clientMutationPolicyTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				RequireLabel:   true,
				EnforcedScopes: []string{"clients"},
			},
		},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"enabled": true,
				"clients": []interface{}{
					map[string]interface{}{
						"id":     "client-a",
						"name":   "Client A",
						"key":    "key-a",
						"group":  "ops",
						"scopes": []interface{}{"read"},
						"tags":   []interface{}{"green"},
					},
				},
			},
		},
	}
}

func apikeyClientCount(t *testing.T, cfg *config.Config) int {
	t.Helper()
	clients, ok := cfg.Plugins["apikey"]["clients"].([]interface{})
	if !ok {
		t.Fatalf("expected api key clients slice, got %T", cfg.Plugins["apikey"]["clients"])
	}
	return len(clients)
}

func apikeyClientKeyAt(t *testing.T, cfg *config.Config, index int) string {
	t.Helper()
	client := apikeyClientAt(t, cfg, index)
	return stringValue(client["key"])
}

func apikeyClientHashAt(t *testing.T, cfg *config.Config, index int) string {
	t.Helper()
	client := apikeyClientAt(t, cfg, index)
	return stringValue(client["key_hash"])
}

func apikeyClientEnabledAt(t *testing.T, cfg *config.Config, index int) bool {
	t.Helper()
	return apikeyClientEntryEnabled(apikeyClientAt(t, cfg, index))
}

func apikeyClientAt(t *testing.T, cfg *config.Config, index int) map[string]interface{} {
	t.Helper()
	clients, ok := cfg.Plugins["apikey"]["clients"].([]interface{})
	if !ok {
		t.Fatalf("expected api key clients slice, got %T", cfg.Plugins["apikey"]["clients"])
	}
	if index < 0 || index >= len(clients) {
		t.Fatalf("client index %d out of range for %d clients", index, len(clients))
	}
	client, ok := clients[index].(map[string]interface{})
	if !ok {
		t.Fatalf("expected client map, got %T", clients[index])
	}
	return client
}

func assertAPIKeyRuntimeStatus(t *testing.T, api *ManagementAPI, key string, expectedStatus int) {
	t.Helper()
	p, err := api.registry.Get("apikey")
	if err != nil {
		t.Fatalf("failed to get api key plugin: %v", err)
	}
	apiKeyPlugin, ok := p.(*apikeyplugin.APIKeyPlugin)
	if !ok {
		t.Fatalf("expected api key plugin, got %T", p)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", key)
	resp := httptest.NewRecorder()
	apiKeyPlugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)
	if resp.Code != expectedStatus {
		t.Fatalf("expected api key runtime status %d, got %d: %s", expectedStatus, resp.Code, resp.Body.String())
	}
}

func assertAPIKeyRuntimeClient(t *testing.T, api *ManagementAPI, key, expectedGroup string, expectedScopes []string) {
	t.Helper()
	p, err := api.registry.Get("apikey")
	if err != nil {
		t.Fatalf("failed to get api key plugin: %v", err)
	}
	apiKeyPlugin, ok := p.(*apikeyplugin.APIKeyPlugin)
	if !ok {
		t.Fatalf("expected api key plugin, got %T", p)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", key)
	resp := httptest.NewRecorder()
	apiKeyPlugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotGroup, ok := authcontext.APIKeyGroup(r.Context())
		if !ok || gotGroup != expectedGroup {
			t.Fatalf("expected runtime group %q, got %q ok=%v", expectedGroup, gotGroup, ok)
		}
		gotScopes, _ := authcontext.APIKeyScopes(r.Context())
		if !reflect.DeepEqual(gotScopes, expectedScopes) {
			t.Fatalf("expected runtime scopes %+v, got %+v", expectedScopes, gotScopes)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected runtime request to pass, got %d: %s", resp.Code, resp.Body.String())
	}
}

func gatewayConfigCandidateTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []config.RouterConfig{{
					Path:    "/auth",
					Methods: []string{"GET"},
					Backends: []config.Backend{{
						URLPattern: "/auth",
					}},
				}},
			}},
		}},
	}
}

func TestGetGatewayLimitHitsReturnsAggregatedCounters(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	gw.RecordRouteLimitHit(route, "rate_limit", "header")
	gw.RecordRouteLimitHit(route, "concurrency_limit", "jwt_sub")
	gw.RecordRouteLimitHitWithWait(route, "concurrency_queued", "jwt_sub", 120*time.Millisecond)
	gw.RecordRouteLimitHit(route, "concurrency_queue_full", "jwt_sub")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-hits?window=5m", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitHits(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Total int `json:"total"`
		Types []struct {
			Type  string `json:"type"`
			Count int    `json:"count"`
		} `json:"types"`
		Routes []struct {
			RoutePath           string         `json:"route_path"`
			ByType              map[string]int `json:"by_type"`
			QueuedAdmissions    int            `json:"queued_admissions"`
			QueueFullRejections int            `json:"queue_full_rejections"`
			AverageQueueWaitMs  int64          `json:"average_queue_wait_ms"`
			MaxQueueWaitMs      int64          `json:"max_queue_wait_ms"`
		} `json:"routes"`
		RecentWindow struct {
			Total int `json:"total"`
		} `json:"recent_window"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Total != 4 || payload.RecentWindow.Total != 4 {
		t.Fatalf("expected total 2 in both lifetime and recent window, got %+v", payload)
	}
	if len(payload.Types) != 4 {
		t.Fatalf("expected four type summaries, got %+v", payload.Types)
	}
	if len(payload.Routes) != 1 || payload.Routes[0].RoutePath != "/ai/chat" {
		t.Fatalf("unexpected route summaries: %+v", payload.Routes)
	}
	if payload.Routes[0].ByType["rate_limit"] != 1 || payload.Routes[0].ByType["concurrency_limit"] != 1 || payload.Routes[0].ByType["concurrency_queued"] != 1 || payload.Routes[0].ByType["concurrency_queue_full"] != 1 {
		t.Fatalf("unexpected route type counters: %+v", payload.Routes[0].ByType)
	}
	if payload.Routes[0].QueuedAdmissions != 1 || payload.Routes[0].QueueFullRejections != 1 {
		t.Fatalf("unexpected queue counters: %+v", payload.Routes[0])
	}
	if payload.Routes[0].AverageQueueWaitMs < 100 || payload.Routes[0].MaxQueueWaitMs < payload.Routes[0].AverageQueueWaitMs {
		t.Fatalf("unexpected queue wait metrics: %+v", payload.Routes[0])
	}
}

func TestGetGatewayLimitBucketsReturnsRecentBucketPressure(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-90*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queued", "jwt_sub", "vip-a", 120*time.Millisecond, now.Add(-75*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "rate_limit", "header", "x-agent-session:tenant-b", 0, now.Add(-30*time.Second))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-buckets?window=5m&min_count=1", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitBuckets(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Window       string `json:"window"`
		MinCount     int    `json:"min_count"`
		TotalBuckets int    `json:"total_buckets"`
		TopBucketID  string `json:"top_bucket_id"`
		Entries      []struct {
			RoutePath           string `json:"route_path"`
			LimitType           string `json:"limit_type"`
			KeyType             string `json:"key_type"`
			BucketID            string `json:"bucket_id"`
			Count               int    `json:"count"`
			QueuedAdmissions    int    `json:"queued_admissions"`
			QueueFullRejections int    `json:"queue_full_rejections"`
			AverageQueueWaitMs  int64  `json:"average_queue_wait_ms"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Window != "5m" || payload.MinCount != 1 || payload.TotalBuckets != 3 {
		t.Fatalf("unexpected bucket summary header: %+v", payload)
	}
	if len(payload.Entries) != 3 || payload.TopBucketID == "" {
		t.Fatalf("expected three bucket entries with top bucket id, got %+v", payload)
	}
	if payload.Entries[0].BucketID == "" || payload.Entries[0].KeyType != "jwt_sub" || payload.Entries[0].Count != 2 || payload.Entries[0].QueueFullRejections != 2 {
		t.Fatalf("unexpected top bucket entry: %+v", payload.Entries[0])
	}
	if payload.Entries[1].LimitType != "concurrency_queued" || payload.Entries[1].QueuedAdmissions != 1 || payload.Entries[1].AverageQueueWaitMs < 100 {
		t.Fatalf("unexpected queued bucket entry: %+v", payload.Entries[1])
	}
}

func TestGetGatewayLimitClassesReturnsRecentClassPressure(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:  true,
					Window:   "5m",
					MinCount: 3,
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-90*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queued", "jwt_sub", "vip-a", 120*time.Millisecond, now.Add(-75*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "rate_limit", "api_key", "tenant-c", 0, now.Add(-30*time.Second))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-classes?window=5m&min_count=1", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClasses(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Window         string `json:"window"`
		MinCount       int    `json:"min_count"`
		TotalClasses   int    `json:"total_classes"`
		TopBucketClass string `json:"top_bucket_class"`
		Entries        []struct {
			RoutePath           string `json:"route_path"`
			LimitType           string `json:"limit_type"`
			KeyType             string `json:"key_type"`
			BucketClass         string `json:"bucket_class"`
			Count               int    `json:"count"`
			QueuedAdmissions    int    `json:"queued_admissions"`
			QueueFullRejections int    `json:"queue_full_rejections"`
			AverageQueueWaitMs  int64  `json:"average_queue_wait_ms"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Window != "5m" || payload.MinCount != 1 || payload.TotalClasses != 2 || payload.TopBucketClass != "vip-jwt" {
		t.Fatalf("unexpected class summary header: %+v", payload)
	}
	if len(payload.Entries) != 2 {
		t.Fatalf("expected two class entries, got %+v", payload.Entries)
	}
	if payload.Entries[0].BucketClass != "vip-jwt" || payload.Entries[0].Count != 2 || payload.Entries[0].QueueFullRejections != 2 {
		t.Fatalf("unexpected top class entry: %+v", payload.Entries[0])
	}
	if payload.Entries[1].LimitType != "concurrency_queued" || payload.Entries[1].QueuedAdmissions != 1 || payload.Entries[1].AverageQueueWaitMs < 100 {
		t.Fatalf("unexpected queued class entry: %+v", payload.Entries[1])
	}
}

func TestGetGatewayPolicyHitsReturnsAggregatedCounters(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
					{
						Path:    "/ai/tools",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	now := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-2*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-30*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "geoip_policy_audit", now.Add(-45*time.Second))
	gw.RecordPolicyHitForTest(routes[1], "tool_allowlist", now.Add(-2*time.Hour))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-hits?window=5m", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyHits(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Mode          string `json:"mode"`
		ServiceName   string `json:"service_name"`
		RoutePath     string `json:"route_path"`
		Reason        string `json:"reason"`
		MinCount      int    `json:"min_count"`
		Total         int    `json:"total"`
		EnforcedTotal int    `json:"enforced_total"`
		AuditTotal    int    `json:"audit_total"`
		Reasons       []struct {
			Reason      string    `json:"reason"`
			Count       int       `json:"count"`
			Audit       bool      `json:"audit"`
			FirstSeenAt time.Time `json:"first_seen_at"`
			LastSeenAt  time.Time `json:"last_seen_at"`
		} `json:"reasons"`
		Routes []struct {
			ServiceName   string         `json:"service_name"`
			RoutePath     string         `json:"route_path"`
			Total         int            `json:"total"`
			EnforcedTotal int            `json:"enforced_total"`
			AuditTotal    int            `json:"audit_total"`
			ByReason      map[string]int `json:"by_reason"`
			FirstSeenAt   time.Time      `json:"first_seen_at"`
			LastSeenAt    time.Time      `json:"last_seen_at"`
		} `json:"routes"`
		RecentWindow struct {
			Window        string `json:"window"`
			WindowSeconds int64  `json:"window_seconds"`
			Total         int    `json:"total"`
			EnforcedTotal int    `json:"enforced_total"`
			AuditTotal    int    `json:"audit_total"`
			TopReason     string `json:"top_reason"`
			TopRoutePath  string `json:"top_route_path"`
			Routes        []struct {
				RoutePath     string `json:"route_path"`
				Total         int    `json:"total"`
				EnforcedTotal int    `json:"enforced_total"`
				AuditTotal    int    `json:"audit_total"`
			} `json:"routes"`
		} `json:"recent_window"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Mode != "all" || payload.ServiceName != "" || payload.RoutePath != "" || payload.Reason != "" || payload.MinCount != 1 || payload.Total != 4 || payload.EnforcedTotal != 3 || payload.AuditTotal != 1 {
		t.Fatalf("expected total 4 with enforced/audit split, got %+v", payload)
	}
	if len(payload.Reasons) != 3 || payload.Reasons[0].Reason != "request_content_policy" || payload.Reasons[0].Count != 2 {
		t.Fatalf("unexpected reason payload: %+v", payload.Reasons)
	}
	foundAuditReason := false
	for _, reason := range payload.Reasons {
		if reason.Reason == "geoip_policy_audit" && reason.Count == 1 && reason.Audit {
			foundAuditReason = true
		}
	}
	if !foundAuditReason {
		t.Fatalf("expected audit reason marker, got %+v", payload.Reasons)
	}
	if len(payload.Routes) != 2 || payload.Routes[0].RoutePath != "/ai/chat" || payload.Routes[0].ByReason["request_content_policy"] != 2 || payload.Routes[0].EnforcedTotal != 2 || payload.Routes[0].AuditTotal != 1 {
		t.Fatalf("unexpected route payload: %+v", payload.Routes)
	}
	if payload.Routes[0].FirstSeenAt.IsZero() || payload.Routes[0].LastSeenAt.IsZero() || payload.Routes[0].LastSeenAt.Before(payload.Routes[0].FirstSeenAt) {
		t.Fatalf("unexpected route timestamp payload: %+v", payload.Routes[0])
	}
	if payload.RecentWindow.Window != "5m" || payload.RecentWindow.Total != 3 || payload.RecentWindow.EnforcedTotal != 2 || payload.RecentWindow.AuditTotal != 1 || payload.RecentWindow.TopReason != "request_content_policy" || payload.RecentWindow.TopRoutePath != "/ai/chat" {
		t.Fatalf("unexpected recent window payload: %+v", payload.RecentWindow)
	}

	minCountReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-hits?window=5m&min_count=2", nil)
	minCountResp := httptest.NewRecorder()
	api.getGatewayPolicyHits(minCountResp, minCountReq)
	if minCountResp.Code != http.StatusOK {
		t.Fatalf("expected min-count policy-hits 200, got %d: %s", minCountResp.Code, minCountResp.Body.String())
	}
	var minCountPayload struct {
		MinCount      int `json:"min_count"`
		Total         int `json:"total"`
		EnforcedTotal int `json:"enforced_total"`
		AuditTotal    int `json:"audit_total"`
		Reasons       []struct {
			Reason string `json:"reason"`
			Count  int    `json:"count"`
		} `json:"reasons"`
		Routes []struct {
			RoutePath string `json:"route_path"`
			Total     int    `json:"total"`
		} `json:"routes"`
		RecentWindow struct {
			Total         int `json:"total"`
			EnforcedTotal int `json:"enforced_total"`
			AuditTotal    int `json:"audit_total"`
			Reasons       []struct {
				Reason string `json:"reason"`
				Count  int    `json:"count"`
			} `json:"reasons"`
			Routes []struct {
				RoutePath string `json:"route_path"`
				Total     int    `json:"total"`
			} `json:"routes"`
		} `json:"recent_window"`
	}
	if err := json.Unmarshal(minCountResp.Body.Bytes(), &minCountPayload); err != nil {
		t.Fatalf("failed to decode min-count response: %v", err)
	}
	if minCountPayload.MinCount != 2 || minCountPayload.Total != 4 || minCountPayload.EnforcedTotal != 3 || minCountPayload.AuditTotal != 1 {
		t.Fatalf("unexpected min-count totals: %+v", minCountPayload)
	}
	if len(minCountPayload.Reasons) != 1 || minCountPayload.Reasons[0].Reason != "request_content_policy" || minCountPayload.Reasons[0].Count != 2 {
		t.Fatalf("unexpected min-count reasons: %+v", minCountPayload.Reasons)
	}
	if len(minCountPayload.Routes) != 1 || minCountPayload.Routes[0].RoutePath != "/ai/chat" || minCountPayload.Routes[0].Total != 3 {
		t.Fatalf("unexpected min-count routes: %+v", minCountPayload.Routes)
	}
	if minCountPayload.RecentWindow.Total != 3 || minCountPayload.RecentWindow.EnforcedTotal != 2 || minCountPayload.RecentWindow.AuditTotal != 1 {
		t.Fatalf("unexpected min-count recent totals: %+v", minCountPayload.RecentWindow)
	}
	if len(minCountPayload.RecentWindow.Reasons) != 1 || minCountPayload.RecentWindow.Reasons[0].Reason != "request_content_policy" || minCountPayload.RecentWindow.Reasons[0].Count != 2 {
		t.Fatalf("unexpected min-count recent reasons: %+v", minCountPayload.RecentWindow.Reasons)
	}
	if len(minCountPayload.RecentWindow.Routes) != 1 || minCountPayload.RecentWindow.Routes[0].RoutePath != "/ai/chat" || minCountPayload.RecentWindow.Routes[0].Total != 3 {
		t.Fatalf("unexpected min-count recent routes: %+v", minCountPayload.RecentWindow.Routes)
	}

	auditReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-hits?window=5m&mode=audit", nil)
	auditResp := httptest.NewRecorder()
	api.getGatewayPolicyHits(auditResp, auditReq)
	if auditResp.Code != http.StatusOK {
		t.Fatalf("expected audit mode 200, got %d: %s", auditResp.Code, auditResp.Body.String())
	}
	var auditPayload struct {
		Mode          string `json:"mode"`
		Total         int    `json:"total"`
		EnforcedTotal int    `json:"enforced_total"`
		AuditTotal    int    `json:"audit_total"`
		Reasons       []struct {
			Reason string `json:"reason"`
			Count  int    `json:"count"`
			Audit  bool   `json:"audit"`
		} `json:"reasons"`
		RecentWindow struct {
			Total         int `json:"total"`
			EnforcedTotal int `json:"enforced_total"`
			AuditTotal    int `json:"audit_total"`
		} `json:"recent_window"`
	}
	if err := json.Unmarshal(auditResp.Body.Bytes(), &auditPayload); err != nil {
		t.Fatalf("failed to decode audit response: %v", err)
	}
	if auditPayload.Mode != "audit" || auditPayload.Total != 1 || auditPayload.EnforcedTotal != 0 || auditPayload.AuditTotal != 1 {
		t.Fatalf("unexpected audit policy hit payload: %+v", auditPayload)
	}
	if len(auditPayload.Reasons) != 1 || auditPayload.Reasons[0].Reason != "geoip_policy_audit" || !auditPayload.Reasons[0].Audit {
		t.Fatalf("unexpected audit policy hit reasons: %+v", auditPayload.Reasons)
	}
	if auditPayload.RecentWindow.Total != 1 || auditPayload.RecentWindow.EnforcedTotal != 0 || auditPayload.RecentWindow.AuditTotal != 1 {
		t.Fatalf("unexpected audit recent window payload: %+v", auditPayload.RecentWindow)
	}

	filteredReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-hits?window=5m&service_name=agent&route_path=/ai/chat&reason=geoip_policy_audit", nil)
	filteredResp := httptest.NewRecorder()
	api.getGatewayPolicyHits(filteredResp, filteredReq)
	if filteredResp.Code != http.StatusOK {
		t.Fatalf("expected filtered policy-hits 200, got %d: %s", filteredResp.Code, filteredResp.Body.String())
	}
	var filteredPayload struct {
		Mode          string `json:"mode"`
		ServiceName   string `json:"service_name"`
		RoutePath     string `json:"route_path"`
		Reason        string `json:"reason"`
		Total         int    `json:"total"`
		EnforcedTotal int    `json:"enforced_total"`
		AuditTotal    int    `json:"audit_total"`
		Routes        []struct {
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
		} `json:"routes"`
		RecentWindow struct {
			Total         int `json:"total"`
			EnforcedTotal int `json:"enforced_total"`
			AuditTotal    int `json:"audit_total"`
		} `json:"recent_window"`
	}
	if err := json.Unmarshal(filteredResp.Body.Bytes(), &filteredPayload); err != nil {
		t.Fatalf("failed to decode filtered response: %v", err)
	}
	if filteredPayload.Mode != "all" || filteredPayload.ServiceName != "agent" || filteredPayload.RoutePath != "/ai/chat" || filteredPayload.Reason != "geoip_policy_audit" {
		t.Fatalf("unexpected filtered policy hit selectors: %+v", filteredPayload)
	}
	if filteredPayload.Total != 1 || filteredPayload.EnforcedTotal != 0 || filteredPayload.AuditTotal != 1 || len(filteredPayload.Routes) != 1 {
		t.Fatalf("unexpected filtered policy hit payload: %+v", filteredPayload)
	}
	if filteredPayload.RecentWindow.Total != 1 || filteredPayload.RecentWindow.EnforcedTotal != 0 || filteredPayload.RecentWindow.AuditTotal != 1 {
		t.Fatalf("unexpected filtered recent window payload: %+v", filteredPayload.RecentWindow)
	}

	invalidReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-hits?mode=maybe", nil)
	invalidResp := httptest.NewRecorder()
	api.getGatewayPolicyHits(invalidResp, invalidReq)
	if invalidResp.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid mode 400, got %d: %s", invalidResp.Code, invalidResp.Body.String())
	}
}

func TestGetGatewayLimitClassAlertsReturnsRecentClassSpikes(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
		},
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-90*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, now.Add(-75*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queued", "jwt_sub", "vip-a", 140*time.Millisecond, now.Add(-45*time.Second))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-alerts?window=5m&min_count=2", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Window         string         `json:"window"`
		MinCount       int            `json:"min_count"`
		TotalAlerts    int            `json:"total_alerts"`
		TopBucketClass string         `json:"top_bucket_class"`
		BySeverity     map[string]int `json:"by_severity"`
		Alerts         []struct {
			Severity            string `json:"severity"`
			RoutePath           string `json:"route_path"`
			LimitType           string `json:"limit_type"`
			KeyType             string `json:"key_type"`
			BucketClass         string `json:"bucket_class"`
			Count               int    `json:"count"`
			QueueFullRejections int    `json:"queue_full_rejections"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Window != "5m" || payload.MinCount != 2 || payload.TotalAlerts != 1 || payload.TopBucketClass != "vip-jwt" {
		t.Fatalf("unexpected class alert header: %+v", payload)
	}
	if payload.BySeverity["elevated"] != 1 {
		t.Fatalf("expected one elevated class alert, got %+v", payload.BySeverity)
	}
	if len(payload.Alerts) != 1 {
		t.Fatalf("expected one class alert, got %+v", payload.Alerts)
	}
	if payload.Alerts[0].BucketClass != "vip-jwt" || payload.Alerts[0].LimitType != "concurrency_queue_full" || payload.Alerts[0].Count != 3 || payload.Alerts[0].QueueFullRejections != 3 {
		t.Fatalf("unexpected class alert entry: %+v", payload.Alerts[0])
	}
}

func TestGetGatewayPolicyAlertsReturnsRecentSpikeAlerts(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
					{
						Path:    "/ai/tools",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	now := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-4*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-3*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-2*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-1*time.Minute))
	gw.RecordPolicyHitForTest(routes[1], "tool_allowlist", now.Add(-30*time.Second))
	gw.RecordPolicyHitForTest(routes[1], "geoip_policy_audit", now.Add(-4*time.Minute))
	gw.RecordPolicyHitForTest(routes[1], "geoip_policy_audit", now.Add(-3*time.Minute))
	gw.RecordPolicyHitForTest(routes[1], "geoip_policy_audit", now.Add(-2*time.Minute))
	gw.RecordPolicyHitForTest(routes[1], "geoip_policy_audit", now.Add(-1*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-alerts?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Window      string         `json:"window"`
		MinCount    int            `json:"min_count"`
		TotalAlerts int            `json:"total_alerts"`
		BySeverity  map[string]int `json:"by_severity"`
		Alerts      []struct {
			Severity  string `json:"severity"`
			RoutePath string `json:"route_path"`
			Reason    string `json:"reason"`
			Count     int    `json:"count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Window != "5m" || payload.MinCount != 3 || payload.TotalAlerts != 1 {
		t.Fatalf("unexpected alert summary: %+v", payload)
	}
	if payload.BySeverity["warning"] != 1 || len(payload.Alerts) != 1 {
		t.Fatalf("unexpected alert severity payload: %+v", payload)
	}
	if payload.Alerts[0].RoutePath != "/ai/chat" || payload.Alerts[0].Reason != "request_content_policy" || payload.Alerts[0].Count != 4 {
		t.Fatalf("unexpected alert entry: %+v", payload.Alerts[0])
	}

	includeReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-alerts?window=5m&min_count=3&include_audit=true", nil)
	includeResp := httptest.NewRecorder()
	api.getGatewayPolicyAlerts(includeResp, includeReq)

	if includeResp.Code != http.StatusOK {
		t.Fatalf("expected 200 with audit alerts included, got %d: %s", includeResp.Code, includeResp.Body.String())
	}
	var includePayload struct {
		TotalAlerts int `json:"total_alerts"`
		Alerts      []struct {
			RoutePath string `json:"route_path"`
			Reason    string `json:"reason"`
			Count     int    `json:"count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(includeResp.Body.Bytes(), &includePayload); err != nil {
		t.Fatalf("failed to decode include-audit response: %v", err)
	}
	if includePayload.TotalAlerts != 2 || len(includePayload.Alerts) != 2 {
		t.Fatalf("expected enforced and audit alerts when include_audit=true, got %+v", includePayload)
	}
	foundAudit := false
	for _, alert := range includePayload.Alerts {
		if alert.RoutePath == "/ai/tools" && alert.Reason == "geoip_policy_audit" && alert.Count == 4 {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("expected included geoip audit alert, got %+v", includePayload.Alerts)
	}
}

func TestGetGatewayLimitAlertsReturnsRecentLimiterAlerts(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"

	now := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queued", "jwt_sub", 150*time.Millisecond, now.Add(-90*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-alerts?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Window      string         `json:"window"`
		MinCount    int            `json:"min_count"`
		TotalAlerts int            `json:"total_alerts"`
		BySeverity  map[string]int `json:"by_severity"`
		Alerts      []struct {
			Severity            string `json:"severity"`
			RoutePath           string `json:"route_path"`
			LimitType           string `json:"limit_type"`
			Count               int    `json:"count"`
			QueueFullRejections int    `json:"queue_full_rejections"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Window != "5m" || payload.MinCount != 3 || payload.TotalAlerts != 1 {
		t.Fatalf("unexpected alert summary: %+v", payload)
	}
	if payload.BySeverity["elevated"] != 1 || len(payload.Alerts) != 1 {
		t.Fatalf("unexpected alert severity payload: %+v", payload)
	}
	if payload.Alerts[0].RoutePath != "/ai/chat" || payload.Alerts[0].LimitType != "concurrency_queue_full" || payload.Alerts[0].Count != 3 || payload.Alerts[0].QueueFullRejections != 3 {
		t.Fatalf("unexpected alert entry: %+v", payload.Alerts[0])
	}
}

func TestGetGatewayLimitAlertsAppliesTypeSpecificSeverityThresholds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				LimitAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled: true,
					LimitTypePolicies: map[string]config.LimitAlertTypePolicy{
						"concurrency_queue_full": {
							WarningCount:  2,
							ElevatedCount: 3,
							CriticalCount: 4,
						},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-1*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-alerts?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalAlerts int `json:"total_alerts"`
		Alerts      []struct {
			Severity  string `json:"severity"`
			LimitType string `json:"limit_type"`
			Count     int    `json:"count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalAlerts != 1 || len(payload.Alerts) != 1 {
		t.Fatalf("expected one limit alert, got %+v", payload)
	}
	if payload.Alerts[0].LimitType != "concurrency_queue_full" || payload.Alerts[0].Count != 4 || payload.Alerts[0].Severity != "critical" {
		t.Fatalf("expected critical queue-full alert after type policy override, got %+v", payload.Alerts[0])
	}
}

func TestGetGatewayLimitAlertsAppliesRouteSpecificPolicyOverrides(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						ConcurrencyLimitPolicy: &config.ConcurrencyLimitPolicyConfig{
							MaxInFlight: 4,
							KeyBy:       "global",
						},
						LimitAlertPolicy: &config.RouteLimitAlertPolicyConfig{
							MinCount: 2,
							LimitTypePolicies: map[string]config.LimitAlertTypePolicy{
								"concurrency_queue_full": {
									WarningCount:  2,
									ElevatedCount: 3,
									CriticalCount: 3,
								},
							},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-1*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-alerts?window=5m&min_count=5", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalAlerts int `json:"total_alerts"`
		Alerts      []struct {
			Severity  string `json:"severity"`
			LimitType string `json:"limit_type"`
			Count     int    `json:"count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalAlerts != 1 || len(payload.Alerts) != 1 {
		t.Fatalf("expected one route-scoped limit alert, got %+v", payload)
	}
	if payload.Alerts[0].LimitType != "concurrency_queue_full" || payload.Alerts[0].Count != 3 || payload.Alerts[0].Severity != "critical" {
		t.Fatalf("expected critical queue-full alert from route policy override, got %+v", payload.Alerts[0])
	}
}

func TestGetGatewayLimitAlertsAppliesBucketSpecificPolicyOverrides(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						ConcurrencyLimitPolicy: &config.ConcurrencyLimitPolicyConfig{
							MaxInFlight: 4,
							KeyBy:       "jwt_sub",
						},
						LimitAlertPolicy: &config.RouteLimitAlertPolicyConfig{
							GroupBy:  "bucket",
							MinCount: 5,
							BucketPolicies: []config.LimitAlertBucketPolicyConfig{{
								BucketClass: "vip-jwt",
								MinCount:    2,
								MinSeverity: "critical",
								LimitTypePolicies: map[string]config.LimitAlertTypePolicy{
									"concurrency_queue_full": {
										WarningCount:  2,
										ElevatedCount: 2,
										CriticalCount: 2,
									},
								},
							}},
						},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-tenant-1", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-tenant-1", 0, now.Add(-1*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-alerts?window=5m&min_count=5", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalAlerts int `json:"total_alerts"`
		Alerts      []struct {
			Severity    string `json:"severity"`
			KeyType     string `json:"key_type"`
			BucketID    string `json:"bucket_id"`
			BucketClass string `json:"bucket_class"`
			Count       int    `json:"count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalAlerts != 1 || len(payload.Alerts) != 1 {
		t.Fatalf("expected one bucket-scoped alert, got %+v", payload)
	}
	if payload.Alerts[0].Severity != "critical" || payload.Alerts[0].Count != 2 || payload.Alerts[0].KeyType != "jwt_sub" || strings.TrimSpace(payload.Alerts[0].BucketID) == "" || payload.Alerts[0].BucketClass != "vip-jwt" {
		t.Fatalf("expected critical vip bucket alert, got %+v", payload.Alerts[0])
	}
}

func TestNotifyGatewayPolicyAlertsEmitsDigestAndAlertEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.policy_alert_digest", "gateway.policy_alert"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	now := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-4*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-3*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-2*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayPolicyAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected 2 notification events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "gateway.policy_alert_digest") || !strings.Contains(strings.Join(receivedEvents, ","), "gateway.policy_alert") {
		t.Fatalf("expected gateway.policy_alert_digest and gateway.policy_alert events, got %v", receivedEvents)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 persisted delivery records, got %d", len(deliveries))
	}
}

func TestGetGatewayPolicyIncidentsReturnsOpenIncidents(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC().Add(-20 * time.Minute)

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayPolicyAlertIncidentState([]gatewaypkg.PolicyAlert{
		{
			Severity:    "critical",
			ServiceName: "agent",
			RoutePath:   "/ai/chat",
			Reason:      "request_content_policy",
			Count:       12,
		},
		{
			Severity:    "warning",
			ServiceName: "edge",
			RoutePath:   "/geo",
			Reason:      "geoip_policy_audit",
			Count:       3,
		},
	}, base)

	assignedCritical := false
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.policyAlertIncidentState {
		if state.ServiceName == "agent" && state.RoutePath == "/ai/chat" && state.Reason == "request_content_policy" {
			state.AssignedAt = base
			state.AssignedTo = "platform-guardrails"
			state.AssignedBy = "ops-lead"
			state.AssignmentNote = "triage owner"
			api.policyAlertIncidentState[key] = state
			assignedCritical = true
		}
	}
	api.queueDigestNotifyMu.Unlock()
	if !assignedCritical {
		t.Fatalf("expected critical policy incident to be assigned for filter test")
	}

	type incidentListPayload struct {
		TotalIncidents               int                    `json:"total_incidents"`
		AttentionAfter               string                 `json:"attention_after"`
		AttentionAfterSeconds        int                    `json:"attention_after_seconds"`
		AttentionOnly                bool                   `json:"attention_only"`
		AttentionCount               int                    `json:"attention_count"`
		UnassignedAttentionCount     int                    `json:"unassigned_attention_count"`
		UnacknowledgedAttentionCount int                    `json:"unacknowledged_attention_count"`
		CriticalAttentionCount       int                    `json:"critical_attention_count"`
		AttentionByAssignee          map[string]int         `json:"attention_by_assignee"`
		AttentionByReason            map[string]int         `json:"attention_by_reason"`
		OldestAttentionIncident      map[string]interface{} `json:"oldest_attention_incident"`
		AssignedCount                int                    `json:"assigned_count"`
		UnassignedCount              int                    `json:"unassigned_count"`
		ByAssignee                   map[string]int         `json:"by_assignee"`
		Incidents                    []struct {
			IncidentID         string   `json:"incident_id"`
			Severity           string   `json:"severity"`
			ServiceName        string   `json:"service_name"`
			RoutePath          string   `json:"route_path"`
			Reason             string   `json:"reason"`
			Audit              bool     `json:"audit"`
			Count              int      `json:"count"`
			Assigned           bool     `json:"assigned"`
			AssignedTo         string   `json:"assigned_to"`
			NeedsAttention     bool     `json:"needs_attention"`
			AttentionReasons   []string `json:"attention_reasons"`
			Acknowledged       bool     `json:"acknowledged"`
			Snoozed            bool     `json:"snoozed"`
			IncidentAgeSeconds float64  `json:"incident_age_seconds"`
		} `json:"incidents"`
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents?severity=critical&reason=request_content_policy&audit=false", nil)
	resp := httptest.NewRecorder()
	api.getGatewayPolicyIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload incidentListPayload
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected one filtered policy incident, got %+v", payload)
	}
	if payload.AssignedCount != 1 || payload.UnassignedCount != 0 || payload.ByAssignee["platform-guardrails"] != 1 {
		t.Fatalf("unexpected ownership summary for filtered incident list: %+v", payload)
	}
	if payload.AttentionAfter != "15m" || payload.AttentionAfterSeconds != 900 || payload.AttentionOnly || payload.AttentionCount != 1 || payload.CriticalAttentionCount != 1 || payload.UnacknowledgedAttentionCount != 1 || payload.AttentionByAssignee["platform-guardrails"] != 1 || payload.AttentionByReason["critical_unacknowledged"] != 1 || payload.AttentionByReason["unacknowledged_stale"] != 1 {
		t.Fatalf("unexpected attention summary for filtered incident list: %+v", payload)
	}
	incident := payload.Incidents[0]
	if strings.TrimSpace(incident.IncidentID) == "" || incident.Severity != "critical" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.Reason != "request_content_policy" || incident.Audit || incident.Count != 12 || !incident.Assigned || incident.AssignedTo != "platform-guardrails" || !incident.NeedsAttention || !strings.Contains(strings.Join(incident.AttentionReasons, ","), "critical_unacknowledged") || incident.Acknowledged || incident.Snoozed || incident.IncidentAgeSeconds < 0 {
		t.Fatalf("unexpected policy incident payload: %+v", incident)
	}

	assignedReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents?assigned_to=platform-guardrails", nil)
	assignedResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidents(assignedResp, assignedReq)
	if assignedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for assigned filter, got %d: %s", assignedResp.Code, assignedResp.Body.String())
	}
	var assignedPayload incidentListPayload
	if err := json.Unmarshal(assignedResp.Body.Bytes(), &assignedPayload); err != nil {
		t.Fatalf("failed to decode assigned filter response: %v", err)
	}
	if assignedPayload.TotalIncidents != 1 || len(assignedPayload.Incidents) != 1 || assignedPayload.Incidents[0].RoutePath != "/ai/chat" || assignedPayload.AssignedCount != 1 || assignedPayload.UnassignedCount != 0 {
		t.Fatalf("unexpected assigned policy incident filter response: %+v", assignedPayload)
	}

	unassignedReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents?unassigned=true", nil)
	unassignedResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidents(unassignedResp, unassignedReq)
	if unassignedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for unassigned filter, got %d: %s", unassignedResp.Code, unassignedResp.Body.String())
	}
	var unassignedPayload incidentListPayload
	if err := json.Unmarshal(unassignedResp.Body.Bytes(), &unassignedPayload); err != nil {
		t.Fatalf("failed to decode unassigned filter response: %v", err)
	}
	if unassignedPayload.TotalIncidents != 1 || len(unassignedPayload.Incidents) != 1 || unassignedPayload.Incidents[0].RoutePath != "/geo" || unassignedPayload.AssignedCount != 0 || unassignedPayload.UnassignedCount != 1 {
		t.Fatalf("unexpected unassigned policy incident filter response: %+v", unassignedPayload)
	}

	attentionReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents?attention_only=true&attention_after=15m", nil)
	attentionResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidents(attentionResp, attentionReq)
	if attentionResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for attention filter, got %d: %s", attentionResp.Code, attentionResp.Body.String())
	}
	var attentionPayload incidentListPayload
	if err := json.Unmarshal(attentionResp.Body.Bytes(), &attentionPayload); err != nil {
		t.Fatalf("failed to decode attention filter response: %v", err)
	}
	if !attentionPayload.AttentionOnly || attentionPayload.TotalIncidents != 2 || len(attentionPayload.Incidents) != 2 || attentionPayload.AttentionCount != 2 || attentionPayload.UnassignedAttentionCount != 1 || attentionPayload.UnacknowledgedAttentionCount != 2 || attentionPayload.AttentionByAssignee["platform-guardrails"] != 1 || attentionPayload.AttentionByAssignee["unassigned"] != 1 || attentionPayload.AttentionByReason["unassigned_stale"] != 1 || attentionPayload.AttentionByReason["unacknowledged_stale"] != 2 {
		t.Fatalf("unexpected attention-only policy incident response: %+v", attentionPayload)
	}
	if strings.TrimSpace(fmt.Sprint(attentionPayload.OldestAttentionIncident["incident_id"])) == "" {
		t.Fatalf("expected oldest attention incident metadata, got %+v", attentionPayload.OldestAttentionIncident)
	}
}

func TestNotifyGatewayPolicyIncidentAttentionEmitsDigestAndIncidentEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event          string
		IncidentID     string
		AttentionCount int
		Reasons        []string
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:          strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID:     strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			AttentionCount: intValue(data["attention_count"]),
			Reasons:        stringSliceValue(data["attention_reasons"]),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.policy_incident_attention_digest",
					"gateway.policy_incident_attention",
				},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC().Add(-20 * time.Minute)

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayPolicyAlertIncidentState([]gatewaypkg.PolicyAlert{
		{
			Severity:    "critical",
			ServiceName: "agent",
			RoutePath:   "/ai/chat",
			Reason:      "request_content_policy",
			Count:       12,
		},
		{
			Severity:    "warning",
			ServiceName: "edge",
			RoutePath:   "/geo",
			Reason:      "geoip_policy_audit",
			Count:       3,
		},
	}, base)

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.policyAlertIncidentState {
		if state.ServiceName == "agent" {
			state.AssignedTo = "platform-guardrails"
			state.AssignedBy = "ops-lead"
			state.AssignedAt = base
			api.policyAlertIncidentState[key] = state
		}
	}
	api.queueDigestNotifyMu.Unlock()

	dryRunReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&dry_run=true", nil)
	dryRunResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(dryRunResp, dryRunReq)
	if dryRunResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run attention notify, got %d: %s", dryRunResp.Code, dryRunResp.Body.String())
	}
	var dryRunPayload struct {
		DryRun                  bool   `json:"dry_run"`
		AttentionNotified       bool   `json:"attention_notified"`
		AttentionWouldNotify    bool   `json:"attention_would_notify"`
		AttentionChecksum       string `json:"attention_checksum"`
		AttentionCount          int    `json:"attention_count"`
		DigestDeliveries        int    `json:"digest_deliveries"`
		IncidentDeliveries      int    `json:"incident_deliveries"`
		WouldDigestEventCount   int    `json:"would_digest_event_count"`
		WouldIncidentEventCount int    `json:"would_incident_event_count"`
		NotifiedIncidentCount   int    `json:"notified_incident_count"`
	}
	if err := json.Unmarshal(dryRunResp.Body.Bytes(), &dryRunPayload); err != nil {
		t.Fatalf("failed to decode dry-run attention response: %v", err)
	}
	if !dryRunPayload.DryRun || dryRunPayload.AttentionNotified || !dryRunPayload.AttentionWouldNotify || dryRunPayload.AttentionChecksum == "" || dryRunPayload.AttentionCount != 2 || dryRunPayload.DigestDeliveries != 0 || dryRunPayload.IncidentDeliveries != 0 || dryRunPayload.WouldDigestEventCount != 1 || dryRunPayload.WouldIncidentEventCount != 2 || dryRunPayload.NotifiedIncidentCount != 2 {
		t.Fatalf("unexpected dry-run policy incident attention response: %+v", dryRunPayload)
	}
	if len(received) != 0 {
		t.Fatalf("expected dry-run attention notification to send no webhooks, got %+v", received)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		AttentionNotified        bool                   `json:"attention_notified"`
		AttentionWouldNotify     bool                   `json:"attention_would_notify"`
		AttentionChecksum        string                 `json:"attention_checksum"`
		OnlyOnChange             bool                   `json:"only_on_change"`
		Force                    bool                   `json:"force"`
		Suppressed               bool                   `json:"suppressed"`
		SuppressedReason         string                 `json:"suppressed_reason"`
		AttentionCount           int                    `json:"attention_count"`
		UnassignedAttentionCount int                    `json:"unassigned_attention_count"`
		CriticalAttentionCount   int                    `json:"critical_attention_count"`
		AttentionByAssignee      map[string]int         `json:"attention_by_assignee"`
		AttentionByReason        map[string]int         `json:"attention_by_reason"`
		DigestDeliveries         int                    `json:"digest_deliveries"`
		IncidentDeliveries       int                    `json:"incident_deliveries"`
		MaxIncidents             int                    `json:"max_incidents"`
		NotifiedIncidentCount    int                    `json:"notified_incident_count"`
		SkippedIncidentCount     int                    `json:"skipped_incident_count"`
		IncidentEventsTruncated  bool                   `json:"incident_events_truncated"`
		OldestAttentionIncident  map[string]interface{} `json:"oldest_attention_incident"`
		Incidents                []struct {
			IncidentID       string   `json:"incident_id"`
			NeedsAttention   bool     `json:"needs_attention"`
			AttentionReasons []string `json:"attention_reasons"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.AttentionNotified || !payload.AttentionWouldNotify || payload.AttentionCount != 2 || len(payload.Incidents) != 2 || payload.DigestDeliveries != 1 || payload.IncidentDeliveries != 2 {
		t.Fatalf("unexpected policy incident attention notify response: %+v", payload)
	}
	if payload.MaxIncidents != 0 || payload.NotifiedIncidentCount != 2 || payload.SkippedIncidentCount != 0 || payload.IncidentEventsTruncated {
		t.Fatalf("unexpected uncapped policy incident event metadata: %+v", payload)
	}
	if payload.Force || payload.Suppressed || payload.SuppressedReason != "" || payload.AttentionChecksum == "" {
		t.Fatalf("expected first attention notification to be sent with checksum, got %+v", payload)
	}
	if payload.UnassignedAttentionCount != 1 || payload.CriticalAttentionCount != 1 || payload.AttentionByAssignee["platform-guardrails"] != 1 || payload.AttentionByAssignee["unassigned"] != 1 || payload.AttentionByReason["unassigned_stale"] != 1 || payload.AttentionByReason["unacknowledged_stale"] != 2 {
		t.Fatalf("unexpected policy incident attention summary: %+v", payload)
	}
	if strings.TrimSpace(fmt.Sprint(payload.OldestAttentionIncident["incident_id"])) == "" {
		t.Fatalf("expected oldest attention incident metadata, got %+v", payload.OldestAttentionIncident)
	}
	for _, incident := range payload.Incidents {
		if strings.TrimSpace(incident.IncidentID) == "" || !incident.NeedsAttention || len(incident.AttentionReasons) == 0 {
			t.Fatalf("unexpected attention incident payload: %+v", incident)
		}
	}

	eventCounts := map[string]int{}
	for _, record := range received {
		eventCounts[record.Event]++
	}
	if eventCounts["gateway.policy_incident_attention_digest"] != 1 || eventCounts["gateway.policy_incident_attention"] != 2 {
		t.Fatalf("unexpected policy incident attention webhook events: %+v", received)
	}
	if received[0].AttentionCount != 2 {
		t.Fatalf("expected digest webhook to include attention count 2, got %+v", received[0])
	}

	received = received[:0]
	unchangedReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&only_on_change=true", nil)
	unchangedResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(unchangedResp, unchangedReq)
	if unchangedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for unchanged attention notify, got %d: %s", unchangedResp.Code, unchangedResp.Body.String())
	}
	var unchangedPayload struct {
		AttentionNotified  bool   `json:"attention_notified"`
		AttentionChecksum  string `json:"attention_checksum"`
		OnlyOnChange       bool   `json:"only_on_change"`
		Suppressed         bool   `json:"suppressed"`
		SuppressedReason   string `json:"suppressed_reason"`
		AttentionCount     int    `json:"attention_count"`
		DigestDeliveries   int    `json:"digest_deliveries"`
		IncidentDeliveries int    `json:"incident_deliveries"`
	}
	if err := json.Unmarshal(unchangedResp.Body.Bytes(), &unchangedPayload); err != nil {
		t.Fatalf("failed to decode unchanged attention response: %v", err)
	}
	if unchangedPayload.AttentionNotified || !unchangedPayload.OnlyOnChange || !unchangedPayload.Suppressed || unchangedPayload.SuppressedReason != "unchanged" || unchangedPayload.AttentionChecksum != payload.AttentionChecksum || unchangedPayload.AttentionCount != 2 || unchangedPayload.DigestDeliveries != 0 || unchangedPayload.IncidentDeliveries != 0 {
		t.Fatalf("expected unchanged attention notification to be suppressed, got %+v", unchangedPayload)
	}
	if len(received) != 0 {
		t.Fatalf("expected unchanged attention notification to send no webhooks, got %+v", received)
	}

	minIntervalReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&min_interval=1h", nil)
	minIntervalResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(minIntervalResp, minIntervalReq)
	if minIntervalResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for min-interval attention notify, got %d: %s", minIntervalResp.Code, minIntervalResp.Body.String())
	}
	var minIntervalPayload struct {
		AttentionNotified  bool   `json:"attention_notified"`
		Suppressed         bool   `json:"suppressed"`
		SuppressedReason   string `json:"suppressed_reason"`
		MinInterval        string `json:"min_interval"`
		MinIntervalSeconds int    `json:"min_interval_seconds"`
	}
	if err := json.Unmarshal(minIntervalResp.Body.Bytes(), &minIntervalPayload); err != nil {
		t.Fatalf("failed to decode min-interval attention response: %v", err)
	}
	if minIntervalPayload.AttentionNotified || !minIntervalPayload.Suppressed || minIntervalPayload.SuppressedReason != "min_interval" || minIntervalPayload.MinInterval != "1h" || minIntervalPayload.MinIntervalSeconds != 3600 {
		t.Fatalf("expected min-interval attention notification to be suppressed, got %+v", minIntervalPayload)
	}

	forceReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&min_interval=1h&force=true", nil)
	forceResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(forceResp, forceReq)
	if forceResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for forced attention notify, got %d: %s", forceResp.Code, forceResp.Body.String())
	}
	var forcePayload struct {
		AttentionNotified  bool   `json:"attention_notified"`
		Force              bool   `json:"force"`
		Suppressed         bool   `json:"suppressed"`
		SuppressedReason   string `json:"suppressed_reason"`
		DigestDeliveries   int    `json:"digest_deliveries"`
		IncidentDeliveries int    `json:"incident_deliveries"`
	}
	if err := json.Unmarshal(forceResp.Body.Bytes(), &forcePayload); err != nil {
		t.Fatalf("failed to decode forced attention response: %v", err)
	}
	if !forcePayload.AttentionNotified || !forcePayload.Force || forcePayload.Suppressed || forcePayload.SuppressedReason != "" || forcePayload.DigestDeliveries != 1 || forcePayload.IncidentDeliveries != 2 {
		t.Fatalf("expected forced attention notification to bypass suppression, got %+v", forcePayload)
	}
	eventCounts = map[string]int{}
	for _, record := range received {
		eventCounts[record.Event]++
	}
	if eventCounts["gateway.policy_incident_attention_digest"] != 1 || eventCounts["gateway.policy_incident_attention"] != 2 {
		t.Fatalf("unexpected forced attention webhook events: %+v", received)
	}

	received = received[:0]
	cappedReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&max_incidents=1&force=true", nil)
	cappedResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(cappedResp, cappedReq)
	if cappedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for capped attention notify, got %d: %s", cappedResp.Code, cappedResp.Body.String())
	}
	var cappedPayload struct {
		AttentionNotified       bool `json:"attention_notified"`
		AttentionCount          int  `json:"attention_count"`
		DigestDeliveries        int  `json:"digest_deliveries"`
		IncidentDeliveries      int  `json:"incident_deliveries"`
		MaxIncidents            int  `json:"max_incidents"`
		NotifiedIncidentCount   int  `json:"notified_incident_count"`
		SkippedIncidentCount    int  `json:"skipped_incident_count"`
		IncidentEventsTruncated bool `json:"incident_events_truncated"`
		Incidents               []struct {
			IncidentID string `json:"incident_id"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(cappedResp.Body.Bytes(), &cappedPayload); err != nil {
		t.Fatalf("failed to decode capped attention response: %v", err)
	}
	if !cappedPayload.AttentionNotified || cappedPayload.AttentionCount != 2 || len(cappedPayload.Incidents) != 2 || cappedPayload.DigestDeliveries != 1 || cappedPayload.IncidentDeliveries != 1 || cappedPayload.MaxIncidents != 1 || cappedPayload.NotifiedIncidentCount != 1 || cappedPayload.SkippedIncidentCount != 1 || !cappedPayload.IncidentEventsTruncated {
		t.Fatalf("expected capped attention notification to limit detailed incident events, got %+v", cappedPayload)
	}
	eventCounts = map[string]int{}
	for _, record := range received {
		eventCounts[record.Event]++
	}
	if eventCounts["gateway.policy_incident_attention_digest"] != 1 || eventCounts["gateway.policy_incident_attention"] != 1 {
		t.Fatalf("unexpected capped attention webhook events: %+v", received)
	}
}

func TestNotifyGatewayPolicyIncidentAttentionLoadsPersistedDedupeState(t *testing.T) {
	type webhookRecord struct {
		Event          string
		AttentionCount int
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:          strings.TrimSpace(fmt.Sprint(payload["event"])),
			AttentionCount: intValue(data["attention_count"]),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.policy_incident_attention_digest",
					"gateway.policy_incident_attention",
				},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}

	store := FileAdminStore{BaseDir: t.TempDir()}
	base := time.Now().UTC().Add(-20 * time.Minute)
	alerts := []gatewaypkg.PolicyAlert{{
		Severity:    "critical",
		ServiceName: "agent",
		RoutePath:   "/ai/chat",
		Reason:      "request_content_policy",
		Count:       12,
	}}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))
	api.updateGatewayPolicyAlertIncidentState(alerts, base)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&only_on_change=true", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		AttentionNotified       bool   `json:"attention_notified"`
		AttentionStatePersisted bool   `json:"attention_state_persisted"`
		AttentionChecksum       string `json:"attention_checksum"`
		DigestDeliveries        int    `json:"digest_deliveries"`
		IncidentDeliveries      int    `json:"incident_deliveries"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode attention response: %v", err)
	}
	if !payload.AttentionNotified || !payload.AttentionStatePersisted || payload.AttentionChecksum == "" || payload.DigestDeliveries != 1 || payload.IncidentDeliveries != 1 {
		t.Fatalf("expected first attention notification to send and persist state, got %+v", payload)
	}
	records, err := store.ListJSONRecords(AdminCollectionNotificationState)
	if err != nil {
		t.Fatalf("failed to list notification state records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one persisted notification state record, got %d", len(records))
	}
	if len(received) != 2 {
		t.Fatalf("expected first notification to send digest and incident webhooks, got %+v", received)
	}

	received = received[:0]
	restartedAPI := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))
	restartedAPI.updateGatewayPolicyAlertIncidentState(alerts, base)
	restartedReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?attention_after=15m&only_on_change=true", nil)
	restartedResp := httptest.NewRecorder()
	restartedAPI.notifyGatewayPolicyIncidentAttention(restartedResp, restartedReq)
	if restartedResp.Code != http.StatusOK {
		t.Fatalf("expected 200 after restart, got %d: %s", restartedResp.Code, restartedResp.Body.String())
	}
	var restartedPayload struct {
		AttentionNotified  bool   `json:"attention_notified"`
		AttentionChecksum  string `json:"attention_checksum"`
		Suppressed         bool   `json:"suppressed"`
		SuppressedReason   string `json:"suppressed_reason"`
		DigestDeliveries   int    `json:"digest_deliveries"`
		IncidentDeliveries int    `json:"incident_deliveries"`
		LastNotifiedAt     string `json:"last_notified_at"`
	}
	if err := json.Unmarshal(restartedResp.Body.Bytes(), &restartedPayload); err != nil {
		t.Fatalf("failed to decode restarted attention response: %v", err)
	}
	if restartedPayload.AttentionNotified || !restartedPayload.Suppressed || restartedPayload.SuppressedReason != "unchanged" || restartedPayload.AttentionChecksum != payload.AttentionChecksum || restartedPayload.DigestDeliveries != 0 || restartedPayload.IncidentDeliveries != 0 || strings.TrimSpace(restartedPayload.LastNotifiedAt) == "" {
		t.Fatalf("expected restarted attention notification to load persisted dedupe state, got %+v", restartedPayload)
	}
	if len(received) != 0 {
		t.Fatalf("expected persisted dedupe state to suppress restarted webhook sends, got %+v", received)
	}
}

func TestRefreshGatewayPolicyIncidentsMaterializesCurrentAlerts(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	now := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-3*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-2*time.Minute))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-1*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(FileAdminStore{BaseDir: t.TempDir()}), WithBackgroundWorkers(false))
	dryRunReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/refresh?window=5m&min_count=3&min_severity=warning&dry_run=true", nil)
	dryRunResp := httptest.NewRecorder()
	api.refreshGatewayPolicyIncidents(dryRunResp, dryRunReq)
	if dryRunResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run refresh, got %d: %s", dryRunResp.Code, dryRunResp.Body.String())
	}
	var dryRunPayload struct {
		DryRun                             bool `json:"dry_run"`
		RefreshDryRun                      bool `json:"refresh_dry_run"`
		Refreshed                          bool `json:"refreshed"`
		RefreshAlertCount                  int  `json:"refresh_alert_count"`
		RefreshOpenedCount                 int  `json:"refresh_opened_count"`
		IncidentStatePersistenceConfigured bool `json:"incident_state_persistence_configured"`
		IncidentStatePersisted             bool `json:"incident_state_persisted"`
		IncidentStateSavedCount            int  `json:"incident_state_saved_count"`
		IncidentStateRemovedCount          int  `json:"incident_state_removed_count"`
		IncidentStatePersistFailedCount    int  `json:"incident_state_persist_failed_count"`
		TotalIncidents                     int  `json:"total_incidents"`
		Incidents                          []struct {
			IncidentID  string `json:"incident_id"`
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
			Reason      string `json:"reason"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(dryRunResp.Body.Bytes(), &dryRunPayload); err != nil {
		t.Fatalf("failed to decode dry-run refresh response: %v", err)
	}
	if !dryRunPayload.DryRun || !dryRunPayload.RefreshDryRun || !dryRunPayload.Refreshed || dryRunPayload.RefreshAlertCount != 1 || dryRunPayload.RefreshOpenedCount != 1 || dryRunPayload.TotalIncidents != 1 || len(dryRunPayload.Incidents) != 1 {
		t.Fatalf("unexpected dry-run refresh payload: %+v", dryRunPayload)
	}
	if !dryRunPayload.IncidentStatePersistenceConfigured || dryRunPayload.IncidentStatePersisted || dryRunPayload.IncidentStateSavedCount != 0 || dryRunPayload.IncidentStateRemovedCount != 0 || dryRunPayload.IncidentStatePersistFailedCount != 0 {
		t.Fatalf("expected dry-run refresh to report configured but unwritten incident persistence, got %+v", dryRunPayload)
	}
	api.queueDigestNotifyMu.Lock()
	stateCount := len(api.policyAlertIncidentState)
	api.queueDigestNotifyMu.Unlock()
	if stateCount != 0 {
		t.Fatalf("expected dry-run refresh not to write incident state, got %d entries", stateCount)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/refresh?window=5m&min_count=3&min_severity=warning", nil)
	resp := httptest.NewRecorder()
	api.refreshGatewayPolicyIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Refreshed                          bool   `json:"refreshed"`
		RefreshWindow                      string `json:"refresh_window"`
		RefreshMinCount                    int    `json:"refresh_min_count"`
		RefreshAlertCount                  int    `json:"refresh_alert_count"`
		RefreshOpenedCount                 int    `json:"refresh_opened_count"`
		IncidentStatePersistenceConfigured bool   `json:"incident_state_persistence_configured"`
		IncidentStatePersisted             bool   `json:"incident_state_persisted"`
		IncidentStateSavedCount            int    `json:"incident_state_saved_count"`
		IncidentStateRemovedCount          int    `json:"incident_state_removed_count"`
		IncidentStatePersistFailedCount    int    `json:"incident_state_persist_failed_count"`
		TotalIncidents                     int    `json:"total_incidents"`
		Incidents                          []struct {
			IncidentID  string `json:"incident_id"`
			Severity    string `json:"severity"`
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
			Reason      string `json:"reason"`
			Count       int    `json:"count"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Refreshed || payload.RefreshWindow != "5m" || payload.RefreshMinCount != 3 || payload.RefreshAlertCount != 1 || payload.RefreshOpenedCount != 1 {
		t.Fatalf("unexpected refresh metadata: %+v", payload)
	}
	if !payload.IncidentStatePersistenceConfigured || !payload.IncidentStatePersisted || payload.IncidentStateSavedCount != 1 || payload.IncidentStateRemovedCount != 0 || payload.IncidentStatePersistFailedCount != 0 {
		t.Fatalf("unexpected refresh persistence metadata: %+v", payload)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected one refreshed policy incident, got %+v", payload)
	}
	incident := payload.Incidents[0]
	if strings.TrimSpace(incident.IncidentID) == "" || incident.Severity != "warning" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.Reason != "request_content_policy" || incident.Count != 3 {
		t.Fatalf("unexpected refreshed incident payload: %+v", incident)
	}
}

func TestNotifyGatewayPolicyIncidentAttentionDryRunRefreshDoesNotMaterializeIncidents(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	now := time.Now().UTC()
	for i := 0; i < 12; i++ {
		gw.RecordPolicyHitForTest(routes[0], "request_content_policy", now.Add(-time.Duration(i)*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(FileAdminStore{BaseDir: t.TempDir()}), WithBackgroundWorkers(false))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/attention/notify?refresh=true&window=5m&min_count=3&attention_after=15m&dry_run=true", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentAttention(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run attention notify refresh, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		DryRun                  bool `json:"dry_run"`
		RefreshDryRun           bool `json:"refresh_dry_run"`
		RefreshAlertCount       int  `json:"refresh_alert_count"`
		RefreshOpenedCount      int  `json:"refresh_opened_count"`
		TotalIncidents          int  `json:"total_incidents"`
		AttentionCount          int  `json:"attention_count"`
		AttentionNotified       bool `json:"attention_notified"`
		AttentionWouldNotify    bool `json:"attention_would_notify"`
		DigestDeliveries        int  `json:"digest_deliveries"`
		IncidentDeliveries      int  `json:"incident_deliveries"`
		WouldDigestEventCount   int  `json:"would_digest_event_count"`
		WouldIncidentEventCount int  `json:"would_incident_event_count"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode dry-run attention notify refresh response: %v", err)
	}
	if !payload.DryRun || !payload.RefreshDryRun || payload.RefreshAlertCount != 1 || payload.RefreshOpenedCount != 1 || payload.TotalIncidents != 1 || payload.AttentionCount != 1 || payload.AttentionNotified || !payload.AttentionWouldNotify || payload.DigestDeliveries != 0 || payload.IncidentDeliveries != 0 || payload.WouldDigestEventCount != 1 || payload.WouldIncidentEventCount != 1 {
		t.Fatalf("unexpected dry-run attention notify refresh payload: %+v", payload)
	}
	api.queueDigestNotifyMu.Lock()
	stateCount := len(api.policyAlertIncidentState)
	api.queueDigestNotifyMu.Unlock()
	if stateCount != 0 {
		t.Fatalf("expected dry-run attention refresh not to write incident state, got %d entries", stateCount)
	}
}

func TestAcknowledgeGatewayPolicyIncidentUpdatesStateAndEmitsEvent(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event          string
		IncidentID     string
		AcknowledgedBy string
		Note           string
	}
	received := make([]webhookRecord, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:          strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID:     strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			AcknowledgedBy: strings.TrimSpace(fmt.Sprint(data["acknowledged_by"])),
			Note:           strings.TrimSpace(fmt.Sprint(data["acknowledge_note"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.policy_alert_acknowledged"},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayPolicyAlertIncidentState([]gatewaypkg.PolicyAlert{{
		Severity:    "elevated",
		ServiceName: "agent",
		RoutePath:   "/ai/chat",
		Reason:      "request_content_policy",
		Count:       6,
	}}, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.policyAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created policy incident id")
	}

	body := strings.NewReader(`{"reviewer":"policy-owner","note":"accepted during rollout"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/"+incidentID+"/acknowledge", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.acknowledgeGatewayPolicyIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID      string `json:"incident_id"`
			Acknowledged    bool   `json:"acknowledged"`
			AcknowledgedBy  string `json:"acknowledged_by"`
			AcknowledgeNote string `json:"acknowledge_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.IncidentID != incidentID || !payload.Data.Acknowledged || payload.Data.AcknowledgedBy != "policy-owner" || payload.Data.AcknowledgeNote != "accepted during rollout" {
		t.Fatalf("unexpected acknowledge response payload: %+v", payload)
	}
	if len(received) != 1 || received[0].Event != "gateway.policy_alert_acknowledged" || received[0].IncidentID != incidentID || received[0].AcknowledgedBy != "policy-owner" || received[0].Note != "accepted during rollout" {
		t.Fatalf("unexpected acknowledgement webhook payloads: %+v", received)
	}
}

func TestAssignGatewayPolicyIncidentUpdatesStateAndEmitsEvent(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		AssignedTo string
		AssignedBy string
		Note       string
	}
	received := make([]webhookRecord, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			AssignedTo: strings.TrimSpace(fmt.Sprint(data["assigned_to"])),
			AssignedBy: strings.TrimSpace(fmt.Sprint(data["assigned_by"])),
			Note:       strings.TrimSpace(fmt.Sprint(data["assignment_note"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.policy_alert_assigned"},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayPolicyAlertIncidentState([]gatewaypkg.PolicyAlert{{
		Severity:    "critical",
		ServiceName: "agent",
		RoutePath:   "/ai/chat",
		Reason:      "request_content_policy",
		Count:       12,
	}}, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.policyAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created policy incident id")
	}

	body := strings.NewReader(`{"assignee":"platform-guardrails","reviewer":"ops-lead","note":"own this rollout review"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/"+incidentID+"/assign", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.assignGatewayPolicyIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID     string `json:"incident_id"`
			Assigned       bool   `json:"assigned"`
			AssignedTo     string `json:"assigned_to"`
			AssignedBy     string `json:"assigned_by"`
			AssignmentNote string `json:"assignment_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.IncidentID != incidentID || !payload.Data.Assigned || payload.Data.AssignedTo != "platform-guardrails" || payload.Data.AssignedBy != "ops-lead" || payload.Data.AssignmentNote != "own this rollout review" {
		t.Fatalf("unexpected assign response payload: %+v", payload)
	}
	if len(received) != 1 || received[0].Event != "gateway.policy_alert_assigned" || received[0].IncidentID != incidentID || received[0].AssignedTo != "platform-guardrails" || received[0].AssignedBy != "ops-lead" || received[0].Note != "own this rollout review" {
		t.Fatalf("unexpected assignment webhook payloads: %+v", received)
	}
}

func TestPolicyIncidentStatePersistsAcrossRestart(t *testing.T) {
	type checkpointWebhookRecord struct {
		Event                         string
		Consumer                      string
		Owner                         string
		Purpose                       string
		OwnerFilter                   string
		PurposeFilter                 string
		EventID                       string
		NextEventID                   string
		AttentionCheckpointCount      int
		TopAlertPolicyCheckpointCount int
		TopAttentionCheckpointCount   int
		TopPendingCheckpointCount     int
	}
	receivedCheckpointEvents := make([]checkpointWebhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode checkpoint webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		topAlertPolicyCheckpoints, _ := data["top_alert_policy_checkpoints"].([]interface{})
		topAttentionCheckpoints, _ := data["top_attention_checkpoints"].([]interface{})
		topPendingCheckpoints, _ := data["top_pending_checkpoints"].([]interface{})
		receivedCheckpointEvents = append(receivedCheckpointEvents, checkpointWebhookRecord{
			Event:                         strings.TrimSpace(fmt.Sprint(payload["event"])),
			Consumer:                      strings.TrimSpace(fmt.Sprint(data["consumer"])),
			Owner:                         strings.TrimSpace(fmt.Sprint(data["owner"])),
			Purpose:                       strings.TrimSpace(fmt.Sprint(data["purpose"])),
			OwnerFilter:                   strings.TrimSpace(fmt.Sprint(data["owner_filter"])),
			PurposeFilter:                 strings.TrimSpace(fmt.Sprint(data["purpose_filter"])),
			EventID:                       strings.TrimSpace(fmt.Sprint(data["event_id"])),
			NextEventID:                   strings.TrimSpace(fmt.Sprint(data["next_event_id"])),
			AttentionCheckpointCount:      intValue(data["attention_checkpoint_count"]),
			TopAlertPolicyCheckpointCount: len(topAlertPolicyCheckpoints),
			TopAttentionCheckpointCount:   len(topAttentionCheckpoints),
			TopPendingCheckpointCount:     len(topPendingCheckpoints),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				PolicyIncidentHistoryCheckpointAlertPolicies: []config.PolicyIncidentHistoryCheckpointAlertPolicy{{
					Name:           "platform-incident-sync",
					Owner:          "platform-guardrails",
					Purpose:        "incident-sync",
					Severity:       "critical",
					MinPending:     1,
					HeartbeatAfter: "15m",
				}},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.policy_incident_history_checkpoint_attention_digest",
					"gateway.policy_incident_history_checkpoint_attention",
				},
			}},
		},
	}
	collector := metricspkg.NewCollector()
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}

	store := FileAdminStore{BaseDir: t.TempDir()}
	base := time.Now().UTC().Add(-20 * time.Minute)
	alerts := []gatewaypkg.PolicyAlert{{
		Severity:    "critical",
		ServiceName: "agent",
		RoutePath:   "/ai/chat",
		Reason:      "request_content_policy",
		Count:       12,
	}}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))
	api.updateGatewayPolicyAlertIncidentState(alerts, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.policyAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created policy incident id")
	}
	historySince := time.Now().UTC()

	body := strings.NewReader(`{"assignee":"platform-guardrails","reviewer":"ops-lead","note":"persisted owner"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/"+incidentID+"/assign", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.assignGatewayPolicyIncident(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for assignment, got %d: %s", resp.Code, resp.Body.String())
	}
	var assignPayload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentStatePersisted bool `json:"incident_state_persisted"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &assignPayload); err != nil {
		t.Fatalf("failed to decode assignment response: %v", err)
	}
	if !assignPayload.Success || !assignPayload.Data.IncidentStatePersisted {
		t.Fatalf("expected assignment response to report persisted incident state, got %+v", assignPayload)
	}

	records, err := store.ListJSONRecords(AdminCollectionPolicyIncidents)
	if err != nil {
		t.Fatalf("failed to list persisted policy incident records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one persisted policy incident record, got %d", len(records))
	}

	historyReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/"+incidentID+"/history", nil)
	historyReq = mux.SetURLVars(historyReq, map[string]string{"id": incidentID})
	historyResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistory(historyResp, historyReq)
	if historyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for incident history, got %d: %s", historyResp.Code, historyResp.Body.String())
	}
	var historyPayload struct {
		HistoryStoreConfigured bool `json:"history_store_configured"`
		TotalEvents            int  `json:"total_events"`
		Events                 []struct {
			EventID    string `json:"event_id"`
			IncidentID string `json:"incident_id"`
			Action     string `json:"action"`
			Event      string `json:"event"`
			Actor      string `json:"actor"`
			Assignee   string `json:"assignee"`
			Note       string `json:"note"`
		} `json:"events"`
	}
	if err := json.Unmarshal(historyResp.Body.Bytes(), &historyPayload); err != nil {
		t.Fatalf("failed to decode incident history: %v", err)
	}
	if !historyPayload.HistoryStoreConfigured || historyPayload.TotalEvents != 2 || len(historyPayload.Events) != 2 {
		t.Fatalf("expected opened and assigned incident history events, got %+v", historyPayload)
	}
	if historyPayload.Events[0].IncidentID != incidentID || historyPayload.Events[0].Action != "opened" || historyPayload.Events[0].Event != "gateway.policy_alert_opened" {
		t.Fatalf("unexpected opened history event: %+v", historyPayload.Events[0])
	}
	if historyPayload.Events[1].IncidentID != incidentID || historyPayload.Events[1].Action != "assigned" || historyPayload.Events[1].Actor != "ops-lead" || historyPayload.Events[1].Assignee != "platform-guardrails" || historyPayload.Events[1].Note != "persisted owner" {
		t.Fatalf("unexpected assigned history event: %+v", historyPayload.Events[1])
	}
	if historyPayload.Events[0].EventID == "" || historyPayload.Events[1].EventID == "" {
		t.Fatalf("expected durable event ids in incident history, got %+v", historyPayload.Events)
	}
	openedEventID := historyPayload.Events[0].EventID
	assignedEventID := historyPayload.Events[1].EventID

	cursorHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/"+incidentID+"/history?after_event_id="+url.QueryEscape(openedEventID)+"&limit=1", nil)
	cursorHistoryReq = mux.SetURLVars(cursorHistoryReq, map[string]string{"id": incidentID})
	cursorHistoryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistory(cursorHistoryResp, cursorHistoryReq)
	if cursorHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for cursor incident history, got %d: %s", cursorHistoryResp.Code, cursorHistoryResp.Body.String())
	}
	var cursorHistoryPayload struct {
		AfterEventID  string `json:"after_event_id"`
		CursorFound   bool   `json:"cursor_found"`
		NextCursor    string `json:"next_cursor"`
		HasMore       bool   `json:"has_more"`
		MatchedEvents int    `json:"matched_events"`
		TotalEvents   int    `json:"total_events"`
		Events        []struct {
			EventID string `json:"event_id"`
			Action  string `json:"action"`
		} `json:"events"`
	}
	if err := json.Unmarshal(cursorHistoryResp.Body.Bytes(), &cursorHistoryPayload); err != nil {
		t.Fatalf("failed to decode cursor incident history: %v", err)
	}
	if cursorHistoryPayload.AfterEventID != openedEventID || !cursorHistoryPayload.CursorFound || cursorHistoryPayload.NextCursor != assignedEventID || cursorHistoryPayload.HasMore || cursorHistoryPayload.MatchedEvents != 1 || cursorHistoryPayload.TotalEvents != 1 || len(cursorHistoryPayload.Events) != 1 || cursorHistoryPayload.Events[0].EventID != assignedEventID || cursorHistoryPayload.Events[0].Action != "assigned" {
		t.Fatalf("unexpected cursor incident history response: %+v", cursorHistoryPayload)
	}

	checkpointHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=agent-history&advance_checkpoint=true&limit=1", nil)
	checkpointHistoryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(checkpointHistoryResp, checkpointHistoryReq)
	if checkpointHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint incident history, got %d: %s", checkpointHistoryResp.Code, checkpointHistoryResp.Body.String())
	}
	var checkpointHistoryPayload struct {
		Checkpoint                string `json:"checkpoint"`
		CheckpointLoaded          bool   `json:"checkpoint_loaded"`
		CheckpointCursor          string `json:"checkpoint_cursor"`
		CheckpointStoreConfigured bool   `json:"checkpoint_store_configured"`
		CheckpointAdvanced        bool   `json:"checkpoint_advanced"`
		CheckpointPersisted       bool   `json:"checkpoint_persisted"`
		AfterEventID              string `json:"after_event_id"`
		NextCursor                string `json:"next_cursor"`
		HasMore                   bool   `json:"has_more"`
		MatchedEvents             int    `json:"matched_events"`
		TotalEvents               int    `json:"total_events"`
		Events                    []struct {
			EventID string `json:"event_id"`
			Action  string `json:"action"`
		} `json:"events"`
	}
	if err := json.Unmarshal(checkpointHistoryResp.Body.Bytes(), &checkpointHistoryPayload); err != nil {
		t.Fatalf("failed to decode checkpoint incident history: %v", err)
	}
	if checkpointHistoryPayload.Checkpoint != "agent-history" || checkpointHistoryPayload.CheckpointLoaded || checkpointHistoryPayload.CheckpointCursor != "" || !checkpointHistoryPayload.CheckpointStoreConfigured || !checkpointHistoryPayload.CheckpointAdvanced || !checkpointHistoryPayload.CheckpointPersisted || checkpointHistoryPayload.AfterEventID != "" || checkpointHistoryPayload.NextCursor != openedEventID || !checkpointHistoryPayload.HasMore || checkpointHistoryPayload.MatchedEvents != 2 || checkpointHistoryPayload.TotalEvents != 1 || len(checkpointHistoryPayload.Events) != 1 || checkpointHistoryPayload.Events[0].EventID != openedEventID || checkpointHistoryPayload.Events[0].Action != "opened" {
		t.Fatalf("unexpected checkpoint incident history response: %+v", checkpointHistoryPayload)
	}
	checkpointRecords, err := store.ListJSONRecords(AdminCollectionPolicyIncidentHistoryCheckpoints)
	if err != nil {
		t.Fatalf("failed to list policy incident history checkpoint records: %v", err)
	}
	if len(checkpointRecords) != 1 {
		t.Fatalf("expected one policy incident history checkpoint record, got %d", len(checkpointRecords))
	}

	checkpointHeartbeatReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat?checkpoint=agent-history&owner=platform-guardrails&purpose=incident-sync", nil)
	checkpointHeartbeatResp := httptest.NewRecorder()
	api.heartbeatGatewayPolicyIncidentHistoryCheckpoint(checkpointHeartbeatResp, checkpointHeartbeatReq)
	if checkpointHeartbeatResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint heartbeat, got %d: %s", checkpointHeartbeatResp.Code, checkpointHeartbeatResp.Body.String())
	}
	var checkpointHeartbeatPayload struct {
		Checkpoint                string    `json:"checkpoint"`
		CheckpointStoreConfigured bool      `json:"checkpoint_store_configured"`
		Found                     bool      `json:"found"`
		Created                   bool      `json:"created"`
		Updated                   bool      `json:"updated"`
		Owner                     string    `json:"owner"`
		Purpose                   string    `json:"purpose"`
		EventID                   string    `json:"event_id"`
		UpdatedAt                 time.Time `json:"updated_at"`
		LastSeenAt                time.Time `json:"last_seen_at"`
	}
	if err := json.Unmarshal(checkpointHeartbeatResp.Body.Bytes(), &checkpointHeartbeatPayload); err != nil {
		t.Fatalf("failed to decode checkpoint heartbeat: %v", err)
	}
	if checkpointHeartbeatPayload.Checkpoint != "agent-history" || !checkpointHeartbeatPayload.CheckpointStoreConfigured || !checkpointHeartbeatPayload.Found || checkpointHeartbeatPayload.Created || !checkpointHeartbeatPayload.Updated || checkpointHeartbeatPayload.Owner != "platform-guardrails" || checkpointHeartbeatPayload.Purpose != "incident-sync" || checkpointHeartbeatPayload.EventID != openedEventID || checkpointHeartbeatPayload.UpdatedAt.IsZero() || checkpointHeartbeatPayload.LastSeenAt.IsZero() {
		t.Fatalf("unexpected checkpoint heartbeat response: %+v", checkpointHeartbeatPayload)
	}

	checkpointLeaseReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=worker-a&lease_ttl=5m", nil)
	checkpointLeaseResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(checkpointLeaseResp, checkpointLeaseReq)
	if checkpointLeaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lease claim before heartbeat renew, got %d: %s", checkpointLeaseResp.Code, checkpointLeaseResp.Body.String())
	}
	var checkpointLeasePayload struct {
		LeaseToken     string `json:"lease_token"`
		LeaseTokenHash string `json:"lease_token_hash"`
	}
	if err := json.Unmarshal(checkpointLeaseResp.Body.Bytes(), &checkpointLeasePayload); err != nil {
		t.Fatalf("failed to decode checkpoint lease claim before heartbeat renew: %v", err)
	}
	if checkpointLeasePayload.LeaseToken == "" || checkpointLeasePayload.LeaseTokenHash == "" {
		t.Fatalf("expected checkpoint lease claim to return token and hash, got %+v", checkpointLeasePayload)
	}

	strictHeartbeatWithoutTokenReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat?checkpoint=agent-history&require_checkpoint_lease=true", nil)
	strictHeartbeatWithoutTokenResp := httptest.NewRecorder()
	api.heartbeatGatewayPolicyIncidentHistoryCheckpoint(strictHeartbeatWithoutTokenResp, strictHeartbeatWithoutTokenReq)
	if strictHeartbeatWithoutTokenResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for strict checkpoint heartbeat without lease token, got %d: %s", strictHeartbeatWithoutTokenResp.Code, strictHeartbeatWithoutTokenResp.Body.String())
	}

	strictHeartbeatReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat?checkpoint=agent-history&require_checkpoint_lease=true&lease_token="+url.QueryEscape(checkpointLeasePayload.LeaseToken), nil)
	strictHeartbeatResp := httptest.NewRecorder()
	api.heartbeatGatewayPolicyIncidentHistoryCheckpoint(strictHeartbeatResp, strictHeartbeatReq)
	if strictHeartbeatResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for strict checkpoint heartbeat with lease token, got %d: %s", strictHeartbeatResp.Code, strictHeartbeatResp.Body.String())
	}
	var strictHeartbeatRaw map[string]interface{}
	if err := json.Unmarshal(strictHeartbeatResp.Body.Bytes(), &strictHeartbeatRaw); err != nil {
		t.Fatalf("failed to decode strict checkpoint heartbeat map: %v", err)
	}
	if _, ok := strictHeartbeatRaw["lease_token"]; ok {
		t.Fatalf("strict checkpoint heartbeat response must not expose raw lease_token: %v", strictHeartbeatRaw)
	}
	var strictHeartbeatPayload struct {
		RequireCheckpointLease bool `json:"require_checkpoint_lease"`
		RenewCheckpointLease   bool `json:"renew_checkpoint_lease"`
		CheckpointLeaseRenewed bool `json:"checkpoint_lease_renewed"`
		CheckpointLease        struct {
			Checkpoint                string `json:"checkpoint"`
			AdvanceAllowed            bool   `json:"advance_allowed"`
			LeaseRequired             bool   `json:"lease_required"`
			LeaseRequirementSatisfied bool   `json:"lease_requirement_satisfied"`
			LeaseTokenProvided        bool   `json:"lease_token_provided"`
			LeaseTokenMatches         bool   `json:"lease_token_matches"`
			LeaseActive               bool   `json:"lease_active"`
			LeaseRenewRequested       bool   `json:"lease_renew_requested"`
			LeaseRenewed              bool   `json:"lease_renewed"`
			LeaseTokenHash            string `json:"lease_token_hash"`
			BlockedReason             string `json:"blocked_reason"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(strictHeartbeatResp.Body.Bytes(), &strictHeartbeatPayload); err != nil {
		t.Fatalf("failed to decode strict checkpoint heartbeat: %v", err)
	}
	if !strictHeartbeatPayload.RequireCheckpointLease || strictHeartbeatPayload.RenewCheckpointLease || strictHeartbeatPayload.CheckpointLeaseRenewed || strictHeartbeatPayload.CheckpointLease.Checkpoint != "agent-history" || !strictHeartbeatPayload.CheckpointLease.AdvanceAllowed || !strictHeartbeatPayload.CheckpointLease.LeaseRequired || !strictHeartbeatPayload.CheckpointLease.LeaseRequirementSatisfied || !strictHeartbeatPayload.CheckpointLease.LeaseTokenProvided || !strictHeartbeatPayload.CheckpointLease.LeaseTokenMatches || !strictHeartbeatPayload.CheckpointLease.LeaseActive || strictHeartbeatPayload.CheckpointLease.LeaseRenewRequested || strictHeartbeatPayload.CheckpointLease.LeaseRenewed || strictHeartbeatPayload.CheckpointLease.LeaseTokenHash != checkpointLeasePayload.LeaseTokenHash || strictHeartbeatPayload.CheckpointLease.BlockedReason != "" {
		t.Fatalf("unexpected strict checkpoint heartbeat response: %+v", strictHeartbeatPayload)
	}

	badHeartbeatRenewReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat?checkpoint=agent-history&renew_checkpoint_lease=true&renew_lease_ttl=20m&lease_token=wrong", nil)
	badHeartbeatRenewResp := httptest.NewRecorder()
	api.heartbeatGatewayPolicyIncidentHistoryCheckpoint(badHeartbeatRenewResp, badHeartbeatRenewReq)
	if badHeartbeatRenewResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for checkpoint heartbeat lease renewal with wrong token, got %d: %s", badHeartbeatRenewResp.Code, badHeartbeatRenewResp.Body.String())
	}

	heartbeatRenewReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat?checkpoint=agent-history&renew_checkpoint_lease=true&renew_lease_ttl=20m&renew_within=30m&lease_token="+url.QueryEscape(checkpointLeasePayload.LeaseToken), nil)
	heartbeatRenewResp := httptest.NewRecorder()
	api.heartbeatGatewayPolicyIncidentHistoryCheckpoint(heartbeatRenewResp, heartbeatRenewReq)
	if heartbeatRenewResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint heartbeat lease renewal, got %d: %s", heartbeatRenewResp.Code, heartbeatRenewResp.Body.String())
	}
	var heartbeatRenewRaw map[string]interface{}
	if err := json.Unmarshal(heartbeatRenewResp.Body.Bytes(), &heartbeatRenewRaw); err != nil {
		t.Fatalf("failed to decode checkpoint heartbeat renewal map: %v", err)
	}
	if _, ok := heartbeatRenewRaw["lease_token"]; ok {
		t.Fatalf("checkpoint heartbeat renewal response must not expose raw lease_token: %v", heartbeatRenewRaw)
	}
	var heartbeatRenewPayload struct {
		RenewCheckpointLease   bool `json:"renew_checkpoint_lease"`
		CheckpointLeaseRenewed bool `json:"checkpoint_lease_renewed"`
		CheckpointLease        struct {
			Checkpoint              string `json:"checkpoint"`
			AdvanceAllowed          bool   `json:"advance_allowed"`
			LeaseTokenProvided      bool   `json:"lease_token_provided"`
			LeaseTokenMatches       bool   `json:"lease_token_matches"`
			LeaseActive             bool   `json:"lease_active"`
			LeaseRenewalRecommended bool   `json:"lease_renewal_recommended"`
			LeaseRenewRequested     bool   `json:"lease_renew_requested"`
			LeaseRenewed            bool   `json:"lease_renewed"`
			LeaseRenewTTLSeconds    int64  `json:"lease_renew_ttl_seconds"`
			LeaseExpiresInSeconds   int64  `json:"lease_expires_in_seconds"`
			LeaseTokenHash          string `json:"lease_token_hash"`
			BlockedReason           string `json:"blocked_reason"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(heartbeatRenewResp.Body.Bytes(), &heartbeatRenewPayload); err != nil {
		t.Fatalf("failed to decode checkpoint heartbeat renewal: %v", err)
	}
	if !heartbeatRenewPayload.RenewCheckpointLease || !heartbeatRenewPayload.CheckpointLeaseRenewed || heartbeatRenewPayload.CheckpointLease.Checkpoint != "agent-history" || !heartbeatRenewPayload.CheckpointLease.AdvanceAllowed || !heartbeatRenewPayload.CheckpointLease.LeaseTokenProvided || !heartbeatRenewPayload.CheckpointLease.LeaseTokenMatches || !heartbeatRenewPayload.CheckpointLease.LeaseActive || !heartbeatRenewPayload.CheckpointLease.LeaseRenewalRecommended || !heartbeatRenewPayload.CheckpointLease.LeaseRenewRequested || !heartbeatRenewPayload.CheckpointLease.LeaseRenewed || heartbeatRenewPayload.CheckpointLease.LeaseRenewTTLSeconds != int64((20*time.Minute).Seconds()) || heartbeatRenewPayload.CheckpointLease.LeaseExpiresInSeconds <= int64((15*time.Minute).Seconds()) || heartbeatRenewPayload.CheckpointLease.LeaseTokenHash != checkpointLeasePayload.LeaseTokenHash || heartbeatRenewPayload.CheckpointLease.BlockedReason != "" {
		t.Fatalf("unexpected checkpoint heartbeat renewal response: %+v", heartbeatRenewPayload)
	}

	releaseHeartbeatLeaseReq := httptest.NewRequest(http.MethodDelete, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_token="+url.QueryEscape(checkpointLeasePayload.LeaseToken), nil)
	releaseHeartbeatLeaseResp := httptest.NewRecorder()
	api.releaseGatewayPolicyIncidentHistoryCheckpointLease(releaseHeartbeatLeaseResp, releaseHeartbeatLeaseReq)
	if releaseHeartbeatLeaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for releasing checkpoint heartbeat lease fixture, got %d: %s", releaseHeartbeatLeaseResp.Code, releaseHeartbeatLeaseResp.Body.String())
	}

	checkpointLagReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history&pending_only=true&attention_only=true&min_pending=1&status=pending", nil)
	checkpointLagResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointLagResp, checkpointLagReq)
	if checkpointLagResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint lag, got %d: %s", checkpointLagResp.Code, checkpointLagResp.Body.String())
	}
	var checkpointLagPayload struct {
		Checkpoint         string `json:"checkpoint"`
		Status             string `json:"status"`
		PendingOnly        bool   `json:"pending_only"`
		AttentionOnly      bool   `json:"attention_only"`
		MinPending         int    `json:"min_pending"`
		TotalCheckpoints   int    `json:"total_checkpoints"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Summary            struct {
			TotalCheckpoints      int            `json:"total_checkpoints"`
			MatchedCheckpoints    int            `json:"matched_checkpoints"`
			StatusCounts          map[string]int `json:"status_counts"`
			PendingCheckpoints    int            `json:"pending_checkpoints"`
			TotalPendingEvents    int            `json:"total_pending_events"`
			MaxPendingEvents      int            `json:"max_pending_events"`
			OldestPendingConsumer string         `json:"oldest_pending_consumer"`
			OldestPendingEventID  string         `json:"oldest_pending_event_id"`
			AttentionRequired     bool           `json:"attention_required"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer          string   `json:"consumer"`
			EventID           string   `json:"event_id"`
			Status            string   `json:"status"`
			CursorFound       bool     `json:"cursor_found"`
			HasPending        bool     `json:"has_pending"`
			PendingEvents     int      `json:"pending_events"`
			AttentionRequired bool     `json:"attention_required"`
			AttentionReasons  []string `json:"attention_reasons"`
			NextEventID       string   `json:"next_event_id"`
			LastEventID       string   `json:"last_event_id"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointLagResp.Body.Bytes(), &checkpointLagPayload); err != nil {
		t.Fatalf("failed to decode checkpoint lag: %v", err)
	}
	if checkpointLagPayload.Checkpoint != "agent-history" || checkpointLagPayload.Status != "pending" || !checkpointLagPayload.PendingOnly || !checkpointLagPayload.AttentionOnly || checkpointLagPayload.MinPending != 1 || checkpointLagPayload.TotalCheckpoints != 1 || checkpointLagPayload.MatchedCheckpoints != 1 || len(checkpointLagPayload.Checkpoints) != 1 || checkpointLagPayload.Checkpoints[0].Consumer != "agent-history" || checkpointLagPayload.Checkpoints[0].EventID != openedEventID || checkpointLagPayload.Checkpoints[0].Status != "pending" || !checkpointLagPayload.Checkpoints[0].CursorFound || !checkpointLagPayload.Checkpoints[0].HasPending || checkpointLagPayload.Checkpoints[0].PendingEvents != 1 || !checkpointLagPayload.Checkpoints[0].AttentionRequired || len(checkpointLagPayload.Checkpoints[0].AttentionReasons) != 2 || checkpointLagPayload.Checkpoints[0].AttentionReasons[0] != "pending_events" || checkpointLagPayload.Checkpoints[0].AttentionReasons[1] != "alert_policy" || checkpointLagPayload.Checkpoints[0].NextEventID != assignedEventID || checkpointLagPayload.Checkpoints[0].LastEventID != assignedEventID {
		t.Fatalf("unexpected checkpoint lag response: %+v", checkpointLagPayload)
	}
	if checkpointLagPayload.Summary.TotalCheckpoints != 1 || checkpointLagPayload.Summary.MatchedCheckpoints != 1 || checkpointLagPayload.Summary.PendingCheckpoints != 1 || checkpointLagPayload.Summary.TotalPendingEvents != 1 || checkpointLagPayload.Summary.MaxPendingEvents != 1 || checkpointLagPayload.Summary.OldestPendingConsumer != "agent-history" || checkpointLagPayload.Summary.OldestPendingEventID != assignedEventID || !checkpointLagPayload.Summary.AttentionRequired || checkpointLagPayload.Summary.StatusCounts["pending"] != 1 {
		t.Fatalf("unexpected checkpoint lag summary: %+v", checkpointLagPayload.Summary)
	}
	checkpointMetricHash := gatewayPolicyIncidentHistoryCheckpointConsumerHash("agent-history")
	checkpointMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(checkpointMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	checkpointMetricBody := checkpointMetricResp.Body.String()
	for _, want := range []string{
		`gateway_policy_incident_history_checkpoint_pending_events{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_attention_required{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_status{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `",status="pending"} 1`,
		`gateway_policy_incident_history_checkpoint_heartbeat_missing{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_heartbeat_stale{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_lag_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
		`gateway_policy_incident_history_checkpoint_last_seen_timestamp_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
		`gateway_policy_incident_history_checkpoint_last_seen_age_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
	} {
		if !strings.Contains(checkpointMetricBody, want) {
			t.Fatalf("expected checkpoint metrics to contain %s, got:\n%s", want, checkpointMetricBody)
		}
	}

	checkpointNotifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/notify?checkpoint=agent-history&owner=platform-guardrails&purpose=incident-sync&pending_only=true&only_on_change=true&top=1&max_checkpoints=1", nil)
	checkpointNotifyResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentHistoryCheckpointAttention(checkpointNotifyResp, checkpointNotifyReq)
	if checkpointNotifyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint attention notify, got %d: %s", checkpointNotifyResp.Code, checkpointNotifyResp.Body.String())
	}
	var checkpointNotifyPayload struct {
		AttentionCheckpointCount  int    `json:"attention_checkpoint_count"`
		Owner                     string `json:"owner"`
		Purpose                   string `json:"purpose"`
		Top                       int    `json:"top"`
		DigestDeliveries          int    `json:"digest_deliveries"`
		CheckpointDeliveries      int    `json:"checkpoint_deliveries"`
		WouldDigestEventCount     int    `json:"would_digest_event_count"`
		WouldCheckpointEventCount int    `json:"would_checkpoint_event_count"`
		MaxCheckpoints            int    `json:"max_checkpoints"`
		NotifiedCheckpointCount   int    `json:"notified_checkpoint_count"`
		SkippedCheckpointCount    int    `json:"skipped_checkpoint_count"`
		AttentionNotified         bool   `json:"attention_notified"`
		AttentionWouldNotify      bool   `json:"attention_would_notify"`
		AttentionStatePersisted   bool   `json:"attention_state_persisted"`
		OnlyOnChange              bool   `json:"only_on_change"`
		Suppressed                bool   `json:"suppressed"`
		AttentionChecksum         string `json:"attention_checksum"`
		TopAlertPolicyCheckpoints []struct {
			Consumer           string `json:"consumer"`
			AlertSeverity      string `json:"alert_severity"`
			AlertPolicyMatches []struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Reasons  []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"top_alert_policy_checkpoints"`
		TopAttentionCheckpoints []struct {
			Consumer         string   `json:"consumer"`
			AttentionReasons []string `json:"attention_reasons"`
		} `json:"top_attention_checkpoints"`
		TopPendingCheckpoints []struct {
			Consumer      string `json:"consumer"`
			PendingEvents int    `json:"pending_events"`
		} `json:"top_pending_checkpoints"`
		TopLaggingCheckpoints []struct {
			Consumer   string `json:"consumer"`
			LagSeconds int64  `json:"lag_seconds"`
		} `json:"top_lagging_checkpoints"`
		TopHeartbeatCheckpoints []struct {
			Consumer string `json:"consumer"`
		} `json:"top_heartbeat_checkpoints"`
		Checkpoints []struct {
			Consumer           string   `json:"consumer"`
			AttentionReasons   []string `json:"attention_reasons"`
			AlertSeverity      string   `json:"alert_severity"`
			AlertPolicyMatches []struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Reasons  []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointNotifyResp.Body.Bytes(), &checkpointNotifyPayload); err != nil {
		t.Fatalf("failed to decode checkpoint attention notify: %v", err)
	}
	if checkpointNotifyPayload.AttentionCheckpointCount != 1 || checkpointNotifyPayload.Owner != "platform-guardrails" || checkpointNotifyPayload.Purpose != "incident-sync" || checkpointNotifyPayload.Top != 1 || checkpointNotifyPayload.DigestDeliveries != 1 || checkpointNotifyPayload.CheckpointDeliveries != 1 || checkpointNotifyPayload.WouldDigestEventCount != 1 || checkpointNotifyPayload.WouldCheckpointEventCount != 1 || checkpointNotifyPayload.MaxCheckpoints != 1 || checkpointNotifyPayload.NotifiedCheckpointCount != 1 || checkpointNotifyPayload.SkippedCheckpointCount != 0 || !checkpointNotifyPayload.AttentionNotified || !checkpointNotifyPayload.AttentionWouldNotify || !checkpointNotifyPayload.AttentionStatePersisted || !checkpointNotifyPayload.OnlyOnChange || checkpointNotifyPayload.Suppressed || checkpointNotifyPayload.AttentionChecksum == "" || len(checkpointNotifyPayload.Checkpoints) != 1 || checkpointNotifyPayload.Checkpoints[0].Consumer != "agent-history" || len(checkpointNotifyPayload.Checkpoints[0].AttentionReasons) != 2 || checkpointNotifyPayload.Checkpoints[0].AttentionReasons[0] != "pending_events" || checkpointNotifyPayload.Checkpoints[0].AttentionReasons[1] != "alert_policy" {
		t.Fatalf("unexpected checkpoint attention notify response: %+v", checkpointNotifyPayload)
	}
	if checkpointNotifyPayload.Checkpoints[0].AlertSeverity != "critical" || len(checkpointNotifyPayload.Checkpoints[0].AlertPolicyMatches) != 1 || checkpointNotifyPayload.Checkpoints[0].AlertPolicyMatches[0].Name != "platform-incident-sync" || checkpointNotifyPayload.Checkpoints[0].AlertPolicyMatches[0].Severity != "critical" || len(checkpointNotifyPayload.Checkpoints[0].AlertPolicyMatches[0].Reasons) != 1 || checkpointNotifyPayload.Checkpoints[0].AlertPolicyMatches[0].Reasons[0] != "min_pending" {
		t.Fatalf("unexpected checkpoint attention notify alert policy matches: %+v", checkpointNotifyPayload.Checkpoints[0])
	}
	if len(checkpointNotifyPayload.TopAlertPolicyCheckpoints) != 1 || checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].Consumer != "agent-history" || checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertSeverity != "critical" || len(checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches) != 1 || checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Name != "platform-incident-sync" || checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Severity != "critical" || len(checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Reasons) != 1 || checkpointNotifyPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Reasons[0] != "min_pending" {
		t.Fatalf("unexpected checkpoint attention notify top alert policy rows: %+v", checkpointNotifyPayload.TopAlertPolicyCheckpoints)
	}
	if len(checkpointNotifyPayload.TopAttentionCheckpoints) != 1 || checkpointNotifyPayload.TopAttentionCheckpoints[0].Consumer != "agent-history" || len(checkpointNotifyPayload.TopAttentionCheckpoints[0].AttentionReasons) != 2 || checkpointNotifyPayload.TopAttentionCheckpoints[0].AttentionReasons[0] != "pending_events" || checkpointNotifyPayload.TopAttentionCheckpoints[0].AttentionReasons[1] != "alert_policy" {
		t.Fatalf("unexpected checkpoint attention notify top attention rows: %+v", checkpointNotifyPayload.TopAttentionCheckpoints)
	}
	if len(checkpointNotifyPayload.TopPendingCheckpoints) != 1 || checkpointNotifyPayload.TopPendingCheckpoints[0].Consumer != "agent-history" || checkpointNotifyPayload.TopPendingCheckpoints[0].PendingEvents != 1 {
		t.Fatalf("unexpected checkpoint attention notify top pending rows: %+v", checkpointNotifyPayload.TopPendingCheckpoints)
	}
	if len(checkpointNotifyPayload.TopLaggingCheckpoints) != 0 {
		t.Fatalf("expected no checkpoint attention notify top lagging rows, got %+v", checkpointNotifyPayload.TopLaggingCheckpoints)
	}
	if len(checkpointNotifyPayload.TopHeartbeatCheckpoints) != 0 {
		t.Fatalf("expected no checkpoint attention notify top heartbeat rows, got %+v", checkpointNotifyPayload.TopHeartbeatCheckpoints)
	}
	if len(receivedCheckpointEvents) != 2 || receivedCheckpointEvents[0].Event != "gateway.policy_incident_history_checkpoint_attention_digest" || receivedCheckpointEvents[0].Owner != "platform-guardrails" || receivedCheckpointEvents[0].Purpose != "incident-sync" || receivedCheckpointEvents[0].AttentionCheckpointCount != 1 || receivedCheckpointEvents[0].TopAlertPolicyCheckpointCount != 1 || receivedCheckpointEvents[0].TopAttentionCheckpointCount != 1 || receivedCheckpointEvents[0].TopPendingCheckpointCount != 1 || receivedCheckpointEvents[1].Event != "gateway.policy_incident_history_checkpoint_attention" || receivedCheckpointEvents[1].Consumer != "agent-history" || receivedCheckpointEvents[1].Owner != "platform-guardrails" || receivedCheckpointEvents[1].Purpose != "incident-sync" || receivedCheckpointEvents[1].OwnerFilter != "platform-guardrails" || receivedCheckpointEvents[1].PurposeFilter != "incident-sync" || receivedCheckpointEvents[1].EventID != openedEventID || receivedCheckpointEvents[1].NextEventID != assignedEventID || receivedCheckpointEvents[1].TopAlertPolicyCheckpointCount != 0 || receivedCheckpointEvents[1].TopAttentionCheckpointCount != 0 || receivedCheckpointEvents[1].TopPendingCheckpointCount != 0 {
		t.Fatalf("unexpected checkpoint attention webhook payloads: %+v", receivedCheckpointEvents)
	}

	checkpointNotifyAgainReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/notify?checkpoint=agent-history&owner=platform-guardrails&purpose=incident-sync&pending_only=true&only_on_change=true&top=1&max_checkpoints=1", nil)
	checkpointNotifyAgainResp := httptest.NewRecorder()
	api.notifyGatewayPolicyIncidentHistoryCheckpointAttention(checkpointNotifyAgainResp, checkpointNotifyAgainReq)
	if checkpointNotifyAgainResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for repeated checkpoint attention notify, got %d: %s", checkpointNotifyAgainResp.Code, checkpointNotifyAgainResp.Body.String())
	}
	var checkpointNotifyAgainPayload struct {
		DigestDeliveries        int    `json:"digest_deliveries"`
		CheckpointDeliveries    int    `json:"checkpoint_deliveries"`
		AttentionNotified       bool   `json:"attention_notified"`
		AttentionWouldNotify    bool   `json:"attention_would_notify"`
		Suppressed              bool   `json:"suppressed"`
		SuppressedReason        string `json:"suppressed_reason"`
		AttentionStatePersisted bool   `json:"attention_state_persisted"`
	}
	if err := json.Unmarshal(checkpointNotifyAgainResp.Body.Bytes(), &checkpointNotifyAgainPayload); err != nil {
		t.Fatalf("failed to decode repeated checkpoint attention notify: %v", err)
	}
	if checkpointNotifyAgainPayload.DigestDeliveries != 0 || checkpointNotifyAgainPayload.CheckpointDeliveries != 0 || checkpointNotifyAgainPayload.AttentionNotified || checkpointNotifyAgainPayload.AttentionWouldNotify || !checkpointNotifyAgainPayload.Suppressed || checkpointNotifyAgainPayload.SuppressedReason != "unchanged" || checkpointNotifyAgainPayload.AttentionStatePersisted {
		t.Fatalf("unexpected repeated checkpoint attention notify response: %+v", checkpointNotifyAgainPayload)
	}
	if len(receivedCheckpointEvents) != 2 {
		t.Fatalf("expected repeated checkpoint attention notify to suppress webhooks, got %+v", receivedCheckpointEvents)
	}

	nextCheckpointHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?checkpoint=agent-history&advance_checkpoint=true&limit=1", nil)
	nextCheckpointHistoryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(nextCheckpointHistoryResp, nextCheckpointHistoryReq)
	if nextCheckpointHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for next checkpoint incident history, got %d: %s", nextCheckpointHistoryResp.Code, nextCheckpointHistoryResp.Body.String())
	}
	var nextCheckpointHistoryPayload struct {
		Checkpoint          string `json:"checkpoint"`
		CheckpointLoaded    bool   `json:"checkpoint_loaded"`
		CheckpointCursor    string `json:"checkpoint_cursor"`
		CheckpointAdvanced  bool   `json:"checkpoint_advanced"`
		CheckpointPersisted bool   `json:"checkpoint_persisted"`
		AfterEventID        string `json:"after_event_id"`
		NextCursor          string `json:"next_cursor"`
		HasMore             bool   `json:"has_more"`
		MatchedEvents       int    `json:"matched_events"`
		TotalEvents         int    `json:"total_events"`
		Events              []struct {
			EventID string `json:"event_id"`
			Action  string `json:"action"`
		} `json:"events"`
	}
	if err := json.Unmarshal(nextCheckpointHistoryResp.Body.Bytes(), &nextCheckpointHistoryPayload); err != nil {
		t.Fatalf("failed to decode next checkpoint incident history: %v", err)
	}
	if nextCheckpointHistoryPayload.Checkpoint != "agent-history" || !nextCheckpointHistoryPayload.CheckpointLoaded || nextCheckpointHistoryPayload.CheckpointCursor != openedEventID || !nextCheckpointHistoryPayload.CheckpointAdvanced || !nextCheckpointHistoryPayload.CheckpointPersisted || nextCheckpointHistoryPayload.AfterEventID != openedEventID || nextCheckpointHistoryPayload.NextCursor != assignedEventID || nextCheckpointHistoryPayload.HasMore || nextCheckpointHistoryPayload.MatchedEvents != 1 || nextCheckpointHistoryPayload.TotalEvents != 1 || len(nextCheckpointHistoryPayload.Events) != 1 || nextCheckpointHistoryPayload.Events[0].EventID != assignedEventID || nextCheckpointHistoryPayload.Events[0].Action != "assigned" {
		t.Fatalf("unexpected next checkpoint incident history response: %+v", nextCheckpointHistoryPayload)
	}

	checkpointListReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints", nil)
	checkpointListResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointListResp, checkpointListReq)
	if checkpointListResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint list, got %d: %s", checkpointListResp.Code, checkpointListResp.Body.String())
	}
	var checkpointListPayload struct {
		CheckpointStoreConfigured bool `json:"checkpoint_store_configured"`
		TotalCheckpoints          int  `json:"total_checkpoints"`
		MatchedCheckpoints        int  `json:"matched_checkpoints"`
		Summary                   struct {
			TotalCheckpoints   int            `json:"total_checkpoints"`
			MatchedCheckpoints int            `json:"matched_checkpoints"`
			StatusCounts       map[string]int `json:"status_counts"`
			PendingCheckpoints int            `json:"pending_checkpoints"`
			TotalPendingEvents int            `json:"total_pending_events"`
			AttentionRequired  bool           `json:"attention_required"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer          string    `json:"consumer"`
			ConsumerHash      string    `json:"consumer_hash"`
			EventID           string    `json:"event_id"`
			Owner             string    `json:"owner"`
			Purpose           string    `json:"purpose"`
			LastSeenAt        time.Time `json:"last_seen_at"`
			Status            string    `json:"status"`
			CursorFound       bool      `json:"cursor_found"`
			HasPending        bool      `json:"has_pending"`
			PendingEvents     int       `json:"pending_events"`
			AttentionRequired bool      `json:"attention_required"`
			AttentionReasons  []string  `json:"attention_reasons"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointListResp.Body.Bytes(), &checkpointListPayload); err != nil {
		t.Fatalf("failed to decode checkpoint list: %v", err)
	}
	if !checkpointListPayload.CheckpointStoreConfigured || checkpointListPayload.TotalCheckpoints != 1 || checkpointListPayload.MatchedCheckpoints != 1 || len(checkpointListPayload.Checkpoints) != 1 || checkpointListPayload.Checkpoints[0].Consumer != "agent-history" || checkpointListPayload.Checkpoints[0].ConsumerHash == "" || checkpointListPayload.Checkpoints[0].EventID != assignedEventID || checkpointListPayload.Checkpoints[0].Owner != "platform-guardrails" || checkpointListPayload.Checkpoints[0].Purpose != "incident-sync" || checkpointListPayload.Checkpoints[0].LastSeenAt.IsZero() || checkpointListPayload.Checkpoints[0].Status != "caught_up" || !checkpointListPayload.Checkpoints[0].CursorFound || checkpointListPayload.Checkpoints[0].HasPending || checkpointListPayload.Checkpoints[0].PendingEvents != 0 || checkpointListPayload.Checkpoints[0].AttentionRequired || len(checkpointListPayload.Checkpoints[0].AttentionReasons) != 0 {
		t.Fatalf("unexpected checkpoint list response: %+v", checkpointListPayload)
	}
	if checkpointListPayload.Summary.TotalCheckpoints != 1 || checkpointListPayload.Summary.MatchedCheckpoints != 1 || checkpointListPayload.Summary.PendingCheckpoints != 0 || checkpointListPayload.Summary.TotalPendingEvents != 0 || checkpointListPayload.Summary.AttentionRequired || checkpointListPayload.Summary.StatusCounts["caught_up"] != 1 {
		t.Fatalf("unexpected checkpoint list summary: %+v", checkpointListPayload.Summary)
	}

	checkpointOwnerMissReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?owner=data-platform&purpose=incident-sync", nil)
	checkpointOwnerMissResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointOwnerMissResp, checkpointOwnerMissReq)
	if checkpointOwnerMissResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint owner filter miss, got %d: %s", checkpointOwnerMissResp.Code, checkpointOwnerMissResp.Body.String())
	}
	var checkpointOwnerMissPayload struct {
		Owner              string `json:"owner"`
		Purpose            string `json:"purpose"`
		TotalCheckpoints   int    `json:"total_checkpoints"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Summary            struct {
			TotalCheckpoints   int  `json:"total_checkpoints"`
			MatchedCheckpoints int  `json:"matched_checkpoints"`
			AttentionRequired  bool `json:"attention_required"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer           string `json:"consumer"`
			AttentionRequired  bool   `json:"attention_required"`
			AlertSeverity      string `json:"alert_severity"`
			AlertPolicyMatches []struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Reasons  []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointOwnerMissResp.Body.Bytes(), &checkpointOwnerMissPayload); err != nil {
		t.Fatalf("failed to decode checkpoint owner filter miss: %v", err)
	}
	if checkpointOwnerMissPayload.Owner != "data-platform" || checkpointOwnerMissPayload.Purpose != "incident-sync" || checkpointOwnerMissPayload.TotalCheckpoints != 1 || checkpointOwnerMissPayload.MatchedCheckpoints != 0 || checkpointOwnerMissPayload.Summary.TotalCheckpoints != 1 || checkpointOwnerMissPayload.Summary.MatchedCheckpoints != 0 || checkpointOwnerMissPayload.Summary.AttentionRequired || len(checkpointOwnerMissPayload.Checkpoints) != 0 {
		t.Fatalf("unexpected checkpoint owner filter miss response: %+v", checkpointOwnerMissPayload)
	}
	checkpointCaughtUpMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(checkpointCaughtUpMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	checkpointCaughtUpMetricBody := checkpointCaughtUpMetricResp.Body.String()
	for _, want := range []string{
		`gateway_policy_incident_history_checkpoint_pending_events{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_attention_required{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_status{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `",status="caught_up"} 1`,
		`gateway_policy_incident_history_checkpoint_status{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `",status="pending"} 0`,
	} {
		if !strings.Contains(checkpointCaughtUpMetricBody, want) {
			t.Fatalf("expected caught-up checkpoint metrics to contain %s, got:\n%s", want, checkpointCaughtUpMetricBody)
		}
	}

	staleHeartbeatRecord, found := api.loadGatewayPolicyIncidentHistoryCheckpoint("agent-history")
	if !found {
		t.Fatalf("expected checkpoint record before stale heartbeat check")
	}
	staleHeartbeatRecord.LastSeenAt = time.Now().UTC().Add(-30 * time.Minute)
	if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID("agent-history"), staleHeartbeatRecord); err != nil {
		t.Fatalf("failed to persist stale checkpoint heartbeat fixture: %v", err)
	}

	checkpointHeartbeatAttentionReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?attention_only=true&owner=platform-guardrails&purpose=incident-sync&heartbeat_after=15m", nil)
	checkpointHeartbeatAttentionResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointHeartbeatAttentionResp, checkpointHeartbeatAttentionReq)
	if checkpointHeartbeatAttentionResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for stale heartbeat checkpoint attention list, got %d: %s", checkpointHeartbeatAttentionResp.Code, checkpointHeartbeatAttentionResp.Body.String())
	}
	var checkpointHeartbeatAttentionPayload struct {
		AttentionOnly      bool   `json:"attention_only"`
		Owner              string `json:"owner"`
		Purpose            string `json:"purpose"`
		HeartbeatAfter     string `json:"heartbeat_after"`
		TotalCheckpoints   int    `json:"total_checkpoints"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Summary            struct {
			TotalCheckpoints              int            `json:"total_checkpoints"`
			MatchedCheckpoints            int            `json:"matched_checkpoints"`
			StatusCounts                  map[string]int `json:"status_counts"`
			HeartbeatStaleCheckpoints     int            `json:"heartbeat_stale_checkpoints"`
			HeartbeatAttentionCheckpoints int            `json:"heartbeat_attention_checkpoints"`
			MaxLastSeenAgeSeconds         int64          `json:"max_last_seen_age_seconds"`
			OldestHeartbeatConsumer       string         `json:"oldest_heartbeat_consumer"`
			AttentionRequired             bool           `json:"attention_required"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer           string   `json:"consumer"`
			Status             string   `json:"status"`
			LastSeenAgeSeconds int64    `json:"last_seen_age_seconds"`
			HeartbeatMissing   bool     `json:"heartbeat_missing"`
			HeartbeatStale     bool     `json:"heartbeat_stale"`
			AttentionRequired  bool     `json:"attention_required"`
			AttentionReasons   []string `json:"attention_reasons"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointHeartbeatAttentionResp.Body.Bytes(), &checkpointHeartbeatAttentionPayload); err != nil {
		t.Fatalf("failed to decode stale heartbeat checkpoint attention list: %v", err)
	}
	if !checkpointHeartbeatAttentionPayload.AttentionOnly || checkpointHeartbeatAttentionPayload.Owner != "platform-guardrails" || checkpointHeartbeatAttentionPayload.Purpose != "incident-sync" || checkpointHeartbeatAttentionPayload.HeartbeatAfter != "15m" || checkpointHeartbeatAttentionPayload.TotalCheckpoints != 1 || checkpointHeartbeatAttentionPayload.MatchedCheckpoints != 1 || len(checkpointHeartbeatAttentionPayload.Checkpoints) != 1 {
		t.Fatalf("unexpected stale heartbeat checkpoint attention response: %+v", checkpointHeartbeatAttentionPayload)
	}
	if checkpointHeartbeatAttentionPayload.Checkpoints[0].Consumer != "agent-history" || checkpointHeartbeatAttentionPayload.Checkpoints[0].Status != "caught_up" || checkpointHeartbeatAttentionPayload.Checkpoints[0].HeartbeatMissing || !checkpointHeartbeatAttentionPayload.Checkpoints[0].HeartbeatStale || !checkpointHeartbeatAttentionPayload.Checkpoints[0].AttentionRequired || checkpointHeartbeatAttentionPayload.Checkpoints[0].LastSeenAgeSeconds < int64((29*time.Minute).Seconds()) || len(checkpointHeartbeatAttentionPayload.Checkpoints[0].AttentionReasons) != 2 || checkpointHeartbeatAttentionPayload.Checkpoints[0].AttentionReasons[0] != "heartbeat_stale" || checkpointHeartbeatAttentionPayload.Checkpoints[0].AttentionReasons[1] != "alert_policy" {
		t.Fatalf("unexpected stale heartbeat checkpoint row: %+v", checkpointHeartbeatAttentionPayload.Checkpoints[0])
	}
	if checkpointHeartbeatAttentionPayload.Summary.TotalCheckpoints != 1 || checkpointHeartbeatAttentionPayload.Summary.MatchedCheckpoints != 1 || checkpointHeartbeatAttentionPayload.Summary.HeartbeatStaleCheckpoints != 1 || checkpointHeartbeatAttentionPayload.Summary.HeartbeatAttentionCheckpoints != 1 || checkpointHeartbeatAttentionPayload.Summary.OldestHeartbeatConsumer != "agent-history" || checkpointHeartbeatAttentionPayload.Summary.MaxLastSeenAgeSeconds < int64((29*time.Minute).Seconds()) || !checkpointHeartbeatAttentionPayload.Summary.AttentionRequired || checkpointHeartbeatAttentionPayload.Summary.StatusCounts["caught_up"] != 1 {
		t.Fatalf("unexpected stale heartbeat checkpoint summary: %+v", checkpointHeartbeatAttentionPayload.Summary)
	}
	checkpointHeartbeatMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(checkpointHeartbeatMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	checkpointHeartbeatMetricBody := checkpointHeartbeatMetricResp.Body.String()
	for _, want := range []string{
		`gateway_policy_incident_history_checkpoint_heartbeat_missing{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 0`,
		`gateway_policy_incident_history_checkpoint_heartbeat_stale{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"} 1`,
		`gateway_policy_incident_history_checkpoint_last_seen_age_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
		`gateway_policy_incident_history_checkpoint_last_seen_timestamp_seconds{consumer="agent-history",consumer_hash="` + checkpointMetricHash + `"}`,
	} {
		if !strings.Contains(checkpointHeartbeatMetricBody, want) {
			t.Fatalf("expected checkpoint heartbeat metrics to contain %s, got:\n%s", want, checkpointHeartbeatMetricBody)
		}
	}

	checkpointFleetSummaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints/summary?attention_only=true&owner=platform-guardrails&purpose=incident-sync&heartbeat_after=15m&top=1", nil)
	checkpointFleetSummaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpointSummary(checkpointFleetSummaryResp, checkpointFleetSummaryReq)
	if checkpointFleetSummaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint fleet summary, got %d: %s", checkpointFleetSummaryResp.Code, checkpointFleetSummaryResp.Body.String())
	}
	var checkpointFleetSummaryPayload struct {
		AttentionOnly      bool   `json:"attention_only"`
		Owner              string `json:"owner"`
		Purpose            string `json:"purpose"`
		HeartbeatAfter     string `json:"heartbeat_after"`
		Top                int    `json:"top"`
		TotalCheckpoints   int    `json:"total_checkpoints"`
		MatchedCheckpoints int    `json:"matched_checkpoints"`
		Summary            struct {
			HeartbeatStaleCheckpoints     int    `json:"heartbeat_stale_checkpoints"`
			HeartbeatAttentionCheckpoints int    `json:"heartbeat_attention_checkpoints"`
			OldestHeartbeatConsumer       string `json:"oldest_heartbeat_consumer"`
			AttentionRequired             bool   `json:"attention_required"`
			OwnerSummary                  []struct {
				Value                         string `json:"value"`
				Checkpoints                   int    `json:"checkpoints"`
				AttentionCheckpoints          int    `json:"attention_checkpoints"`
				HeartbeatAttentionCheckpoints int    `json:"heartbeat_attention_checkpoints"`
			} `json:"owner_summary"`
			PurposeSummary []struct {
				Value                         string `json:"value"`
				Checkpoints                   int    `json:"checkpoints"`
				AttentionCheckpoints          int    `json:"attention_checkpoints"`
				HeartbeatAttentionCheckpoints int    `json:"heartbeat_attention_checkpoints"`
			} `json:"purpose_summary"`
			AlertPolicyMatches []struct {
				Name        string   `json:"name"`
				Severity    string   `json:"severity"`
				Checkpoints int      `json:"checkpoints"`
				Reasons     []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"summary"`
		TopAlertPolicyCheckpoints []struct {
			Consumer           string `json:"consumer"`
			AlertSeverity      string `json:"alert_severity"`
			AlertPolicyMatches []struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Reasons  []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"top_alert_policy_checkpoints"`
		TopAttentionCheckpoints []struct {
			Consumer         string   `json:"consumer"`
			Status           string   `json:"status"`
			HeartbeatStale   bool     `json:"heartbeat_stale"`
			AttentionReasons []string `json:"attention_reasons"`
		} `json:"top_attention_checkpoints"`
		TopHeartbeatCheckpoints []struct {
			Consumer           string `json:"consumer"`
			HeartbeatStale     bool   `json:"heartbeat_stale"`
			LastSeenAgeSeconds int64  `json:"last_seen_age_seconds"`
		} `json:"top_heartbeat_checkpoints"`
		TopPendingCheckpoints []struct {
			Consumer string `json:"consumer"`
		} `json:"top_pending_checkpoints"`
		TopLaggingCheckpoints []struct {
			Consumer string `json:"consumer"`
		} `json:"top_lagging_checkpoints"`
	}
	if err := json.Unmarshal(checkpointFleetSummaryResp.Body.Bytes(), &checkpointFleetSummaryPayload); err != nil {
		t.Fatalf("failed to decode checkpoint fleet summary: %v", err)
	}
	if !checkpointFleetSummaryPayload.AttentionOnly || checkpointFleetSummaryPayload.Owner != "platform-guardrails" || checkpointFleetSummaryPayload.Purpose != "incident-sync" || checkpointFleetSummaryPayload.HeartbeatAfter != "15m" || checkpointFleetSummaryPayload.Top != 1 || checkpointFleetSummaryPayload.TotalCheckpoints != 1 || checkpointFleetSummaryPayload.MatchedCheckpoints != 1 {
		t.Fatalf("unexpected checkpoint fleet summary response: %+v", checkpointFleetSummaryPayload)
	}
	if checkpointFleetSummaryPayload.Summary.HeartbeatStaleCheckpoints != 1 || checkpointFleetSummaryPayload.Summary.HeartbeatAttentionCheckpoints != 1 || checkpointFleetSummaryPayload.Summary.OldestHeartbeatConsumer != "agent-history" || !checkpointFleetSummaryPayload.Summary.AttentionRequired {
		t.Fatalf("unexpected checkpoint fleet summary aggregate: %+v", checkpointFleetSummaryPayload.Summary)
	}
	if len(checkpointFleetSummaryPayload.Summary.OwnerSummary) != 1 || checkpointFleetSummaryPayload.Summary.OwnerSummary[0].Value != "platform-guardrails" || checkpointFleetSummaryPayload.Summary.OwnerSummary[0].Checkpoints != 1 || checkpointFleetSummaryPayload.Summary.OwnerSummary[0].AttentionCheckpoints != 1 || checkpointFleetSummaryPayload.Summary.OwnerSummary[0].HeartbeatAttentionCheckpoints != 1 {
		t.Fatalf("unexpected checkpoint fleet owner summary: %+v", checkpointFleetSummaryPayload.Summary.OwnerSummary)
	}
	if len(checkpointFleetSummaryPayload.Summary.PurposeSummary) != 1 || checkpointFleetSummaryPayload.Summary.PurposeSummary[0].Value != "incident-sync" || checkpointFleetSummaryPayload.Summary.PurposeSummary[0].Checkpoints != 1 || checkpointFleetSummaryPayload.Summary.PurposeSummary[0].AttentionCheckpoints != 1 || checkpointFleetSummaryPayload.Summary.PurposeSummary[0].HeartbeatAttentionCheckpoints != 1 {
		t.Fatalf("unexpected checkpoint fleet purpose summary: %+v", checkpointFleetSummaryPayload.Summary.PurposeSummary)
	}
	if len(checkpointFleetSummaryPayload.Summary.AlertPolicyMatches) != 1 || checkpointFleetSummaryPayload.Summary.AlertPolicyMatches[0].Name != "platform-incident-sync" || checkpointFleetSummaryPayload.Summary.AlertPolicyMatches[0].Severity != "critical" || checkpointFleetSummaryPayload.Summary.AlertPolicyMatches[0].Checkpoints != 1 || len(checkpointFleetSummaryPayload.Summary.AlertPolicyMatches[0].Reasons) != 1 || checkpointFleetSummaryPayload.Summary.AlertPolicyMatches[0].Reasons[0] != "heartbeat_after" {
		t.Fatalf("unexpected checkpoint fleet alert policy summary: %+v", checkpointFleetSummaryPayload.Summary.AlertPolicyMatches)
	}
	if len(checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints) != 1 || checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].Consumer != "agent-history" || checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertSeverity != "critical" || len(checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches) != 1 || checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Name != "platform-incident-sync" || checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Severity != "critical" || len(checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Reasons) != 1 || checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints[0].AlertPolicyMatches[0].Reasons[0] != "heartbeat_after" {
		t.Fatalf("unexpected checkpoint fleet alert policy top rows: %+v", checkpointFleetSummaryPayload.TopAlertPolicyCheckpoints)
	}
	if len(checkpointFleetSummaryPayload.TopAttentionCheckpoints) != 1 || checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].Consumer != "agent-history" || checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].Status != "caught_up" || !checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].HeartbeatStale || len(checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].AttentionReasons) != 2 || checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].AttentionReasons[0] != "heartbeat_stale" || checkpointFleetSummaryPayload.TopAttentionCheckpoints[0].AttentionReasons[1] != "alert_policy" {
		t.Fatalf("unexpected checkpoint fleet summary attention rows: %+v", checkpointFleetSummaryPayload.TopAttentionCheckpoints)
	}
	if len(checkpointFleetSummaryPayload.TopHeartbeatCheckpoints) != 1 || checkpointFleetSummaryPayload.TopHeartbeatCheckpoints[0].Consumer != "agent-history" || !checkpointFleetSummaryPayload.TopHeartbeatCheckpoints[0].HeartbeatStale || checkpointFleetSummaryPayload.TopHeartbeatCheckpoints[0].LastSeenAgeSeconds < int64((29*time.Minute).Seconds()) {
		t.Fatalf("unexpected checkpoint fleet summary heartbeat rows: %+v", checkpointFleetSummaryPayload.TopHeartbeatCheckpoints)
	}
	if len(checkpointFleetSummaryPayload.TopPendingCheckpoints) != 0 || len(checkpointFleetSummaryPayload.TopLaggingCheckpoints) != 0 {
		t.Fatalf("expected no pending or lagging top rows for heartbeat-only attention, got pending=%+v lagging=%+v", checkpointFleetSummaryPayload.TopPendingCheckpoints, checkpointFleetSummaryPayload.TopLaggingCheckpoints)
	}

	checkpointAttentionReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?attention_only=true", nil)
	checkpointAttentionResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointAttentionResp, checkpointAttentionReq)
	if checkpointAttentionResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint attention list, got %d: %s", checkpointAttentionResp.Code, checkpointAttentionResp.Body.String())
	}
	var checkpointAttentionPayload struct {
		AttentionOnly      bool `json:"attention_only"`
		TotalCheckpoints   int  `json:"total_checkpoints"`
		MatchedCheckpoints int  `json:"matched_checkpoints"`
		Summary            struct {
			TotalCheckpoints   int            `json:"total_checkpoints"`
			MatchedCheckpoints int            `json:"matched_checkpoints"`
			StatusCounts       map[string]int `json:"status_counts"`
			AttentionRequired  bool           `json:"attention_required"`
		} `json:"summary"`
		Checkpoints []struct {
			Consumer           string `json:"consumer"`
			AttentionRequired  bool   `json:"attention_required"`
			AlertSeverity      string `json:"alert_severity"`
			AlertPolicyMatches []struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Reasons  []string `json:"reasons"`
			} `json:"alert_policy_matches"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointAttentionResp.Body.Bytes(), &checkpointAttentionPayload); err != nil {
		t.Fatalf("failed to decode checkpoint attention list: %v", err)
	}
	if !checkpointAttentionPayload.AttentionOnly || checkpointAttentionPayload.TotalCheckpoints != 1 || checkpointAttentionPayload.MatchedCheckpoints != 1 || len(checkpointAttentionPayload.Checkpoints) != 1 || checkpointAttentionPayload.Summary.TotalCheckpoints != 1 || checkpointAttentionPayload.Summary.MatchedCheckpoints != 1 || !checkpointAttentionPayload.Summary.AttentionRequired || checkpointAttentionPayload.Summary.StatusCounts["caught_up"] != 1 {
		t.Fatalf("unexpected checkpoint attention response: %+v", checkpointAttentionPayload)
	}
	if checkpointAttentionPayload.Checkpoints[0].Consumer != "agent-history" || !checkpointAttentionPayload.Checkpoints[0].AttentionRequired || checkpointAttentionPayload.Checkpoints[0].AlertSeverity != "critical" || len(checkpointAttentionPayload.Checkpoints[0].AlertPolicyMatches) != 1 || checkpointAttentionPayload.Checkpoints[0].AlertPolicyMatches[0].Name != "platform-incident-sync" || checkpointAttentionPayload.Checkpoints[0].AlertPolicyMatches[0].Severity != "critical" || len(checkpointAttentionPayload.Checkpoints[0].AlertPolicyMatches[0].Reasons) != 1 || checkpointAttentionPayload.Checkpoints[0].AlertPolicyMatches[0].Reasons[0] != "heartbeat_after" {
		t.Fatalf("unexpected checkpoint policy attention row: %+v", checkpointAttentionPayload.Checkpoints[0])
	}

	checkpointShowReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history", nil)
	checkpointShowResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryCheckpoints(checkpointShowResp, checkpointShowReq)
	if checkpointShowResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint show, got %d: %s", checkpointShowResp.Code, checkpointShowResp.Body.String())
	}
	var checkpointShowPayload struct {
		Checkpoint       string `json:"checkpoint"`
		TotalCheckpoints int    `json:"total_checkpoints"`
		Checkpoints      []struct {
			Consumer string `json:"consumer"`
			EventID  string `json:"event_id"`
		} `json:"checkpoints"`
	}
	if err := json.Unmarshal(checkpointShowResp.Body.Bytes(), &checkpointShowPayload); err != nil {
		t.Fatalf("failed to decode checkpoint show: %v", err)
	}
	if checkpointShowPayload.Checkpoint != "agent-history" || checkpointShowPayload.TotalCheckpoints != 1 || len(checkpointShowPayload.Checkpoints) != 1 || checkpointShowPayload.Checkpoints[0].Consumer != "agent-history" || checkpointShowPayload.Checkpoints[0].EventID != assignedEventID {
		t.Fatalf("unexpected checkpoint show response: %+v", checkpointShowPayload)
	}

	checkpointResetLeaseReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/history/checkpoints/lease?checkpoint=agent-history&lease_owner=reset-worker&lease_ttl=5m", nil)
	checkpointResetLeaseResp := httptest.NewRecorder()
	api.leaseGatewayPolicyIncidentHistoryCheckpoint(checkpointResetLeaseResp, checkpointResetLeaseReq)
	if checkpointResetLeaseResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint reset lease claim, got %d: %s", checkpointResetLeaseResp.Code, checkpointResetLeaseResp.Body.String())
	}
	var checkpointResetLeasePayload struct {
		LeaseToken     string `json:"lease_token"`
		LeaseTokenHash string `json:"lease_token_hash"`
	}
	if err := json.Unmarshal(checkpointResetLeaseResp.Body.Bytes(), &checkpointResetLeasePayload); err != nil {
		t.Fatalf("failed to decode checkpoint reset lease claim: %v", err)
	}
	if checkpointResetLeasePayload.LeaseToken == "" || checkpointResetLeasePayload.LeaseTokenHash == "" {
		t.Fatalf("expected checkpoint reset lease claim to return token and hash, got %+v", checkpointResetLeasePayload)
	}

	blockedCheckpointResetReq := httptest.NewRequest(http.MethodDelete, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history&require_checkpoint_lease=true", nil)
	blockedCheckpointResetResp := httptest.NewRecorder()
	api.deleteGatewayPolicyIncidentHistoryCheckpoint(blockedCheckpointResetResp, blockedCheckpointResetReq)
	if blockedCheckpointResetResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for strict checkpoint reset without lease token, got %d: %s", blockedCheckpointResetResp.Code, blockedCheckpointResetResp.Body.String())
	}

	checkpointResetReq := httptest.NewRequest(http.MethodDelete, "/api/v1/gateway/policy-incidents/history/checkpoints?checkpoint=agent-history&require_checkpoint_lease=true&lease_token="+url.QueryEscape(checkpointResetLeasePayload.LeaseToken), nil)
	checkpointResetResp := httptest.NewRecorder()
	api.deleteGatewayPolicyIncidentHistoryCheckpoint(checkpointResetResp, checkpointResetReq)
	if checkpointResetResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for checkpoint reset, got %d: %s", checkpointResetResp.Code, checkpointResetResp.Body.String())
	}
	var checkpointResetRaw map[string]interface{}
	if err := json.Unmarshal(checkpointResetResp.Body.Bytes(), &checkpointResetRaw); err != nil {
		t.Fatalf("failed to decode checkpoint reset map: %v", err)
	}
	if _, ok := checkpointResetRaw["lease_token"]; ok {
		t.Fatalf("checkpoint reset response must not expose raw lease_token: %v", checkpointResetRaw)
	}
	var checkpointResetPayload struct {
		Checkpoint             string `json:"checkpoint"`
		Found                  bool   `json:"found"`
		Removed                bool   `json:"removed"`
		RequireCheckpointLease bool   `json:"require_checkpoint_lease"`
		Force                  bool   `json:"force"`
		EventID                string `json:"event_id"`
		CheckpointLease        struct {
			Checkpoint                string `json:"checkpoint"`
			AdvanceAllowed            bool   `json:"advance_allowed"`
			LeaseRequired             bool   `json:"lease_required"`
			LeaseRequirementSatisfied bool   `json:"lease_requirement_satisfied"`
			LeaseTokenProvided        bool   `json:"lease_token_provided"`
			LeaseTokenMatches         bool   `json:"lease_token_matches"`
			LeaseActive               bool   `json:"lease_active"`
			LeaseTokenHash            string `json:"lease_token_hash"`
			BlockedReason             string `json:"blocked_reason"`
		} `json:"checkpoint_lease"`
	}
	if err := json.Unmarshal(checkpointResetResp.Body.Bytes(), &checkpointResetPayload); err != nil {
		t.Fatalf("failed to decode checkpoint reset: %v", err)
	}
	if checkpointResetPayload.Checkpoint != "agent-history" || !checkpointResetPayload.Found || !checkpointResetPayload.Removed || !checkpointResetPayload.RequireCheckpointLease || checkpointResetPayload.Force || checkpointResetPayload.EventID != assignedEventID || checkpointResetPayload.CheckpointLease.Checkpoint != "agent-history" || !checkpointResetPayload.CheckpointLease.AdvanceAllowed || !checkpointResetPayload.CheckpointLease.LeaseRequired || !checkpointResetPayload.CheckpointLease.LeaseRequirementSatisfied || !checkpointResetPayload.CheckpointLease.LeaseTokenProvided || !checkpointResetPayload.CheckpointLease.LeaseTokenMatches || !checkpointResetPayload.CheckpointLease.LeaseActive || checkpointResetPayload.CheckpointLease.LeaseTokenHash != checkpointResetLeasePayload.LeaseTokenHash || checkpointResetPayload.CheckpointLease.BlockedReason != "" {
		t.Fatalf("unexpected checkpoint reset response: %+v", checkpointResetPayload)
	}
	checkpointResetMetricResp := httptest.NewRecorder()
	collector.ServeHTTP(checkpointResetMetricResp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(checkpointResetMetricResp.Body.String(), `gateway_policy_incident_history_checkpoint_pending_events{consumer="agent-history"`) {
		t.Fatalf("expected checkpoint reset to clear checkpoint metrics, got:\n%s", checkpointResetMetricResp.Body.String())
	}
	if strings.Contains(checkpointResetMetricResp.Body.String(), `gateway_policy_incident_history_checkpoint_last_seen_timestamp_seconds{consumer="agent-history"`) {
		t.Fatalf("expected checkpoint reset to clear checkpoint heartbeat metrics, got:\n%s", checkpointResetMetricResp.Body.String())
	}
	checkpointRecords, err = store.ListJSONRecords(AdminCollectionPolicyIncidentHistoryCheckpoints)
	if err != nil {
		t.Fatalf("failed to list policy incident history checkpoint records after reset: %v", err)
	}
	if len(checkpointRecords) != 0 {
		t.Fatalf("expected checkpoint records to be removed after reset, got %d", len(checkpointRecords))
	}

	filteredHistoryValues := url.Values{}
	filteredHistoryValues.Set("action", "assigned")
	filteredHistoryValues.Set("actor", "ops-lead")
	filteredHistoryValues.Set("since", historySince.Format(time.RFC3339Nano))
	filteredHistoryValues.Set("after_event_id", openedEventID)
	filteredHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/"+incidentID+"/history?"+filteredHistoryValues.Encode(), nil)
	filteredHistoryReq = mux.SetURLVars(filteredHistoryReq, map[string]string{"id": incidentID})
	filteredHistoryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistory(filteredHistoryResp, filteredHistoryReq)
	if filteredHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for filtered incident history, got %d: %s", filteredHistoryResp.Code, filteredHistoryResp.Body.String())
	}
	var filteredHistoryPayload struct {
		Action        string    `json:"action"`
		Actor         string    `json:"actor"`
		AfterEventID  string    `json:"after_event_id"`
		CursorFound   bool      `json:"cursor_found"`
		NextCursor    string    `json:"next_cursor"`
		HasMore       bool      `json:"has_more"`
		Since         time.Time `json:"since"`
		MatchedEvents int       `json:"matched_events"`
		TotalEvents   int       `json:"total_events"`
		Events        []struct {
			EventID string `json:"event_id"`
			Action  string `json:"action"`
			Actor   string `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal(filteredHistoryResp.Body.Bytes(), &filteredHistoryPayload); err != nil {
		t.Fatalf("failed to decode filtered incident history: %v", err)
	}
	if filteredHistoryPayload.Action != "assigned" || filteredHistoryPayload.Actor != "ops-lead" || filteredHistoryPayload.AfterEventID != openedEventID || filteredHistoryPayload.CursorFound || filteredHistoryPayload.NextCursor != assignedEventID || filteredHistoryPayload.HasMore || filteredHistoryPayload.Since.IsZero() || filteredHistoryPayload.MatchedEvents != 1 || filteredHistoryPayload.TotalEvents != 1 || len(filteredHistoryPayload.Events) != 1 || filteredHistoryPayload.Events[0].EventID != assignedEventID || filteredHistoryPayload.Events[0].Action != "assigned" || filteredHistoryPayload.Events[0].Actor != "ops-lead" {
		t.Fatalf("unexpected filtered incident history response: %+v", filteredHistoryPayload)
	}

	globalHistoryValues := url.Values{}
	globalHistoryValues.Set("action", "assigned")
	globalHistoryValues.Set("service_name", "agent")
	globalHistoryValues.Set("route_path", "/ai/chat")
	globalHistoryValues.Set("reason", "request_content_policy")
	globalHistoryValues.Set("assignee", "platform-guardrails")
	globalHistoryValues.Set("after_event_id", openedEventID)
	globalHistoryValues.Set("since", historySince.Format(time.RFC3339Nano))
	globalHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history?"+globalHistoryValues.Encode(), nil)
	globalHistoryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistoryIndex(globalHistoryResp, globalHistoryReq)
	if globalHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for global incident history, got %d: %s", globalHistoryResp.Code, globalHistoryResp.Body.String())
	}
	var globalHistoryPayload struct {
		IncidentID    string `json:"incident_id"`
		Action        string `json:"action"`
		ServiceName   string `json:"service_name"`
		RoutePath     string `json:"route_path"`
		Reason        string `json:"reason"`
		Assignee      string `json:"assignee"`
		AfterEventID  string `json:"after_event_id"`
		CursorFound   bool   `json:"cursor_found"`
		NextCursor    string `json:"next_cursor"`
		MatchedEvents int    `json:"matched_events"`
		TotalEvents   int    `json:"total_events"`
		Events        []struct {
			EventID     string `json:"event_id"`
			IncidentID  string `json:"incident_id"`
			Action      string `json:"action"`
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
			Reason      string `json:"reason"`
			Assignee    string `json:"assignee"`
		} `json:"events"`
	}
	if err := json.Unmarshal(globalHistoryResp.Body.Bytes(), &globalHistoryPayload); err != nil {
		t.Fatalf("failed to decode global incident history: %v", err)
	}
	if globalHistoryPayload.IncidentID != "" || globalHistoryPayload.Action != "assigned" || globalHistoryPayload.ServiceName != "agent" || globalHistoryPayload.RoutePath != "/ai/chat" || globalHistoryPayload.Reason != "request_content_policy" || globalHistoryPayload.Assignee != "platform-guardrails" || globalHistoryPayload.AfterEventID != openedEventID || globalHistoryPayload.CursorFound || globalHistoryPayload.NextCursor != assignedEventID || globalHistoryPayload.MatchedEvents != 1 || globalHistoryPayload.TotalEvents != 1 || len(globalHistoryPayload.Events) != 1 {
		t.Fatalf("unexpected global incident history response: %+v", globalHistoryPayload)
	}
	if globalHistoryPayload.Events[0].EventID != assignedEventID || globalHistoryPayload.Events[0].IncidentID != incidentID || globalHistoryPayload.Events[0].Action != "assigned" || globalHistoryPayload.Events[0].ServiceName != "agent" || globalHistoryPayload.Events[0].RoutePath != "/ai/chat" || globalHistoryPayload.Events[0].Reason != "request_content_policy" || globalHistoryPayload.Events[0].Assignee != "platform-guardrails" {
		t.Fatalf("unexpected global incident history event: %+v", globalHistoryPayload.Events[0])
	}

	globalHistorySummaryValues := url.Values{}
	globalHistorySummaryValues.Set("service_name", "agent")
	globalHistorySummaryValues.Set("assignee", "platform-guardrails")
	globalHistorySummaryValues.Set("after_event_id", openedEventID)
	globalHistorySummaryValues.Set("since", historySince.Format(time.RFC3339Nano))
	globalHistorySummaryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/history/summary?"+globalHistorySummaryValues.Encode(), nil)
	globalHistorySummaryResp := httptest.NewRecorder()
	api.getGatewayPolicyIncidentHistorySummary(globalHistorySummaryResp, globalHistorySummaryReq)
	if globalHistorySummaryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for global incident history summary, got %d: %s", globalHistorySummaryResp.Code, globalHistorySummaryResp.Body.String())
	}
	var globalHistorySummaryPayload struct {
		HistoryStoreConfigured bool   `json:"history_store_configured"`
		ServiceName            string `json:"service_name"`
		Assignee               string `json:"assignee"`
		AfterEventID           string `json:"after_event_id"`
		NextCursor             string `json:"next_cursor"`
		MatchedEvents          int    `json:"matched_events"`
		TotalEvents            int    `json:"total_events"`
		DistinctIncidents      int    `json:"distinct_incidents"`
		ByAction               []struct {
			Value string `json:"value"`
			Count int    `json:"count"`
		} `json:"by_action"`
		ByAssignee []struct {
			Value string `json:"value"`
			Count int    `json:"count"`
		} `json:"by_assignee"`
		Incidents []struct {
			IncidentID   string `json:"incident_id"`
			EventCount   int    `json:"event_count"`
			ServiceName  string `json:"service_name"`
			RoutePath    string `json:"route_path"`
			Reason       string `json:"reason"`
			LastAction   string `json:"last_action"`
			LastAssignee string `json:"last_assignee"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(globalHistorySummaryResp.Body.Bytes(), &globalHistorySummaryPayload); err != nil {
		t.Fatalf("failed to decode global incident history summary: %v", err)
	}
	if !globalHistorySummaryPayload.HistoryStoreConfigured || globalHistorySummaryPayload.ServiceName != "agent" || globalHistorySummaryPayload.Assignee != "platform-guardrails" || globalHistorySummaryPayload.AfterEventID != openedEventID || globalHistorySummaryPayload.NextCursor != assignedEventID || globalHistorySummaryPayload.MatchedEvents != 1 || globalHistorySummaryPayload.TotalEvents != 1 || globalHistorySummaryPayload.DistinctIncidents != 1 || len(globalHistorySummaryPayload.Incidents) != 1 {
		t.Fatalf("unexpected global incident history summary response: %+v", globalHistorySummaryPayload)
	}
	if len(globalHistorySummaryPayload.ByAction) != 1 || globalHistorySummaryPayload.ByAction[0].Value != "assigned" || globalHistorySummaryPayload.ByAction[0].Count != 1 {
		t.Fatalf("unexpected global incident history summary action buckets: %+v", globalHistorySummaryPayload.ByAction)
	}
	if len(globalHistorySummaryPayload.ByAssignee) != 1 || globalHistorySummaryPayload.ByAssignee[0].Value != "platform-guardrails" || globalHistorySummaryPayload.ByAssignee[0].Count != 1 {
		t.Fatalf("unexpected global incident history summary assignee buckets: %+v", globalHistorySummaryPayload.ByAssignee)
	}
	if globalHistorySummaryPayload.Incidents[0].IncidentID != incidentID || globalHistorySummaryPayload.Incidents[0].EventCount != 1 || globalHistorySummaryPayload.Incidents[0].ServiceName != "agent" || globalHistorySummaryPayload.Incidents[0].RoutePath != "/ai/chat" || globalHistorySummaryPayload.Incidents[0].Reason != "request_content_policy" || globalHistorySummaryPayload.Incidents[0].LastAction != "assigned" || globalHistorySummaryPayload.Incidents[0].LastAssignee != "platform-guardrails" {
		t.Fatalf("unexpected global incident history summary incident rollup: %+v", globalHistorySummaryPayload.Incidents[0])
	}

	restartedAPI := NewManagementAPI(gw, logging.NewLogger(false), nil, WithAdminStore(store), WithBackgroundWorkers(false))
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents?assigned_to=platform-guardrails", nil)
	listResp := httptest.NewRecorder()
	restartedAPI.getGatewayPolicyIncidents(listResp, listReq)
	if listResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for restarted incident list, got %d: %s", listResp.Code, listResp.Body.String())
	}
	var payload struct {
		TotalIncidents int `json:"total_incidents"`
		AssignedCount  int `json:"assigned_count"`
		Incidents      []struct {
			IncidentID     string `json:"incident_id"`
			Assigned       bool   `json:"assigned"`
			AssignedTo     string `json:"assigned_to"`
			AssignedBy     string `json:"assigned_by"`
			AssignmentNote string `json:"assignment_note"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(listResp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode restarted incident list: %v", err)
	}
	if payload.TotalIncidents != 1 || payload.AssignedCount != 1 || len(payload.Incidents) != 1 || payload.Incidents[0].IncidentID != incidentID || !payload.Incidents[0].Assigned || payload.Incidents[0].AssignedTo != "platform-guardrails" || payload.Incidents[0].AssignedBy != "ops-lead" || payload.Incidents[0].AssignmentNote != "persisted owner" {
		t.Fatalf("expected restarted API to load persisted assigned incident, got %+v", payload)
	}

	_, _, _, persistence := restartedAPI.updateGatewayPolicyAlertIncidentState(nil, time.Now().UTC())
	if !persistence.Configured || !persistence.persisted() || persistence.SavedCount != 0 || persistence.RemovedCount != 1 || persistence.FailedCount != 0 {
		t.Fatalf("expected resolution to report one removed persisted incident, got %+v", persistence)
	}
	records, err = store.ListJSONRecords(AdminCollectionPolicyIncidents)
	if err != nil {
		t.Fatalf("failed to list policy incident records after resolution: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected resolved policy incident record to be removed, got %d records", len(records))
	}

	resolvedHistoryReq := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/policy-incidents/"+incidentID+"/history?limit=2", nil)
	resolvedHistoryReq = mux.SetURLVars(resolvedHistoryReq, map[string]string{"id": incidentID})
	resolvedHistoryResp := httptest.NewRecorder()
	restartedAPI.getGatewayPolicyIncidentHistory(resolvedHistoryResp, resolvedHistoryReq)
	if resolvedHistoryResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for resolved incident history, got %d: %s", resolvedHistoryResp.Code, resolvedHistoryResp.Body.String())
	}
	var resolvedHistoryPayload struct {
		TotalEvents int `json:"total_events"`
		Limit       int `json:"limit"`
		Events      []struct {
			Action string `json:"action"`
			Event  string `json:"event"`
		} `json:"events"`
	}
	if err := json.Unmarshal(resolvedHistoryResp.Body.Bytes(), &resolvedHistoryPayload); err != nil {
		t.Fatalf("failed to decode resolved incident history: %v", err)
	}
	if resolvedHistoryPayload.Limit != 2 || resolvedHistoryPayload.TotalEvents != 2 || len(resolvedHistoryPayload.Events) != 2 {
		t.Fatalf("expected limited resolved incident history, got %+v", resolvedHistoryPayload)
	}
	if resolvedHistoryPayload.Events[0].Action != "assigned" || resolvedHistoryPayload.Events[1].Action != "resolved" || resolvedHistoryPayload.Events[1].Event != "gateway.policy_alert_resolved" {
		t.Fatalf("unexpected limited resolved history events: %+v", resolvedHistoryPayload.Events)
	}
}

func TestSnoozeGatewayPolicyIncidentUpdatesStateAndSuppressesNotify(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		SnoozedBy  string
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozedBy:  strings.TrimSpace(fmt.Sprint(data["snoozed_by"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.policy_alert_snoozed",
					"gateway.policy_alert_digest",
					"gateway.policy_alert",
				},
			}},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	base := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-30*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-20*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	summary := gw.PolicyAlertSummaryAt(base, 5*time.Minute, 3)
	api.updateGatewayPolicyAlertIncidentState(summary.Alerts, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.policyAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created policy incident id")
	}

	body := strings.NewReader(`{"reviewer":"policy-owner","duration":"15m","note":"muting while canary is active"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-incidents/"+incidentID+"/snooze", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.snoozeGatewayPolicyIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var snoozePayload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID string `json:"incident_id"`
			Snoozed    bool   `json:"snoozed"`
			SnoozedBy  string `json:"snoozed_by"`
			SnoozeNote string `json:"snooze_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &snoozePayload); err != nil {
		t.Fatalf("failed to decode snooze response: %v", err)
	}
	if !snoozePayload.Success || snoozePayload.Data.IncidentID != incidentID || !snoozePayload.Data.Snoozed || snoozePayload.Data.SnoozedBy != "policy-owner" || snoozePayload.Data.SnoozeNote != "muting while canary is active" {
		t.Fatalf("unexpected snooze response payload: %+v", snoozePayload)
	}

	received = received[:0]
	notifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/policy-alerts/notify?window=5m&min_count=3", nil)
	notifyResp := httptest.NewRecorder()
	api.notifyGatewayPolicyAlerts(notifyResp, notifyReq)

	if notifyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from notify, got %d: %s", notifyResp.Code, notifyResp.Body.String())
	}
	var notifyPayload struct {
		TotalAlerts      int `json:"total_alerts"`
		DigestDeliveries int `json:"digest_deliveries"`
		AlertDeliveries  int `json:"alert_deliveries"`
	}
	if err := json.Unmarshal(notifyResp.Body.Bytes(), &notifyPayload); err != nil {
		t.Fatalf("failed to decode notify response: %v", err)
	}
	if notifyPayload.TotalAlerts != 0 || notifyPayload.DigestDeliveries != 0 || notifyPayload.AlertDeliveries != 0 {
		t.Fatalf("expected snoozed incident to suppress policy alert notifications, got %+v", notifyPayload)
	}
	if len(received) != 0 {
		t.Fatalf("expected no policy alert webhooks while snoozed, got %+v", received)
	}
}

func TestNotifyGatewayLimitAlertsEmitsDigestAndAlertEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_alert_digest", "gateway.limit_alert"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-2*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected 2 notification events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "gateway.limit_alert_digest") || !strings.Contains(strings.Join(receivedEvents, ","), "gateway.limit_alert") {
		t.Fatalf("expected gateway.limit_alert_digest and gateway.limit_alert events, got %v", receivedEvents)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 persisted delivery records, got %d", len(deliveries))
	}
}

func TestNotifyGatewayLimitAlertsHonorsWebhookTypeSeverityAndCooldown(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 6)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["severity"]))+":"+strings.TrimSpace(fmt.Sprint(data["limit_type"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:                  "limit-escalation",
					URL:                   server.URL,
					Events:                []string{"gateway.limit_alert"},
					MinLimitAlertSeverity: "elevated",
					LimitAlertTypes:       []string{"concurrency_queue_full"},
					LimitAlertCooldown:    "1h",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, now.Add(-2*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-alerts/notify?window=5m&min_count=3", nil)

	resp := httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_alert:elevated:concurrency_queue_full" {
		t.Fatalf("expected one elevated queue-full limit alert, got %v", received)
	}

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate limit alert, got %v", received)
	}

	for i := 0; i < 9; i++ {
		gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, time.Now().UTC())
	}
	resp = httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected third notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 2 || received[1] != "gateway.limit_alert:critical:concurrency_queue_full" {
		t.Fatalf("expected critical limit alert to bypass cooldown, got %v", received)
	}
}

func TestNotifyGatewayLimitClassAlertsEmitsDigestAndAlertEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_class_alert_digest", "gateway.limit_class_alert"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{
					{
						Path:    "/ai/chat",
						Methods: []string{"POST"},
						Backends: []config.Backend{
							{URLPattern: "/"},
						},
					},
				},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, now.Add(-2*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected 2 notification events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "gateway.limit_class_alert_digest") || !strings.Contains(strings.Join(receivedEvents, ","), "gateway.limit_class_alert") {
		t.Fatalf("expected gateway.limit_class_alert_digest and gateway.limit_class_alert events, got %v", receivedEvents)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 persisted delivery records, got %d", len(deliveries))
	}
}

func TestNotifyGatewayLimitAlertsHonorsBucketAwareWebhookRoutingAndCooldown(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 6)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received,
			strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_id"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["key_type"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_class"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					LimitAlertPolicy: &config.RouteLimitAlertPolicyConfig{
						GroupBy: "bucket",
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:                    "tenant-buckets",
					URL:                     server.URL,
					Events:                  []string{"gateway.limit_alert"},
					MinLimitAlertSeverity:   "warning",
					LimitAlertTypes:         []string{"concurrency_queue_full"},
					LimitAlertKeyTypes:      []string{"jwt_sub"},
					LimitAlertBucketIDRegex: "^jwt_sub:",
					LimitAlertCooldown:      "1h",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-1*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "api_key", "header:key-1", 0, now.Add(-90*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "api_key", "header:key-1", 0, now.Add(-30*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-alerts/notify?window=5m&min_count=2", nil)

	resp := httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 2 {
		t.Fatalf("expected two jwt_sub bucket deliveries, got %v", received)
	}
	if received[0] == received[1] {
		t.Fatalf("expected distinct bucket deliveries, got %v", received)
	}

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 2 {
		t.Fatalf("expected cooldown to suppress duplicate per-bucket alerts, got %v", received)
	}
}

func TestNotifyGatewayLimitAlertsAppliesNamedWebhookProfile(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received,
			strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_id"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["key_type"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_class"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					LimitAlertPolicy: &config.RouteLimitAlertPolicyConfig{
						GroupBy: "bucket",
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"vip-jwt": {
					MinLimitAlertSeverity:   "warning",
					LimitAlertTypes:         []string{"concurrency_queue_full"},
					LimitAlertKeyTypes:      []string{"jwt_sub"},
					LimitAlertBucketClasses: []string{"vip-jwt"},
					LimitAlertCooldown:      "1h",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:              "vip-jwt-target",
					URL:               server.URL,
					Events:            []string{"gateway.limit_alert"},
					LimitAlertProfile: "vip-jwt",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-2*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-90*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "api_key", "header:key-1", 0, now.Add(-75*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "api_key", "header:key-1", 0, now.Add(-30*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-alerts/notify?window=5m&min_count=2", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 {
		t.Fatalf("expected one delivery from named limiter profile, got %v", received)
	}
	if !strings.Contains(received[0], "gateway.limit_alert:") || !strings.Contains(received[0], ":jwt_sub:vip-jwt") {
		t.Fatalf("expected jwt_sub bucket delivery from named profile, got %v", received)
	}
}

func TestReconcileGatewayLimitAlertNotificationsAutoEmitsAndHonorsInterval(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 6)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload struct {
			Event string `json:"event"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, payload.Event)
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				LimitAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					OnlyOnChange:            true,
					Window:                  "5m",
					MinCount:                3,
					MinSeverity:             "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_alert_digest", "gateway.limit_alert"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitAlertNotifications(base)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected digest plus one alert on first reconcile, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.reconcileGatewayLimitAlertNotifications(base.Add(30 * time.Second))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected min interval to suppress duplicate notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestReconcileGatewayLimitAlertNotificationsEmitsLifecycleEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		Severity   string
		Previous   string
	}
	received := make([]webhookRecord, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			Severity:   strings.TrimSpace(fmt.Sprint(data["severity"])),
			Previous:   strings.TrimSpace(fmt.Sprint(data["previous_severity"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				LimitAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:     true,
					Interval:    "1m",
					Window:      "5m",
					MinCount:    3,
					MinSeverity: "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL: server.URL,
					Events: []string{
						"gateway.limit_alert_opened",
						"gateway.limit_alert_stage_changed",
						"gateway.limit_alert_resolved",
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitAlertNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_alert_opened" || strings.TrimSpace(received[0].IncidentID) == "" || received[0].Severity != "elevated" {
		t.Fatalf("expected opened limit incident event, got %+v", received)
	}
	incidentID := received[0].IncidentID

	for i := 0; i < 9; i++ {
		gw.RecordRouteLimitHitForTest(route, "concurrency_queue_full", "jwt_sub", 0, base.Add(90*time.Second))
	}
	api.reconcileGatewayLimitAlertNotifications(base.Add(2 * time.Minute))
	if len(received) != 2 || received[1].Event != "gateway.limit_alert_stage_changed" || received[1].Previous != "elevated" || received[1].Severity != "critical" || received[1].IncidentID != incidentID {
		t.Fatalf("expected limit alert stage change for same incident, got %+v", received)
	}

	api.reconcileGatewayLimitAlertNotifications(base.Add(10 * time.Minute))
	if len(received) != 3 || received[2].Event != "gateway.limit_alert_resolved" || received[2].IncidentID != incidentID {
		t.Fatalf("expected resolved limit incident event, got %+v", received)
	}
}

func TestReconcileGatewayLimitAlertNotificationsSplitsBucketScopedIncidents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		BucketID   string
	}
	received := make([]webhookRecord, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			BucketID:   strings.TrimSpace(fmt.Sprint(data["bucket_id"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					ConcurrencyLimitPolicy: &config.ConcurrencyLimitPolicyConfig{
						MaxInFlight: 4,
						KeyBy:       "jwt_sub",
					},
					LimitAlertPolicy: &config.RouteLimitAlertPolicyConfig{
						MinCount: 2,
						GroupBy:  "bucket",
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				LimitAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:     true,
					Interval:    "1m",
					Window:      "5m",
					MinCount:    2,
					MinSeverity: "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_alert_opened"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "tenant-a", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "tenant-a", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "tenant-b", 0, base.Add(-15*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "tenant-b", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitAlertNotifications(base)
	if len(received) != 2 {
		t.Fatalf("expected two opened limit incidents, got %+v", received)
	}
	if received[0].Event != "gateway.limit_alert_opened" || received[1].Event != "gateway.limit_alert_opened" {
		t.Fatalf("expected opened events, got %+v", received)
	}
	if received[0].IncidentID == "" || received[1].IncidentID == "" || received[0].IncidentID == received[1].IncidentID {
		t.Fatalf("expected distinct incident ids, got %+v", received)
	}
	if received[0].BucketID == "" || received[1].BucketID == "" || received[0].BucketID == received[1].BucketID {
		t.Fatalf("expected distinct bucket ids, got %+v", received)
	}
}

func TestReconcileGatewayLimitClassAlertNotificationsAutoEmitsAndHonorsInterval(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					OnlyOnChange:            true,
					Window:                  "5m",
					MinCount:                3,
					MinSeverity:             "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_class_alert_digest", "gateway.limit_class_alert"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 from notify-limit-class-alerts, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected digest plus one class alert on first reconcile, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.queueDigestNotifyMu.Lock()
	api.lastLimitClassAlertNotificationAt = base
	api.queueDigestNotifyMu.Unlock()
	api.reconcileGatewayLimitClassAlertNotifications(base.Add(30 * time.Second))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected min interval to suppress duplicate class notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestReconcileGatewayLimitClassAlertNotificationsHonorsDetailedMinBucketClassPriority(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event                string
		Count                int
		SummarizedCount      int
		SummarizedByClassLen int
		TopSummarizedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if alerts, ok := data["alerts"].([]interface{}); ok {
			count = len(alerts)
		}
		summarizedCount := 0
		if value, ok := data["summarized_class_alert_count"]; ok {
			summarizedCount = intValue(value)
		}
		summarizedByClassLen := 0
		topSummarizedClass := ""
		if summarized, ok := data["summarized_class_alerts_by_class"].([]interface{}); ok {
			summarizedByClassLen = len(summarized)
			if len(summarized) > 0 {
				if entry, ok := summarized[0].(map[string]interface{}); ok {
					topSummarizedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:                strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:                count,
			SummarizedCount:      summarizedCount,
			SummarizedByClassLen: summarizedByClassLen,
			TopSummarizedClass:   topSummarizedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"standard-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^std-",
					Priority:    1,
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "5m",
					MinCount:                       3,
					MinSeverity:                    "warning",
					DetailedMinBucketClassPriority: 5,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_class_alert_digest", "gateway.limit_class_alert"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	for _, bucket := range []string{"vip-a", "vip-b", "vip-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, base.Add(-20*time.Second))
	}
	for _, bucket := range []string{"std-a", "std-b", "std-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, base.Add(-10*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitClassAlertNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two class alerts, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_alert_digest" || digest.Count != 1 || digest.SummarizedCount != 1 || digest.SummarizedByClassLen != 1 || digest.TopSummarizedClass != "standard-jwt" {
		t.Fatalf("expected digest to keep one detailed class alert and summarize one lower-priority class, got %+v", digest)
	}
}

func TestReconcileGatewayLimitClassAlertNotificationsHonorsDetailedMaxBucketClasses(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event                string
		Count                int
		SummarizedCount      int
		SummarizedByClassLen int
		TopSummarizedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if alerts, ok := data["alerts"].([]interface{}); ok {
			count = len(alerts)
		}
		summarizedCount := 0
		if value, ok := data["summarized_class_alert_count"]; ok {
			summarizedCount = intValue(value)
		}
		summarizedByClassLen := 0
		topSummarizedClass := ""
		if summarized, ok := data["summarized_class_alerts_by_class"].([]interface{}); ok {
			summarizedByClassLen = len(summarized)
			if len(summarized) > 0 {
				if entry, ok := summarized[0].(map[string]interface{}); ok {
					topSummarizedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:                strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:                count,
			SummarizedCount:      summarizedCount,
			SummarizedByClassLen: summarizedByClassLen,
			TopSummarizedClass:   topSummarizedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"gold-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^gold-",
					Priority:    7,
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "5m",
					MinCount:                       3,
					MinSeverity:                    "warning",
					DetailedMinBucketClassPriority: 5,
					DetailedMaxBucketClasses:       1,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.limit_class_alert_digest", "gateway.limit_class_alert"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	for _, bucket := range []string{"vip-a", "vip-b", "vip-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, base.Add(-20*time.Second))
	}
	for _, bucket := range []string{"gold-a", "gold-b", "gold-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, base.Add(-10*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitClassAlertNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two class alerts, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_alert_digest" || digest.Count != 1 || digest.SummarizedCount != 1 || digest.SummarizedByClassLen != 1 || digest.TopSummarizedClass != "gold-jwt" {
		t.Fatalf("expected digest quota to keep only the top class detailed and summarize the next class, got %+v", digest)
	}
}

func TestNotifyGatewayLimitClassAlertsShapesDigestPerWebhookBudget(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count           int
		SummarizedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_alert_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if alerts, ok := data["alerts"].([]interface{}); ok {
				count = len(alerts)
			}
			views = append(views, digestView{
				Count:           count,
				SummarizedCount: intValue(data["summarized_class_alert_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_alert_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if alerts, ok := data["alerts"].([]interface{}); ok {
				count = len(alerts)
			}
			views = append(views, digestView{
				Count:           count,
				SummarizedCount: intValue(data["summarized_class_alert_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"top-one": {LimitClassDigestMaxBucketClasses: 1},
				"top-two": {LimitClassDigestMaxBucketClasses: 2},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_alert_digest"}, LimitAlertProfile: "top-one"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_alert_digest"}, LimitAlertProfile: "top-two"},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	for _, bucket := range []string{"vip-a", "vip-b", "vip-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-20*time.Second))
	}
	for _, bucket := range []string{"gold-a", "gold-b", "gold-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-10*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].SummarizedCount != 1 {
		t.Fatalf("expected top-one receiver to get one detailed class and one summarized class, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].SummarizedCount != 0 {
		t.Fatalf("expected top-two receiver to get both detailed classes, got %+v", views[1])
	}
}

func TestNotifyGatewayLimitClassAlertsShapesDigestPerWebhookSeverity(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count           int
		SummarizedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_alert_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if alerts, ok := data["alerts"].([]interface{}); ok {
				count = len(alerts)
			}
			views = append(views, digestView{
				Count:           count,
				SummarizedCount: intValue(data["summarized_class_alert_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_alert_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if alerts, ok := data["alerts"].([]interface{}); ok {
				count = len(alerts)
			}
			views = append(views, digestView{
				Count:           count,
				SummarizedCount: intValue(data["summarized_class_alert_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"critical-only": {LimitClassDigestMinSeverity: "critical"},
				"warning-plus":  {LimitClassDigestMinSeverity: "warning"},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_alert_digest"}, LimitAlertProfile: "critical-only"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_alert_digest"}, LimitAlertProfile: "warning-plus"},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	for _, bucket := range []string{"vip-a", "vip-b", "vip-c", "vip-d", "vip-e", "vip-f", "vip-g", "vip-h", "vip-i", "vip-j", "vip-k", "vip-l"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-20*time.Second))
	}
	for _, bucket := range []string{"gold-a", "gold-b", "gold-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-10*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook severity-shaped digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].SummarizedCount != 1 {
		t.Fatalf("expected critical-only receiver to keep only the critical class detailed, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].SummarizedCount != 0 {
		t.Fatalf("expected warning-plus receiver to keep both classes detailed, got %+v", views[1])
	}
}

func TestReconcileGatewayLimitClassAlertNotificationsEmitsLifecycleEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		Severity   string
		Previous   string
	}
	received := make([]webhookRecord, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			Severity:   strings.TrimSpace(fmt.Sprint(data["severity"])),
			Previous:   strings.TrimSpace(fmt.Sprint(data["previous_severity"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:     true,
					Interval:    "1m",
					Window:      "5m",
					MinCount:    3,
					MinSeverity: "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL: server.URL,
					Events: []string{
						"gateway.limit_class_alert_opened",
						"gateway.limit_class_alert_stage_changed",
						"gateway.limit_class_alert_resolved",
					},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayLimitClassAlertNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_alert_opened" || strings.TrimSpace(received[0].IncidentID) == "" || received[0].Severity != "elevated" {
		t.Fatalf("expected opened limit class incident event, got %+v", received)
	}
	incidentID := received[0].IncidentID

	for i := 0; i < 9; i++ {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-z", 0, base.Add(90*time.Second))
	}
	api.reconcileGatewayLimitClassAlertNotifications(base.Add(2 * time.Minute))
	if len(received) != 2 || received[1].Event != "gateway.limit_class_alert_stage_changed" || received[1].Previous != "elevated" || received[1].Severity != "critical" || received[1].IncidentID != incidentID {
		t.Fatalf("expected limit class alert stage change for same incident, got %+v", received)
	}

	api.reconcileGatewayLimitClassAlertNotifications(base.Add(10 * time.Minute))
	if len(received) != 3 || received[2].Event != "gateway.limit_class_alert_resolved" || received[2].IncidentID != incidentID {
		t.Fatalf("expected resolved limit class incident event, got %+v", received)
	}
}

func TestNotifyGatewayLimitClassAlertsHonorsWebhookClassFiltersAndCooldown(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 6)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["severity"]))+":"+strings.TrimSpace(fmt.Sprint(data["bucket_class"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:                     server.URL,
					Events:                  []string{"gateway.limit_class_alert"},
					MinLimitAlertSeverity:   "elevated",
					LimitAlertBucketClasses: []string{"vip-jwt"},
					LimitAlertCooldown:      "30m",
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, now.Add(-4*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, now.Add(-3*time.Minute))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, now.Add(-2*time.Minute))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_alert:elevated:vip-jwt" {
		t.Fatalf("expected one filtered class alert delivery, got %v", received)
	}

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on repeat notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate class alert, got %v", received)
	}

	for i := 0; i < 9; i++ {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-z", 0, now.Add(-30*time.Second))
	}
	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on escalated notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 2 || received[1] != "gateway.limit_class_alert:critical:vip-jwt" {
		t.Fatalf("expected critical class alert to break cooldown, got %v", received)
	}
}

func TestNotifyGatewayLimitClassAlertsHonorsWebhookClassPriorityFloor(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 6)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received,
			strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_class"]))+":"+
				strings.TrimSpace(fmt.Sprint(data["bucket_class_priority"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"standard-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^std-",
					Priority:    1,
				},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"high-priority-only": {
					MinLimitAlertBucketClassPriority: 5,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:               server.URL,
					Events:            []string{"gateway.limit_class_alert"},
					LimitAlertProfile: "high-priority-only",
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	now := time.Now().UTC()
	for _, bucket := range []string{"vip-a", "vip-b", "vip-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-2*time.Minute))
	}
	for _, bucket := range []string{"std-a", "std-b", "std-c"} {
		gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", bucket, 0, now.Add(-90*time.Second))
	}

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify?window=5m&min_count=3", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_alert:vip-jwt:10" {
		t.Fatalf("expected only high-priority class alert delivery, got %v", received)
	}
}

func TestGetGatewayLimitClassIncidentsReturnsOpenIncidents(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:  true,
					Window:   "5m",
					MinCount: 3,
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "elevated",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               3,
			QueueFullRejections: 3,
		},
	}, base)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-incidents", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalIncidents int `json:"total_incidents"`
		Incidents      []struct {
			IncidentID         string  `json:"incident_id"`
			Severity           string  `json:"severity"`
			ServiceName        string  `json:"service_name"`
			RoutePath          string  `json:"route_path"`
			LimitType          string  `json:"limit_type"`
			KeyType            string  `json:"key_type"`
			BucketClass        string  `json:"bucket_class"`
			Count              int     `json:"count"`
			IncidentAgeSeconds float64 `json:"incident_age_seconds"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected one open class incident, got %+v", payload)
	}
	incident := payload.Incidents[0]
	if strings.TrimSpace(incident.IncidentID) == "" || incident.Severity != "elevated" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.LimitType != "concurrency_queue_full" || incident.KeyType != "jwt_sub" || incident.BucketClass != "vip-jwt" || incident.Count != 3 || incident.IncidentAgeSeconds < 0 {
		t.Fatalf("unexpected class incident payload: %+v", incident)
	}
}

func TestGetGatewayLimitClassIncidentsSupportsFilters(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "warning",
			ServiceName:         "search",
			RoutePath:           "/ai/search",
			LimitType:           "rate_limit",
			KeyType:             "api_key",
			BucketClass:         "standard-key",
			Count:               3,
			QueueFullRejections: 0,
		},
	}, base)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-incidents?severity=critical&bucket_class=vip-jwt&limit_type=concurrency_queue_full", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalIncidents int `json:"total_incidents"`
		Incidents      []struct {
			Severity    string `json:"severity"`
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
			LimitType   string `json:"limit_type"`
			KeyType     string `json:"key_type"`
			BucketClass string `json:"bucket_class"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected exactly one filtered class incident, got %+v", payload)
	}
	incident := payload.Incidents[0]
	if incident.Severity != "critical" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.LimitType != "concurrency_queue_full" || incident.KeyType != "jwt_sub" || incident.BucketClass != "vip-jwt" {
		t.Fatalf("unexpected filtered class incident payload: %+v", incident)
	}
}

func TestAcknowledgeGatewayLimitClassIncidentUpdatesStateAndEmitsEvent(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event          string
		IncidentID     string
		AcknowledgedBy string
		Note           string
	}
	received := make([]webhookRecord, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:          strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID:     strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			AcknowledgedBy: strings.TrimSpace(fmt.Sprint(data["acknowledged_by"])),
			Note:           strings.TrimSpace(fmt.Sprint(data["acknowledge_note"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_alert_acknowledged"},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.limitClassAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created limit class incident id")
	}

	body := strings.NewReader(`{"reviewer":"ops-lead","note":"tracking under incident board"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-incidents/"+incidentID+"/acknowledge", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.acknowledgeGatewayLimitClassIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID      string `json:"incident_id"`
			Acknowledged    bool   `json:"acknowledged"`
			AcknowledgedBy  string `json:"acknowledged_by"`
			AcknowledgeNote string `json:"acknowledge_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.IncidentID != incidentID || !payload.Data.Acknowledged || payload.Data.AcknowledgedBy != "ops-lead" || payload.Data.AcknowledgeNote != "tracking under incident board" {
		t.Fatalf("unexpected acknowledge response payload: %+v", payload)
	}
	api.queueDigestNotifyMu.Lock()
	found := false
	for _, state := range api.limitClassAlertIncidentState {
		if strings.TrimSpace(state.IncidentID) != incidentID {
			continue
		}
		found = true
		if state.AcknowledgedAt.IsZero() || state.AcknowledgedBy != "ops-lead" || state.AcknowledgeNote != "tracking under incident board" {
			t.Fatalf("unexpected acknowledged state: %+v", state)
		}
	}
	api.queueDigestNotifyMu.Unlock()
	if !found {
		t.Fatalf("expected acknowledged incident to remain open in state")
	}
	if len(received) != 1 || received[0].Event != "gateway.limit_class_alert_acknowledged" || received[0].IncidentID != incidentID || received[0].AcknowledgedBy != "ops-lead" || received[0].Note != "tracking under incident board" {
		t.Fatalf("unexpected acknowledgement webhook payloads: %+v", received)
	}
}

func TestSnoozeGatewayLimitClassIncidentUpdatesStateAndSuppressesNotify(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		SnoozedBy  string
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozedBy:  strings.TrimSpace(fmt.Sprint(data["snoozed_by"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_alert_snoozed",
					"gateway.limit_class_alert_digest",
					"gateway.limit_class_alert",
				},
			}},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.Services[0].Services[0].Routes[0]
	route.ServiceName = "agent"
	base := time.Now().UTC()
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-a", 0, base.Add(-30*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-b", 0, base.Add(-20*time.Second))
	gw.RecordRouteLimitHitForBucketTest(route, "concurrency_queue_full", "jwt_sub", "vip-c", 0, base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	summary := gw.RouteLimitClassAlertSummaryAt(base, 5*time.Minute, 3)
	api.updateGatewayLimitClassAlertIncidentState(summary.Alerts, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.limitClassAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created limit class incident id")
	}

	body := strings.NewReader(`{"reviewer":"ops-lead","duration":"15m","note":"muting repeated alerts during active mitigation"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-incidents/"+incidentID+"/snooze", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.snoozeGatewayLimitClassIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var snoozePayload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID string `json:"incident_id"`
			Snoozed    bool   `json:"snoozed"`
			SnoozedBy  string `json:"snoozed_by"`
			SnoozeNote string `json:"snooze_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &snoozePayload); err != nil {
		t.Fatalf("failed to decode snooze response: %v", err)
	}
	if !snoozePayload.Success || snoozePayload.Data.IncidentID != incidentID || !snoozePayload.Data.Snoozed || snoozePayload.Data.SnoozedBy != "ops-lead" || snoozePayload.Data.SnoozeNote != "muting repeated alerts during active mitigation" {
		t.Fatalf("unexpected snooze response payload: %+v", snoozePayload)
	}

	received = received[:0]
	notifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-alerts/notify", nil)
	notifyResp := httptest.NewRecorder()
	api.notifyGatewayLimitClassAlerts(notifyResp, notifyReq)

	if notifyResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from notify, got %d: %s", notifyResp.Code, notifyResp.Body.String())
	}
	var notifyPayload struct {
		TotalAlerts      int `json:"total_alerts"`
		DigestDeliveries int `json:"digest_deliveries"`
		AlertDeliveries  int `json:"alert_deliveries"`
	}
	if err := json.Unmarshal(notifyResp.Body.Bytes(), &notifyPayload); err != nil {
		t.Fatalf("failed to decode notify response: %v", err)
	}
	if notifyPayload.TotalAlerts != 0 || notifyPayload.DigestDeliveries != 0 || notifyPayload.AlertDeliveries != 0 {
		t.Fatalf("expected snoozed incident to suppress class alert notifications, got %+v", notifyPayload)
	}
	if len(received) != 0 {
		t.Fatalf("expected no class alert webhooks while snoozed, got %+v", received)
	}
}

func TestGetGatewayLimitClassSnoozesSupportsExpiringWithinFilter(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "warning",
			ServiceName:         "search",
			RoutePath:           "/ai/search",
			LimitType:           "rate_limit",
			KeyType:             "api_key",
			BucketClass:         "standard-key",
			Count:               3,
			QueueFullRejections: 0,
		},
	}, base)

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		switch strings.TrimSpace(state.BucketClass) {
		case "vip-jwt":
			state.SnoozedUntil = base.Add(10 * time.Minute)
			state.SnoozedBy = "ops-lead"
			state.SnoozeNote = "vip mitigation"
		case "standard-key":
			state.SnoozedUntil = base.Add(45 * time.Minute)
			state.SnoozedBy = "ops-bot"
			state.SnoozeNote = "lower priority monitoring"
		}
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-snoozes?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassSnoozes(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalSnoozes   int    `json:"total_snoozes"`
		ExpiringWithin string `json:"expiring_within"`
		Snoozes        []struct {
			BucketClass            string  `json:"bucket_class"`
			SnoozedBy              string  `json:"snoozed_by"`
			SnoozeNote             string  `json:"snooze_note"`
			RemainingSnoozeSeconds float64 `json:"remaining_snooze_seconds"`
			ExpiringSoon           bool    `json:"expiring_soon"`
		} `json:"snoozes"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalSnoozes != 1 || payload.ExpiringWithin != "15m" || len(payload.Snoozes) != 1 {
		t.Fatalf("expected one expiring-soon snooze, got %+v", payload)
	}
	snooze := payload.Snoozes[0]
	if snooze.BucketClass != "vip-jwt" || snooze.SnoozedBy != "ops-lead" || snooze.SnoozeNote != "vip mitigation" || !snooze.ExpiringSoon || snooze.RemainingSnoozeSeconds <= 0 {
		t.Fatalf("unexpected snooze payload: %+v", snooze)
	}
}

func TestNotifyGatewayLimitClassSnoozesEmitsExpiryEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_snooze_expiring_digest",
					"gateway.limit_class_snooze_expiring",
				},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalSnoozes     int `json:"total_snoozes"`
		DigestDeliveries int `json:"digest_deliveries"`
		SnoozeDeliveries int `json:"snooze_deliveries"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalSnoozes != 1 || payload.DigestDeliveries != 1 || payload.SnoozeDeliveries != 1 {
		t.Fatalf("unexpected snooze notify payload: %+v", payload)
	}
	if len(received) != 2 || received[0] != "gateway.limit_class_snooze_expiring_digest" || received[1] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected snooze expiry digest and per-snooze events, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookCooldown(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                            server.URL,
				Events:                         []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryCooldown: "30m",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected first snooze expiry delivery, got %v", received)
	}

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 {
		t.Fatalf("expected webhook cooldown to suppress duplicate snooze expiry delivery, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookRemainingThreshold(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryWithin: "5m",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected webhook remaining threshold to suppress 10m snooze expiry warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected 4m remaining snooze to satisfy webhook threshold, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookSeverityFloor(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["severity"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                   server.URL,
				Events:                []string{"gateway.limit_class_snooze_expiring"},
				MinLimitAlertSeverity: "critical",
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected critical floor to suppress elevated 10m snooze warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected 4m remaining snooze to emit critical wake-up warning, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookStageFilter(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected critical stage filter to suppress elevated 10m snooze warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected 4m remaining snooze to satisfy critical stage filter, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesUsesConfiguredStageThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					SnoozeElevatedWithin: "20m",
					SnoozeCriticalWithin: "12m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected configured 12m critical threshold to classify 10m remaining snooze as critical, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesUsesBucketClassStageThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:              "jwt_sub",
					BucketRegex:          "^vip-",
					SnoozeElevatedWithin: "20m",
					SnoozeCriticalWithin: "12m",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					SnoozeElevatedWithin: "15m",
					SnoozeCriticalWithin: "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected bucket class thresholds to classify 10m remaining snooze as critical, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsAutoEmitsAndHonorsOnlyOnChange(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_snooze_expiring_digest",
					"gateway.limit_class_snooze_expiring",
				},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					OnlyOnChange:            true,
					Window:                  "15m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected digest plus one snooze expiry event, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.queueDigestNotifyMu.Lock()
	api.lastLimitClassSnoozeNotificationAt = base
	api.queueDigestNotifyMu.Unlock()
	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(30 * time.Second))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected min interval to suppress duplicate snooze expiry notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.queueDigestNotifyMu.Lock()
	api.lastLimitClassSnoozeNotificationAt = base.Add(-2 * time.Minute)
	api.queueDigestNotifyMu.Unlock()
	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(2 * time.Minute))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected unchanged snooze expiry checksum to suppress duplicate notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsEmitsStageChanged(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event       string
		Previous    string
		Current     string
		IncidentID  string
		SnoozeStage string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, receivedEvent{
			Event:       strings.TrimSpace(fmt.Sprint(payload["event"])),
			Previous:    strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:     strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID:  strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozeStage: strings.TrimSpace(fmt.Sprint(data["snooze_stage"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_stage_changed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" || received[0].SnoozeStage != "elevated" {
		t.Fatalf("expected initial elevated snooze expiry event, got %+v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(6 * time.Minute))
	if len(received) != 3 {
		t.Fatalf("expected second expiry plus stage-changed event, got %d (%+v)", len(received), received)
	}
	stageChanged := received[2]
	if stageChanged.Event != "gateway.limit_class_snooze_stage_changed" || stageChanged.Previous != "elevated" || stageChanged.Current != "critical" || stageChanged.SnoozeStage != "critical" || stageChanged.IncidentID == "" {
		t.Fatalf("expected elevated->critical snooze stage change event, got %+v", stageChanged)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsEmitsResumed(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event       string
		Previous    string
		Current     string
		IncidentID  string
		SnoozeStage string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, receivedEvent{
			Event:       strings.TrimSpace(fmt.Sprint(payload["event"])),
			Previous:    strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:     strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID:  strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozeStage: strings.TrimSpace(fmt.Sprint(data["snooze_stage"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" || received[0].SnoozeStage != "critical" {
		t.Fatalf("expected initial critical snooze expiry event, got %+v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 2 {
		t.Fatalf("expected resumed event after snooze expiry, got %d (%+v)", len(received), received)
	}
	resumed := received[1]
	if resumed.Event != "gateway.limit_class_snooze_resumed" || resumed.Previous != "critical" || resumed.Current != "resumed" || resumed.SnoozeStage != "critical" || resumed.IncidentID == "" {
		t.Fatalf("expected snooze resumed event, got %+v", resumed)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsWebhookEventTypeFilter(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                        server.URL,
				Events:                     []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
				LimitClassSnoozeEventTypes: []string{"resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 0 {
		t.Fatalf("expected resumed-only filter to suppress expiring event, got %v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_resumed" {
		t.Fatalf("expected resumed-only filter to deliver only resumed event, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsBucketClassEventPolicy(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:          "jwt_sub",
					BucketRegex:      "^vip-",
					SnoozeEventTypes: []string{"resumed"},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 0 {
		t.Fatalf("expected bucket class resumed-only policy to suppress expiring event, got %v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_resumed" {
		t.Fatalf("expected bucket class resumed-only policy to emit only resumed event, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsBucketClassDigestExclusion(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
		}
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok && len(excluded) > 0 {
			if entry, ok := excluded[0].(map[string]interface{}); ok {
				topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^vip-",
					Priority:                10,
					SnoozeExcludeFromDigest: true,
				},
				"standard-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^standard-",
					Priority:                1,
					SnoozeExcludeFromDigest: true,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected digest exclusion to suppress digest and keep expiring event, got %+v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsDigestExclusionAddsSummaryCounts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^vip-",
					SnoozeExcludeFromDigest: true,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search-2",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/public",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "public-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 5 {
		t.Fatalf("expected digest plus four expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 3 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "vip-jwt" {
		t.Fatalf("expected digest to keep three visible snoozes plus one excluded-class summary, got %+v", digest)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsDetailedMinBucketClassPriority(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"standard-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^standard-",
					Priority:    1,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "15m",
					SnoozeElevatedWithin:           "15m",
					SnoozeCriticalWithin:           "5m",
					DetailedMinBucketClassPriority: 5,
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 1 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "standard-jwt" {
		t.Fatalf("expected digest to keep one detailed snooze and summarize one lower-priority class, got %+v", digest)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsDetailedMaxBucketClasses(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"gold-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^gold-",
					Priority:    7,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "15m",
					SnoozeElevatedWithin:           "15m",
					SnoozeCriticalWithin:           "5m",
					DetailedMinBucketClassPriority: 5,
					DetailedMaxBucketClasses:       1,
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 1 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "gold-jwt" {
		t.Fatalf("expected digest quota to keep only the top class snooze detailed and summarize the next class, got %+v", digest)
	}
}

func TestNotifyGatewayLimitClassSnoozesShapesDigestPerWebhookBudget(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count         int
		ExcludedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"top-one": {LimitClassDigestMaxBucketClasses: 1},
				"top-two": {LimitClassDigestMaxBucketClasses: 2},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "top-one"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "top-two"},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook snooze digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].ExcludedCount != 1 {
		t.Fatalf("expected top-one receiver to get one detailed snooze and one excluded snooze, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].ExcludedCount != 0 {
		t.Fatalf("expected top-two receiver to get both detailed snoozes, got %+v", views[1])
	}
}

func TestNotifyGatewayLimitClassSnoozesShapesDigestPerWebhookSeverity(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count         int
		ExcludedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"critical-only": {LimitClassDigestMinSeverity: "critical"},
				"warning-plus":  {LimitClassDigestMinSeverity: "warning"},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "critical-only"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "warning-plus"},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		if state.BucketClass == "vip-jwt" {
			state.SnoozedUntil = base.Add(4 * time.Minute)
		} else {
			state.SnoozedUntil = base.Add(10 * time.Minute)
		}
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook severity-shaped snooze digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].ExcludedCount != 1 {
		t.Fatalf("expected critical-only receiver to keep only the critical snooze detailed, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].ExcludedCount != 0 {
		t.Fatalf("expected warning-plus receiver to keep both snoozes detailed, got %+v", views[1])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsExactSeverities(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)
	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSeverities: []string{"warning", "critical"},
	}, payload)
	data := shaped.Data

	snoozes, ok := data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", data["snoozes"])
	}
	if len(snoozes) != 2 {
		t.Fatalf("expected warning and critical snoozes to remain detailed, got %d (%v)", len(snoozes), snoozes)
	}
	gotSeverities := make([]string, 0, len(snoozes))
	for _, item := range snoozes {
		entry, _ := item.(map[string]interface{})
		gotSeverities = append(gotSeverities, normalizeSLABreachTier(fmt.Sprint(entry["severity"])))
	}
	sort.Strings(gotSeverities)
	if strings.Join(gotSeverities, ",") != "critical,warning" {
		t.Fatalf("expected detailed severities critical and warning, got %v", gotSeverities)
	}
	if intValue(data["excluded_class_snooze_count"]) != 1 {
		t.Fatalf("expected one excluded snooze, got %+v", data["excluded_class_snooze_count"])
	}
	if receiverSeverities, ok := data["receiver_detailed_severities"].([]string); ok {
		sort.Strings(receiverSeverities)
		if strings.Join(receiverSeverities, ",") != "critical,warning" {
			t.Fatalf("expected receiver severities critical and warning, got %v", receiverSeverities)
		}
	} else {
		t.Fatalf("expected receiver_detailed_severities []string, got %T", data["receiver_detailed_severities"])
	}
}

func TestEffectiveNotificationWebhookLimitAlertProfileInheritsDefaults(t *testing.T) {
	profileSeverities := []string{"critical"}
	profiles := map[string]config.LimitAlertRecipientProfile{
		"ops": {
			MinLimitAlertSeverity:                  "elevated",
			MinLimitAlertBucketClassPriority:       7,
			LimitClassDigestMinSeverity:            "warning",
			LimitClassDigestTypes:                  []string{"snooze"},
			LimitClassDigestSeverities:             profileSeverities,
			LimitClassDigestMinBucketClassPriority: 5,
			LimitClassDigestMaxBucketClasses:       2,
			LimitAlertTypes:                        []string{"concurrency_queue_full"},
			LimitAlertKeyTypes:                     []string{"jwt_sub"},
			LimitAlertBucketClasses:                []string{"vip-jwt"},
			LimitAlertBucketIDRegex:                "^vip-",
			LimitAlertCooldown:                     "10m",
			LimitClassSnoozeExpiryCooldown:         "5m",
			LimitClassSnoozeExpiryWithin:           "15m",
			LimitClassSnoozeExpiryStages:           []string{"critical"},
			LimitClassSnoozeEventTypes:             []string{"expiring"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		},
	}
	webhook := effectiveNotificationWebhookLimitAlertProfile(config.NotificationWebhook{
		LimitAlertProfile:     "ops",
		MinLimitAlertSeverity: "critical",
		LimitAlertTypes:       []string{"rate_limit"},
	}, profiles)

	if webhook.MinLimitAlertSeverity != "critical" {
		t.Fatalf("expected explicit min severity to win, got %q", webhook.MinLimitAlertSeverity)
	}
	if strings.Join(webhook.LimitAlertTypes, ",") != "rate_limit" {
		t.Fatalf("expected explicit alert types to win, got %v", webhook.LimitAlertTypes)
	}
	if webhook.MinLimitAlertBucketClassPriority != 7 || webhook.LimitClassDigestMaxBucketClasses != 2 {
		t.Fatalf("expected integer profile defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" || strings.Join(webhook.LimitClassDigestSeverities, ",") != "critical" {
		t.Fatalf("expected digest profile slices to inherit, got types=%v severities=%v", webhook.LimitClassDigestTypes, webhook.LimitClassDigestSeverities)
	}
	if webhook.LimitAlertCooldown != "10m" || webhook.LimitClassSnoozeExpiryWithin != "15m" {
		t.Fatalf("expected cooldown/window profile defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected hidden strategy policy preset chain to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected hidden strategy policy preset to inherit, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}

	profileSeverities[0] = "warning"
	if strings.Join(webhook.LimitClassDigestSeverities, ",") != "critical" {
		t.Fatalf("expected inherited slices to be cloned, got %v", webhook.LimitClassDigestSeverities)
	}
}

func TestEffectiveNotificationWebhookLimitClassDigestProfileInheritsDefaults(t *testing.T) {
	profiles := map[string]config.LimitAlertRecipientProfile{
		"shared-digest": {
			LimitClassDigestTypes:                                               []string{"snooze"},
			LimitClassDigestSummaryOnlyTypes:                                    []string{"alert"},
			LimitClassDigestMinSeverity:                                         "elevated",
			LimitClassDigestMinBucketClassPriority:                              8,
			LimitClassDigestTruncatedReasonBucketMode:                           "detailed",
			LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:            []string{"max_reasons", "exact_severity"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		},
	}

	webhook := effectiveNotificationWebhookLimitClassDigestProfile(config.NotificationWebhook{
		LimitClassDigestProfile:          "shared-digest",
		LimitClassDigestMinSeverity:      "critical",
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
	}, profiles)

	if webhook.LimitClassDigestMinSeverity != "critical" {
		t.Fatalf("expected explicit digest min severity to win, got %q", webhook.LimitClassDigestMinSeverity)
	}
	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" {
		t.Fatalf("expected digest types to inherit, got %v", webhook.LimitClassDigestTypes)
	}
	if strings.Join(webhook.LimitClassDigestSummaryOnlyTypes, ",") != "snooze" {
		t.Fatalf("expected explicit summary-only types to win, got %v", webhook.LimitClassDigestSummaryOnlyTypes)
	}
	if webhook.LimitClassDigestMinBucketClassPriority != 8 || webhook.LimitClassDigestTruncatedReasonBucketMode != "detailed" {
		t.Fatalf("expected digest defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder, ",") != "max_reasons,exact_severity" {
		t.Fatalf("expected nested strategy order to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected digest preset chain to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected digest preset name to inherit, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}
}

func TestEffectiveNotificationWebhookLimitClassDigestProfileChainLayersDefaults(t *testing.T) {
	profiles := map[string]config.LimitAlertRecipientProfile{
		"base": {
			LimitClassDigestTypes:                     []string{"alert"},
			LimitClassDigestMinSeverity:               "warning",
			LimitClassDigestMinBucketClassPriority:    4,
			LimitClassDigestOverflowReasons:           []string{"low_count"},
			LimitClassDigestTruncatedReasonBucketMode: "summary",
		},
		"overlay": {
			LimitClassDigestMinSeverity:                                         "elevated",
			LimitClassDigestOverflowReasons:                                     []string{"low_priority"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
		},
		"strict": {
			LimitClassDigestTypes:                  []string{"snooze"},
			LimitClassDigestMinBucketClassPriority: 9,
		},
	}

	webhook := effectiveNotificationWebhookLimitClassDigestProfile(config.NotificationWebhook{
		LimitClassDigestProfileChain: []string{"base", "overlay"},
		LimitClassDigestProfile:      "strict",
		LimitClassDigestMinSeverity:  "critical",
	}, profiles)

	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" {
		t.Fatalf("expected single digest profile to override chain types, got %v", webhook.LimitClassDigestTypes)
	}
	if webhook.LimitClassDigestMinSeverity != "critical" {
		t.Fatalf("expected explicit digest min severity to win, got %q", webhook.LimitClassDigestMinSeverity)
	}
	if webhook.LimitClassDigestMinBucketClassPriority != 9 {
		t.Fatalf("expected single digest profile to override chain priority, got %d", webhook.LimitClassDigestMinBucketClassPriority)
	}
	if strings.Join(webhook.LimitClassDigestOverflowReasons, ",") != "low_priority" {
		t.Fatalf("expected later chain digest profile to override overflow reasons, got %v", webhook.LimitClassDigestOverflowReasons)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMode != "summary" {
		t.Fatalf("expected base chain digest profile to fill missing truncated mode, got %q", webhook.LimitClassDigestTruncatedReasonBucketMode)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected overlay digest profile to supply preset, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected overlay digest profile to supply preset chain, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
}

func TestResolveNotificationWebhookHiddenStrategyPolicyPresetsAppliesPresetWhenPolicyUnset(t *testing.T) {
	webhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(config.NotificationWebhook{
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-exact"},
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain:   []string{"base-min"},
		LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset:        "shared-min",
		LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain:    []string{"base-max"},
		LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset:         "shared-max",
	}, map[string]config.LimitClassDigestHiddenStrategyPolicy{
		"base-exact":   {MinReasons: 2, PriorityCap: 3},
		"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
		"base-min":     {MinItems: 3, PriorityWeight: 2},
		"shared-min":   {DominantMode: "most_hidden_items", ReasonCap: 5},
		"base-max":     {ItemWeight: 11},
		"shared-max":   {DominantMode: "order_first", ItemCap: 13},
	})

	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityWeight != 7 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityCap != 3 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.MinReasons != 2 {
		t.Fatalf("expected exact severity preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.ReasonCap != 5 || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.MinItems != 3 || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.PriorityWeight != 2 {
		t.Fatalf("expected min severity preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy.ItemCap != 13 || webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy.ItemWeight != 11 {
		t.Fatalf("expected max reasons preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy)
	}
}

func TestResolveNotificationWebhookHiddenStrategyPolicyPresetsKeepsExplicitPolicy(t *testing.T) {
	webhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(config.NotificationWebhook{
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-exact"},
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:            &config.LimitClassDigestHiddenStrategyPolicy{DominantMode: "order_first", PriorityWeight: 41},
	}, map[string]config.LimitClassDigestHiddenStrategyPolicy{
		"base-exact":   {PriorityCap: 3},
		"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
	})

	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy == nil {
		t.Fatal("expected exact severity policy to remain set")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityWeight != 41 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.DominantMode != "order_first" || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityCap != 3 {
		t.Fatalf("expected explicit exact severity policy to win over preset, got %+v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy)
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsDigestTypes(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	alertPayload := managementWebhookEvent{
		Event: "gateway.limit_class_alert_digest",
		Data: map[string]interface{}{
			"alerts": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}
	snoozePayload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}

	webhook := config.NotificationWebhook{
		LimitClassDigestTypes:       []string{"alert"},
		LimitClassDigestMinSeverity: "critical",
	}

	shapedAlert := api.shapeLimitClassDigestPayloadForReceiver(webhook, alertPayload)
	alerts, ok := shapedAlert.Data["alerts"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped alerts slice, got %T", shapedAlert.Data["alerts"])
	}
	if len(alerts) != 1 {
		t.Fatalf("expected alert digest shaping to keep only one alert, got %d", len(alerts))
	}
	if digestTypes, ok := shapedAlert.Data["receiver_detailed_digest_types"].([]string); !ok || len(digestTypes) != 1 || digestTypes[0] != "alert" {
		t.Fatalf("expected receiver_detailed_digest_types to show alert-only shaping, got %v", shapedAlert.Data["receiver_detailed_digest_types"])
	}

	shapedSnooze := api.shapeLimitClassDigestPayloadForReceiver(webhook, snoozePayload)
	if !reflect.DeepEqual(shapedSnooze, snoozePayload) {
		t.Fatalf("expected snooze digest payload to remain unshaped when webhook only targets alert digests")
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryOnlyDigestTypes(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	alertPayload := managementWebhookEvent{
		Event: "gateway.limit_class_alert_digest",
		Data: map[string]interface{}{
			"alerts": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}
	snoozePayload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}

	webhook := config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
	}

	shapedAlert := api.shapeLimitClassDigestPayloadForReceiver(webhook, alertPayload)
	if !reflect.DeepEqual(shapedAlert, alertPayload) {
		t.Fatalf("expected alert digest payload to remain unchanged when only snooze digests are summary-only")
	}

	shapedSnooze := api.shapeLimitClassDigestPayloadForReceiver(webhook, snoozePayload)
	snoozes, ok := shapedSnooze.Data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", shapedSnooze.Data["snoozes"])
	}
	if len(snoozes) != 0 {
		t.Fatalf("expected summary-only snooze digest to keep no detailed snoozes, got %d", len(snoozes))
	}
	if intValue(shapedSnooze.Data["excluded_class_snooze_count"]) != 2 {
		t.Fatalf("expected summary-only snooze digest to exclude both snoozes, got %v", shapedSnooze.Data["excluded_class_snooze_count"])
	}
	if summaryTypes, ok := shapedSnooze.Data["receiver_summary_only_digest_types"].([]string); !ok || len(summaryTypes) != 1 || summaryTypes[0] != "snooze" {
		t.Fatalf("expected receiver_summary_only_digest_types to contain snooze, got %v", shapedSnooze.Data["receiver_summary_only_digest_types"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryBudget(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:        []string{"snooze"},
		LimitClassDigestMaxSummaryBucketClasses: 1,
	}, payload)

	snoozes, ok := shaped.Data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", shaped.Data["snoozes"])
	}
	if len(snoozes) != 0 {
		t.Fatalf("expected summary-only snooze digest to keep no detailed snoozes, got %d", len(snoozes))
	}
	var firstRow map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		if len(rows) != 1 {
			t.Fatalf("expected summary budget to keep one summary class detailed, got %d", len(rows))
		}
		firstRow, _ = rows[0].(map[string]interface{})
	case []map[string]interface{}:
		if len(rows) != 1 {
			t.Fatalf("expected summary budget to keep one summary class detailed, got %d", len(rows))
		}
		firstRow = rows[0]
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected top-priority class to stay in summary list, got %v", firstRow["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two overflow summary classes, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two overflow snooze rows, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_max_summary_bucket_classes"]) != 1 {
		t.Fatalf("expected receiver summary budget metadata to be 1, got %v", shaped.Data["receiver_detailed_max_summary_bucket_classes"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryPriorityFloor(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected summary priority floor to keep one summary class, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected top-priority class to remain above summary priority floor, got %v", excludedRows[0]["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two lower-priority summary classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two lower-priority snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_bucket_class_priority"]) != 8 {
		t.Fatalf("expected receiver summary priority floor metadata to be 8, got %v", shaped.Data["receiver_detailed_min_summary_bucket_class_priority"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummarySeverityFloor(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:   []string{"snooze"},
		LimitClassDigestMinSummarySeverity: "critical",
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected summary severity floor to keep one summary class, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected critical class to remain above summary severity floor, got %v", excludedRows[0]["bucket_class"])
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["severity"])) != "critical" {
		t.Fatalf("expected retained summary row severity to be critical, got %v", excludedRows[0]["severity"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two lower-severity summary classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two lower-severity snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_min_summary_severity"])) != "critical" {
		t.Fatalf("expected receiver summary severity floor metadata to be critical, got %v", shaped.Data["receiver_detailed_min_summary_severity"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummarySortMode(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "elevated", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
		LimitClassDigestSummarySortMode:  "severity_first",
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 3 {
		t.Fatalf("expected three summary rows, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "gold-jwt" {
		t.Fatalf("expected severity_first summary ordering to rank critical class first, got %v", excludedRows[0]["bucket_class"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_summary_sort_mode"])) != "severity_first" {
		t.Fatalf("expected receiver summary sort mode metadata to be severity_first, got %v", shaped.Data["receiver_detailed_summary_sort_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsCountFirstSummarySortFallbacks(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "warning", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
		LimitClassDigestSummarySortMode:  "count_first",
	}, payload)

	excludedRows, ok := shaped.Data["excluded_class_snoozes_by_class"].([]interface{})
	if !ok {
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 2 {
		t.Fatalf("expected two summary rows, got %d", len(excludedRows))
	}
	firstRow, _ := excludedRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected count_first tie to fall back to priority before severity, got %v", firstRow["bucket_class"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsMinSummaryCount(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority":       "priority_floor",
			"low_count":          "count_floor",
			"max_summary_budget": "digest_quota",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": []string{"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:        []string{"count_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:         1,
		LimitClassDigestTruncatedReasonBucketLabel: "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:  "detailed",
	}, payload)

	excludedRows, ok := shaped.Data["excluded_class_snoozes_by_class"].([]interface{})
	if !ok {
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected min summary count to keep one grouped class, got %d", len(excludedRows))
	}
	firstRow, _ := excludedRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected only class meeting min summary count to remain visible, got %v", firstRow["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two low-count classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 3 {
		t.Fatalf("expected three overflow snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_count"]) != 2 {
		t.Fatalf("expected receiver min summary count metadata to be 2, got %v", shaped.Data["receiver_detailed_min_summary_count"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_other_bucket_label"])) != "other_low_count" {
		t.Fatalf("expected receiver other bucket label metadata to be preserved, got %v", shaped.Data["receiver_detailed_other_bucket_label"])
	}
	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["label"])) != "other_low_count" {
		t.Fatalf("expected custom other bucket label, got %v", otherBucket["label"])
	}
	if intValue(otherBucket["bucket_class_count"]) != 2 {
		t.Fatalf("expected two other bucket classes, got %v", otherBucket["bucket_class_count"])
	}
	if intValue(otherBucket["snooze_count"]) != 3 {
		t.Fatalf("expected three other bucket snoozes, got %v", otherBucket["snooze_count"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected grouped dominant overflow reason, got %v", otherBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected raw dominant overflow reason to remain low_priority, got %v", otherBucket["dominant_raw_reason"])
	}
	if intValue(otherBucket["hidden_reason_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden reasons, got %v", otherBucket["hidden_reason_count"])
	}
	if intValue(otherBucket["hidden_bucket_class_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden overflow classes, got %v", otherBucket["hidden_bucket_class_count"])
	}
	if intValue(otherBucket["hidden_snooze_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden overflow snoozes, got %v", otherBucket["hidden_snooze_count"])
	}
	reasonRows, ok := otherBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected structured overflow reasons, got %T", otherBucket["reasons"])
	}
	if len(reasonRows) != 1 {
		t.Fatalf("expected overflow reason cap to keep one grouped row visible, got %d", len(reasonRows))
	}
	reasonRow, _ := reasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(reasonRow["reason"])) != "count_floor" {
		t.Fatalf("expected custom overflow order to surface count_floor first, got %v", reasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(reasonRow["raw_reason"])) != "low_count" {
		t.Fatalf("expected first ordered raw overflow reason to be low_count, got %v", reasonRow["raw_reason"])
	}
	rawReasons, ok := reasonRow["raw_reasons"].([]string)
	if !ok {
		t.Fatalf("expected grouped raw_reasons slice, got %T", reasonRow["raw_reasons"])
	}
	if len(rawReasons) != 1 || strings.TrimSpace(rawReasons[0]) != "low_count" {
		t.Fatalf("expected first ordered raw_reasons to include only low_count, got %v", rawReasons)
	}
	if intValue(reasonRow["bucket_class_count"]) != 1 {
		t.Fatalf("expected count_floor reason to include one class, got %v", reasonRow["bucket_class_count"])
	}
	if intValue(reasonRow["snooze_count"]) != 1 {
		t.Fatalf("expected count_floor reason to include one snooze, got %v", reasonRow["snooze_count"])
	}
	if intValue(otherBucket["truncated_reason_count"]) != 1 {
		t.Fatalf("expected one truncated overflow reason row, got %v", otherBucket["truncated_reason_count"])
	}
	if intValue(otherBucket["truncated_bucket_class_count"]) != 1 {
		t.Fatalf("expected one truncated overflow class, got %v", otherBucket["truncated_bucket_class_count"])
	}
	if intValue(otherBucket["truncated_snooze_count"]) != 2 {
		t.Fatalf("expected two truncated overflow snoozes, got %v", otherBucket["truncated_snooze_count"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["label"])) != "suppressed_categories" {
		t.Fatalf("expected truncated reason bucket label, got %v", truncatedBucket["label"])
	}
	if intValue(truncatedBucket["reason_count"]) != 1 {
		t.Fatalf("expected truncated reason bucket to summarize one hidden reason row, got %v", truncatedBucket["reason_count"])
	}
	if intValue(truncatedBucket["bucket_class_count"]) != 1 {
		t.Fatalf("expected truncated reason bucket to summarize one class, got %v", truncatedBucket["bucket_class_count"])
	}
	if intValue(truncatedBucket["snooze_count"]) != 2 {
		t.Fatalf("expected truncated reason bucket to summarize two snoozes, got %v", truncatedBucket["snooze_count"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected one truncated reason detail row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected truncated detailed reason to retain grouped label, got %v", truncatedReasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected truncated bucket dominant grouped reason, got %v", truncatedBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected truncated bucket dominant raw reason, got %v", truncatedBucket["dominant_raw_reason"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_bucket_class_priority"]) != 8 {
		t.Fatalf("expected receiver min summary priority metadata to be 8, got %v", shaped.Data["receiver_detailed_min_summary_bucket_class_priority"])
	}
	receiverReasons, ok := shaped.Data["receiver_detailed_overflow_reasons"].([]string)
	if !ok {
		t.Fatalf("expected receiver overflow reasons metadata slice, got %T", shaped.Data["receiver_detailed_overflow_reasons"])
	}
	if len(receiverReasons) != 2 || strings.TrimSpace(receiverReasons[0]) != "low_priority" || strings.TrimSpace(receiverReasons[1]) != "low_count" {
		t.Fatalf("expected receiver overflow reasons metadata to keep low_priority and low_count, got %v", receiverReasons)
	}
	receiverReasonLabels, ok := shaped.Data["receiver_detailed_overflow_reason_labels"].(map[string]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason label metadata map, got %T", shaped.Data["receiver_detailed_overflow_reason_labels"])
	}
	if strings.TrimSpace(receiverReasonLabels["low_priority"]) != "priority_floor" {
		t.Fatalf("expected receiver low_priority overflow reason label metadata, got %v", receiverReasonLabels["low_priority"])
	}
	receiverReasonGroups, ok := shaped.Data["receiver_detailed_overflow_reason_groups"].(map[string][]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason groups metadata map, got %T", shaped.Data["receiver_detailed_overflow_reason_groups"])
	}
	groupedReasons, ok := receiverReasonGroups["policy_filtered"]
	if !ok || len(groupedReasons) != 1 || strings.TrimSpace(groupedReasons[0]) != "low_priority" {
		t.Fatalf("expected receiver overflow reason group metadata for policy_filtered, got %v", receiverReasonGroups)
	}
	receiverReasonOrder, ok := shaped.Data["receiver_detailed_overflow_reason_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason order metadata slice, got %T", shaped.Data["receiver_detailed_overflow_reason_order"])
	}
	if len(receiverReasonOrder) != 2 || strings.TrimSpace(receiverReasonOrder[0]) != "count_floor" || strings.TrimSpace(receiverReasonOrder[1]) != "policy_filtered" {
		t.Fatalf("expected receiver overflow reason order metadata to preserve explicit order, got %v", receiverReasonOrder)
	}
	if intValue(shaped.Data["receiver_detailed_max_overflow_reasons"]) != 1 {
		t.Fatalf("expected receiver overflow reason cap metadata to be 1, got %v", shaped.Data["receiver_detailed_max_overflow_reasons"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_label"])) != "suppressed_categories" {
		t.Fatalf("expected receiver truncated reason bucket label metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_label"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])) != "detailed" {
		t.Fatalf("expected receiver truncated reason bucket mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketMaxReasons(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": []string{"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:                              []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:                               1,
		LimitClassDigestTruncatedReasonBucketLabel:                       "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:                        "detailed",
		LimitClassDigestTruncatedReasonBucketMinSeverity:                 "critical",
		LimitClassDigestTruncatedReasonBucketSeverities:                  []string{"critical"},
		LimitClassDigestTruncatedReasonBucketMaxReasons:                  1,
		LimitClassDigestTruncatedReasonBucketReasonOrder:                 []string{"policy_filtered", "severity_floor"},
		LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:         []string{"max_reasons", "exact_severity", "min_severity"},
		LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode:  "order_first",
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:         &config.LimitClassDigestHiddenStrategyPolicy{DominantMode: "weighted_score", MinReasons: 1, MinItems: 2, PriorityCap: 2, ReasonCap: 3, ItemCap: 5, PriorityWeight: 41, ReasonWeight: 43, ItemWeight: 47},
		LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap:    2,
		LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap:      3,
		LimitClassDigestTruncatedReasonBucketExactSeverityItemCap:        5,
		LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight: 7,
		LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight:   11,
		LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight:     13,
		LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode:   "most_hidden_reasons",
		LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap:      7,
		LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap:        11,
		LimitClassDigestTruncatedReasonBucketMinSeverityItemCap:          13,
		LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight:   17,
		LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight:     19,
		LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight:       23,
		LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode:     "most_hidden_items",
		LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap:       17,
		LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap:         19,
		LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap:           23,
		LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight:    29,
		LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight:      31,
		LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight:        37,
		LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode:      "weighted_score",
		LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons:    1,
		LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems:      1,
		LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons:     1,
		LimitClassDigestTruncatedReasonBucketExactSeverityMinItems:       1,
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	if intValue(otherBucket["truncated_reason_count"]) != 2 {
		t.Fatalf("expected two truncated overflow reason rows before nested cap, got %v", otherBucket["truncated_reason_count"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected nested truncation cap to keep one detailed row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected nested truncation cap to honor nested reason order and keep policy_filtered first, got %v", truncatedReasonRow["reason"])
	}
	if intValue(truncatedBucket["hidden_reason_count"]) != 1 {
		t.Fatalf("expected one nested hidden reason after truncated bucket cap, got %v", truncatedBucket["hidden_reason_count"])
	}
	if intValue(truncatedBucket["hidden_bucket_class_count"]) != 1 {
		t.Fatalf("expected one nested hidden class after truncated bucket cap, got %v", truncatedBucket["hidden_bucket_class_count"])
	}
	if intValue(truncatedBucket["hidden_snooze_count"]) != 2 {
		t.Fatalf("expected two nested hidden snoozes after truncated bucket cap, got %v", truncatedBucket["hidden_snooze_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_reason_count"]) != 1 {
		t.Fatalf("expected one nested hidden reason from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_reason_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_bucket_class_count"]) != 1 {
		t.Fatalf("expected one nested hidden class from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_bucket_class_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_snooze_count"]) != 2 {
		t.Fatalf("expected two nested hidden snoozes from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_snooze_count"])
	}
	if intValue(truncatedBucket["hidden_by_min_severity_reason_count"]) != 0 {
		t.Fatalf("expected no nested hidden reasons from min severity after exact severity filtering, got %v", truncatedBucket["hidden_by_min_severity_reason_count"])
	}
	if intValue(truncatedBucket["hidden_by_max_reasons_reason_count"]) != 0 {
		t.Fatalf("expected no nested hidden reasons from max reason cap after exact severity filtering, got %v", truncatedBucket["hidden_by_max_reasons_reason_count"])
	}
	hiddenStrategies, ok := truncatedBucket["active_hidden_reason_strategies"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected nested hidden reason strategy metadata map, got %T", truncatedBucket["active_hidden_reason_strategies"])
	}
	exactSeverityStrategy, ok := hiddenStrategies["exact_severity"].(map[string]interface{})
	if !ok || exactSeverityStrategy["active"] != true {
		t.Fatalf("expected exact severity hidden strategy metadata to be active, got %v", hiddenStrategies["exact_severity"])
	}
	if strings.TrimSpace(fmt.Sprint(exactSeverityStrategy["dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected exact severity hidden strategy dominant mode metadata, got %v", exactSeverityStrategy["dominant_mode"])
	}
	exactContributions, ok := exactSeverityStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(exactContributions["priority_weight"]) != 41 || intValue(exactContributions["reason_weight"]) != 43 || intValue(exactContributions["item_weight"]) != 47 || intValue(exactContributions["priority_cap"]) != 2 || intValue(exactContributions["reason_cap"]) != 3 || intValue(exactContributions["item_cap"]) != 5 {
		t.Fatalf("expected exact severity strategy to preserve per-strategy weights and caps, got %v", exactSeverityStrategy["score_contributions"])
	}
	minSeverityStrategy, ok := hiddenStrategies["min_severity"].(map[string]interface{})
	if !ok || strings.TrimSpace(fmt.Sprint(minSeverityStrategy["min_severity"])) != "critical" {
		t.Fatalf("expected min severity hidden strategy metadata to preserve critical floor, got %v", hiddenStrategies["min_severity"])
	}
	if strings.TrimSpace(fmt.Sprint(minSeverityStrategy["dominant_mode"])) != "most_hidden_items" {
		t.Fatalf("expected min severity hidden strategy dominant mode metadata, got %v", minSeverityStrategy["dominant_mode"])
	}
	minContributions, ok := minSeverityStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(minContributions["priority_weight"]) != 17 || intValue(minContributions["reason_weight"]) != 19 || intValue(minContributions["item_weight"]) != 23 || intValue(minContributions["priority_cap"]) != 7 || intValue(minContributions["reason_cap"]) != 11 || intValue(minContributions["item_cap"]) != 13 {
		t.Fatalf("expected min severity strategy to preserve per-strategy weights and caps, got %v", minSeverityStrategy["score_contributions"])
	}
	maxReasonsStrategy, ok := hiddenStrategies["max_reasons"].(map[string]interface{})
	if !ok || intValue(maxReasonsStrategy["max_reasons"]) != 1 {
		t.Fatalf("expected max reasons hidden strategy metadata to preserve nested cap, got %v", hiddenStrategies["max_reasons"])
	}
	if strings.TrimSpace(fmt.Sprint(maxReasonsStrategy["dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected max reasons hidden strategy dominant mode metadata, got %v", maxReasonsStrategy["dominant_mode"])
	}
	maxContributions, ok := maxReasonsStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(maxContributions["priority_weight"]) != 29 || intValue(maxContributions["reason_weight"]) != 31 || intValue(maxContributions["item_weight"]) != 37 || intValue(maxContributions["priority_cap"]) != 17 || intValue(maxContributions["reason_cap"]) != 19 || intValue(maxContributions["item_cap"]) != 23 {
		t.Fatalf("expected max reasons strategy to preserve per-strategy weights and caps, got %v", maxReasonsStrategy["score_contributions"])
	}
	if intValue(maxReasonsStrategy["priority"]) != 1 || maxReasonsStrategy["affected"] != false {
		t.Fatalf("expected max reasons hidden strategy metadata to preserve explicit priority and unaffected status, got %v", hiddenStrategies["max_reasons"])
	}
	if maxReasonsStrategy["eligible_for_dominance"] != false {
		t.Fatalf("expected max reasons strategy to be ineligible when it hid nothing, got %v", maxReasonsStrategy["eligible_for_dominance"])
	}
	if intValue(exactSeverityStrategy["priority"]) != 2 || exactSeverityStrategy["affected"] != true || intValue(exactSeverityStrategy["hidden_reason_count"]) != 1 {
		t.Fatalf("expected exact severity hidden strategy metadata to preserve priority and hidden counts, got %v", hiddenStrategies["exact_severity"])
	}
	if exactSeverityStrategy["eligible_for_dominance"] != true {
		t.Fatalf("expected exact severity strategy to be eligible once it meets thresholds, got %v", exactSeverityStrategy["eligible_for_dominance"])
	}
	exactEligibility, ok := exactSeverityStrategy["eligibility_thresholds"].(map[string]interface{})
	if !ok || intValue(exactEligibility["min_reasons"]) != 1 || intValue(exactEligibility["min_items"]) != 2 {
		t.Fatalf("expected exact severity strategy to expose eligibility thresholds, got %v", exactSeverityStrategy["eligibility_thresholds"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_hidden_reason_strategy"])) != "exact_severity" {
		t.Fatalf("expected dominant hidden strategy to prefer the first strategy that actually hid rows, got %v", truncatedBucket["dominant_hidden_reason_strategy"])
	}
	hiddenStrategyOrder, ok := truncatedBucket["hidden_reason_strategy_order"].([]string)
	if !ok {
		t.Fatalf("expected hidden reason strategy order slice, got %T", truncatedBucket["hidden_reason_strategy_order"])
	}
	if len(hiddenStrategyOrder) != 3 || strings.TrimSpace(hiddenStrategyOrder[0]) != "max_reasons" || strings.TrimSpace(hiddenStrategyOrder[1]) != "exact_severity" || strings.TrimSpace(hiddenStrategyOrder[2]) != "min_severity" {
		t.Fatalf("expected hidden reason strategy order to preserve explicit receiver order, got %v", hiddenStrategyOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])) != "detailed" {
		t.Fatalf("expected receiver truncated reason bucket mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons"]) != 1 {
		t.Fatalf("expected receiver truncated reason bucket max reasons metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons"])
	}
	nestedReasonOrder, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_reason_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver truncated reason bucket reason order metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_reason_order"])
	}
	if len(nestedReasonOrder) != 2 || strings.TrimSpace(nestedReasonOrder[0]) != "policy_filtered" || strings.TrimSpace(nestedReasonOrder[1]) != "severity_floor" {
		t.Fatalf("expected receiver truncated reason bucket reason order metadata to preserve explicit nested order, got %v", nestedReasonOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity"])) != "critical" {
		t.Fatalf("expected receiver truncated reason bucket min severity metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity"])
	}
	nestedSeverities, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_severities"].([]string)
	if !ok {
		t.Fatalf("expected receiver truncated reason bucket severities metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_severities"])
	}
	if len(nestedSeverities) != 1 || strings.TrimSpace(nestedSeverities[0]) != "critical" {
		t.Fatalf("expected receiver truncated reason bucket severities metadata to preserve explicit selection, got %v", nestedSeverities)
	}
	receiverHiddenStrategyOrder, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver hidden strategy order metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_order"])
	}
	if len(receiverHiddenStrategyOrder) != 3 || strings.TrimSpace(receiverHiddenStrategyOrder[0]) != "max_reasons" || strings.TrimSpace(receiverHiddenStrategyOrder[1]) != "exact_severity" || strings.TrimSpace(receiverHiddenStrategyOrder[2]) != "min_severity" {
		t.Fatalf("expected receiver hidden strategy order metadata to preserve explicit selection, got %v", receiverHiddenStrategyOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_dominant_mode"])) != "order_first" {
		t.Fatalf("expected receiver hidden strategy dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_cap"]) != 2 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_cap"]) != 3 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_cap"]) != 5 {
		t.Fatalf("expected receiver exact severity cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_weight"]) != 41 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_weight"]) != 43 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_weight"]) != 47 {
		t.Fatalf("expected receiver exact severity weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected receiver exact severity dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_cap"]) != 7 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_cap"]) != 11 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_cap"]) != 13 {
		t.Fatalf("expected receiver min severity cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_weight"]) != 17 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_weight"]) != 19 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_weight"]) != 23 {
		t.Fatalf("expected receiver min severity weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_dominant_mode"])) != "most_hidden_items" {
		t.Fatalf("expected receiver min severity dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_cap"]) != 17 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_cap"]) != 19 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_cap"]) != 23 {
		t.Fatalf("expected receiver max reasons cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_weight"]) != 29 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_weight"]) != 31 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_weight"]) != 37 {
		t.Fatalf("expected receiver max reasons weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected receiver max reasons dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_reasons"]) != 1 {
		t.Fatalf("expected receiver hidden strategy min reasons metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_reasons"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_items"]) != 1 {
		t.Fatalf("expected receiver hidden strategy min items metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_items"])
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameSupportsImpactModes(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "order_first", priority: 1, hiddenCount: 1, hiddenItems: 1, eligible: true},
		{name: "max_reasons", mode: "most_hidden_reasons", priority: 2, hiddenCount: 2, hiddenItems: 5, eligible: true},
		{name: "min_severity", mode: "most_hidden_items", priority: 3, hiddenCount: 1, hiddenItems: 3, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "exact_severity" {
		t.Fatalf("expected per-strategy dominant mode selection to preserve order_first precedence for the first strategy, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameSupportsWeightedScore(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "weighted_score", priority: 1, hiddenCount: 1, hiddenItems: 1, score: 3, eligible: true},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: true},
		{name: "min_severity", mode: "weighted_score", priority: 3, hiddenCount: 1, hiddenItems: 3, score: 5, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "max_reasons" {
		t.Fatalf("expected weighted_score dominant strategy to prefer highest computed score, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameIgnoresIneligibleStrategies(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "weighted_score", priority: 1, hiddenCount: 10, hiddenItems: 10, score: 100, eligible: false},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "max_reasons" {
		t.Fatalf("expected dominant strategy to ignore ineligible higher-score candidates, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameReturnsEmptyWhenNoStrategyEligible(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "order_first", priority: 1, hiddenCount: 1, hiddenItems: 1, score: 3, eligible: false},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: false},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "" {
		t.Fatalf("expected no dominant strategy when none are eligible, got %q", dominant)
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsCaps(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketHiddenStrategyPriorityCap:    2,
		truncatedReasonBucketHiddenStrategyReasonCap:      1,
		truncatedReasonBucketHiddenStrategyItemCap:        4,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "max_reasons", 1, 3, 10)
	if score != 27 {
		t.Fatalf("expected capped weighted score to be 27, got %d", score)
	}
	if stringValue(contributions["strategy"]) != "max_reasons" {
		t.Fatalf("expected strategy contribution to be recorded, got %v", contributions["strategy"])
	}
	if intValue(contributions["priority_capped_value"]) != 2 {
		t.Fatalf("expected capped priority contribution to be 2, got %v", contributions["priority_capped_value"])
	}
	if intValue(contributions["reason_capped_value"]) != 1 {
		t.Fatalf("expected capped reason contribution to be 1, got %v", contributions["reason_capped_value"])
	}
	if intValue(contributions["item_capped_value"]) != 4 {
		t.Fatalf("expected capped item contribution to be 4, got %v", contributions["item_capped_value"])
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsPerStrategyWeights(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketExactSeverityPriorityWeight:  7,
		truncatedReasonBucketExactSeverityReasonWeight:    11,
		truncatedReasonBucketExactSeverityItemWeight:      13,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "exact_severity", 1, 2, 3)
	if score != 82 {
		t.Fatalf("expected per-strategy weighted score to be 82, got %d", score)
	}
	if intValue(contributions["priority_weight"]) != 7 || intValue(contributions["reason_weight"]) != 11 || intValue(contributions["item_weight"]) != 13 {
		t.Fatalf("expected per-strategy weights in contributions, got %v", contributions)
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsPerStrategyCaps(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketHiddenStrategyPriorityCap:    10,
		truncatedReasonBucketHiddenStrategyReasonCap:      10,
		truncatedReasonBucketHiddenStrategyItemCap:        10,
		truncatedReasonBucketExactSeverityPriorityCap:     1,
		truncatedReasonBucketExactSeverityReasonCap:       2,
		truncatedReasonBucketExactSeverityItemCap:         3,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "exact_severity", 1, 5, 7)
	if score != 23 {
		t.Fatalf("expected per-strategy capped score to be 23, got %d", score)
	}
	if intValue(contributions["priority_cap"]) != 1 || intValue(contributions["reason_cap"]) != 2 || intValue(contributions["item_cap"]) != 3 {
		t.Fatalf("expected per-strategy caps in contributions, got %v", contributions)
	}
	if intValue(contributions["priority_capped_value"]) != 1 || intValue(contributions["reason_capped_value"]) != 2 || intValue(contributions["item_capped_value"]) != 3 {
		t.Fatalf("expected capped values to honor per-strategy caps, got %v", contributions)
	}
}

func TestLimitClassDigestHiddenStrategyEligibilityHonorsThresholds(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyMinReasons: 2,
		truncatedReasonBucketHiddenStrategyMinItems:   3,
	}

	if limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 1, 5) {
		t.Fatalf("expected strategy with too few hidden reasons to be ineligible")
	}
	if limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 3, 2) {
		t.Fatalf("expected strategy with too few hidden items to be ineligible")
	}
	if !limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 2, 3) {
		t.Fatalf("expected strategy meeting both thresholds to be eligible")
	}
}

func TestLimitClassDigestHiddenStrategyEligibilitySupportsPerStrategyOverrides(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyMinReasons: 3,
		truncatedReasonBucketHiddenStrategyMinItems:   4,
		truncatedReasonBucketExactSeverityMinReasons:  1,
		truncatedReasonBucketExactSeverityMinItems:    2,
	}

	thresholds := limitClassDigestHiddenStrategyEligibilityThresholds(shape, "exact_severity")
	if intValue(thresholds["min_reasons"]) != 1 || intValue(thresholds["min_items"]) != 2 {
		t.Fatalf("expected exact severity thresholds to override shared defaults, got %v", thresholds)
	}
	if !limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 1, 2) {
		t.Fatalf("expected exact severity override thresholds to make the strategy eligible")
	}
	if limitClassDigestHiddenStrategyEligible(shape, "min_severity", 1, 2) {
		t.Fatalf("expected min severity to continue using shared thresholds when it has no override")
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketSortMode(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": {"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:             []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:              1,
		LimitClassDigestTruncatedReasonBucketLabel:      "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:       "detailed",
		LimitClassDigestTruncatedReasonBucketSortMode:   "severity_first",
		LimitClassDigestTruncatedReasonBucketMaxReasons: 1,
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected severity-first nested cap to keep one detailed row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected severity-first nested sort to keep critical policy_filtered first, got %v", truncatedReasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_sort_mode"])) != "severity_first" {
		t.Fatalf("expected receiver truncated reason bucket sort mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_sort_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketDominantReasonStrategy(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": {"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:                         []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:                          1,
		LimitClassDigestTruncatedReasonBucketLabel:                  "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:                   "detailed",
		LimitClassDigestTruncatedReasonBucketMaxReasons:             2,
		LimitClassDigestTruncatedReasonBucketDominantReasonStrategy: "severity_first",
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected severity-first dominant reason strategy to choose policy_filtered, got %v", truncatedBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected severity-first dominant raw reason strategy to choose low_priority, got %v", truncatedBucket["dominant_raw_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_dominant_reason_strategy"])) != "severity_first" {
		t.Fatalf("expected receiver truncated reason bucket dominant reason strategy metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_dominant_reason_strategy"])
	}
}

func TestReconcileGatewayPolicyAlertNotificationsAutoEmitsAndHonorsInterval(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				PolicyAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:     true,
					Interval:    "1m",
					Window:      "5m",
					MinCount:    3,
					MinSeverity: "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"gateway.policy_alert_digest", "gateway.policy_alert_opened"},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	base := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-30*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-20*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayPolicyAlertNotifications(base)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected initial digest+opened webhook events, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.reconcileGatewayPolicyAlertNotifications(base.Add(30 * time.Second))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected interval gate to suppress early re-notify, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestReconcileGatewayPolicyAlertNotificationsEmitsLifecycleEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		Severity   string
		Previous   string
	}
	received := make([]webhookRecord, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			Severity:   strings.TrimSpace(fmt.Sprint(data["severity"])),
			Previous:   strings.TrimSpace(fmt.Sprint(data["previous_severity"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				PolicyAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:     true,
					Interval:    "1m",
					Window:      "5m",
					MinCount:    3,
					MinSeverity: "warning",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL: server.URL,
					Events: []string{
						"gateway.policy_alert_opened",
						"gateway.policy_alert_stage_changed",
						"gateway.policy_alert_resolved",
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	routes := cfg.GetAllRoutesFromServices(logging.NewLogger(false))
	base := time.Now().UTC()
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-30*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-20*time.Second))
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", base.Add(-10*time.Second))

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.reconcileGatewayPolicyAlertNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.policy_alert_opened" || strings.TrimSpace(received[0].IncidentID) == "" || received[0].Severity != "warning" {
		t.Fatalf("expected opened incident event, got %+v", received)
	}
	incidentID := received[0].IncidentID

	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", time.Now().UTC())
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", time.Now().UTC())
	gw.RecordPolicyHitForTest(routes[0], "request_content_policy", time.Now().UTC())
	api.reconcileGatewayPolicyAlertNotifications(base.Add(2 * time.Minute))
	if len(received) != 2 || received[1].Event != "gateway.policy_alert_stage_changed" || received[1].Previous != "warning" || received[1].Severity != "elevated" || received[1].IncidentID != incidentID {
		t.Fatalf("expected stage change for same incident, got %+v", received)
	}

	api.reconcileGatewayPolicyAlertNotifications(base.Add(10 * time.Minute))
	if len(received) != 3 || received[2].Event != "gateway.policy_alert_resolved" || received[2].IncidentID != incidentID {
		t.Fatalf("expected resolved incident event, got %+v", received)
	}
}

func TestGetGatewayShadowReportReturnsRouteSummaries(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity-default:8080",
				Routes: []config.RouterConfig{{
					Path:                 "/auth/{rest:.*}",
					Methods:              []string{"GET"},
					ShadowTrafficPercent: 100,
					Backends: []config.Backend{{
						URLPattern: "/v1/{rest:.*}",
						Host:       "http://identity-v1:8080",
					}},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{
		Config: cfg,
		Logger: logging.NewLogger(false),
	}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.GetAllRoutesFromServices(logging.NewLogger(false))[0]
	backend := route.Backends[0]
	destination := strings.TrimSpace(backend.Host)
	gw.RecordBackendSuccessForTest(route, backend, destination, http.StatusOK, 100*time.Millisecond, time.Now().UTC())
	gw.RecordShadowResultForTest(route, backend, destination, http.StatusOK, 140*time.Millisecond, nil)

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/shadow-report", nil)
	resp := httptest.NewRecorder()

	api.getGatewayShadowReport(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	var payload struct {
		Routes []struct {
			ServiceName    string `json:"service_name"`
			RoutePath      string `json:"route_path"`
			ShadowRequests int    `json:"shadow_requests"`
		} `json:"routes"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Total != 1 || len(payload.Routes) != 1 {
		t.Fatalf("expected one shadow route summary, got %+v", payload)
	}
	if payload.Routes[0].ServiceName != "identity" || payload.Routes[0].ShadowRequests != 1 {
		t.Fatalf("unexpected shadow report payload: %+v", payload.Routes[0])
	}
}

func TestGetGatewayShadowEvaluationReturnsThresholdResults(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity-default:8080",
				Routes: []config.RouterConfig{{
					Path:                  "/auth/{rest:.*}",
					Methods:               []string{"GET"},
					ShadowTrafficPercent:  100,
					ShadowMinRequests:     1,
					ShadowMaxLatencyDelta: "10ms",
					Backends: []config.Backend{{
						URLPattern: "/v1/{rest:.*}",
						Host:       "http://identity-v1:8080",
					}},
				}},
			}},
		}},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{
		Config: cfg,
		Logger: logging.NewLogger(false),
	}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	route := cfg.GetAllRoutesFromServices(logging.NewLogger(false))[0]
	backend := route.Backends[0]
	destination := strings.TrimSpace(backend.Host)
	gw.RecordBackendSuccessForTest(route, backend, destination, http.StatusOK, 100*time.Millisecond, time.Now().UTC())
	gw.RecordShadowResultForTest(route, backend, destination, http.StatusOK, 140*time.Millisecond, nil)

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/shadow-evaluate", nil)
	resp := httptest.NewRecorder()

	api.getGatewayShadowEvaluation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	var payload struct {
		Total      int  `json:"total"`
		Failed     int  `json:"failed"`
		WithPolicy int  `json:"with_policy"`
		AllHealthy bool `json:"all_healthy"`
		Routes     []struct {
			ServiceName      string   `json:"service_name"`
			PolicyConfigured bool     `json:"policy_configured"`
			Healthy          bool     `json:"healthy"`
			Reasons          []string `json:"reasons"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Total != 1 || payload.WithPolicy != 1 || payload.Failed != 1 || payload.AllHealthy {
		t.Fatalf("unexpected shadow evaluation payload: %+v", payload)
	}
	if payload.Routes[0].ServiceName != "identity" || payload.Routes[0].Healthy || !payload.Routes[0].PolicyConfigured {
		t.Fatalf("unexpected route evaluation: %+v", payload.Routes[0])
	}
}

func TestGetProposalReadinessReportsBlockingConditions(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "readiness test", "CHG-R1", time.Now().UTC().Add(2*time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/proposals/"+proposalID+"/readiness", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	resp := httptest.NewRecorder()
	api.getProposalReadiness(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		ReadyForApply     bool     `json:"ready_for_apply"`
		ApprovalCount     int      `json:"approval_count"`
		RequiredApprovals int      `json:"required_approvals"`
		NotBeforeReady    bool     `json:"not_before_ready"`
		Blockers          []string `json:"blockers"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.ReadyForApply {
		t.Fatalf("expected proposal not to be ready for apply")
	}
	if payload.ApprovalCount != 0 || payload.RequiredApprovals != 2 {
		t.Fatalf("unexpected approval readiness payload: %+v", payload)
	}
	if payload.NotBeforeReady {
		t.Fatalf("expected not_before gate to block readiness")
	}
	if len(payload.Blockers) < 2 {
		t.Fatalf("expected multiple blockers, got %+v", payload.Blockers)
	}
}

func TestGetProposalQueueIncludesReadinessSummary(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					DefaultUrgency: config.ProposalQueueUrgencyThresholds{
						ReadyAgingAfter:   "3h",
						ReadyOverdueAfter: "6h",
					},
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"staging": {
							ReadyAgingAfter:   "30m",
							ReadyOverdueAfter: "4h",
						},
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	readyID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "ready", "queue ready", "CHG-Q1", time.Time{}, 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save ready proposal: %v", err)
	}
	readyRecord, err := loadConfigProposal(readyID)
	if err != nil {
		t.Fatalf("failed to load ready proposal: %v", err)
	}
	readyRecord.Status = "approved"
	readyRecord.ReviewedBy = "ops-lead"
	readyRecord.ReviewedAt = time.Now().UTC()
	readyRecord.Approvals = []proposalApproval{{
		Reviewer:   "ops-lead",
		ReviewNote: "ready for apply",
		CreatedAt:  time.Now().UTC(),
	}}
	if err := saveConfigProposalRecord(readyRecord); err != nil {
		t.Fatalf("failed to persist ready proposal status: %v", err)
	}
	blockedID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-Q2", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue", nil)
	resp := httptest.NewRecorder()
	api.getProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Queue []struct {
			ID                string   `json:"id"`
			ReadyForApply     bool     `json:"ready_for_apply"`
			NeedsApproval     bool     `json:"needs_approval"`
			NeedsSchedule     bool     `json:"needs_schedule"`
			NeedsVerification bool     `json:"needs_verification"`
			NextAction        string   `json:"next_action"`
			PriorityScore     int      `json:"priority_score"`
			PriorityReason    string   `json:"priority_reason"`
			Blockers          []string `json:"blockers"`
			Readiness         struct {
				ReadyForApply bool `json:"ready_for_apply"`
			} `json:"readiness"`
		} `json:"queue"`
		Summary struct {
			Total                  int `json:"total"`
			ReadyCount             int `json:"ready_count"`
			BlockedCount           int `json:"blocked_count"`
			NeedsApprovalCount     int `json:"needs_approval_count"`
			NeedsScheduleCount     int `json:"needs_schedule_count"`
			NeedsVerificationCount int `json:"needs_verification_count"`
			OldestBlocked          struct {
				ProposalID string `json:"proposal_id"`
				AgeSeconds int64  `json:"age_seconds"`
			} `json:"oldest_blocked"`
			OldestReady struct {
				ProposalID      string `json:"proposal_id"`
				ReadyAgeSeconds int64  `json:"ready_age_seconds"`
			} `json:"oldest_ready"`
			HighestPriority struct {
				ProposalID string `json:"proposal_id"`
				Score      int    `json:"score"`
				Reason     string `json:"reason"`
			} `json:"highest_priority"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Summary.Total != 2 || payload.Summary.ReadyCount != 1 || payload.Summary.BlockedCount != 1 {
		t.Fatalf("unexpected queue summary: %+v", payload.Summary)
	}
	if payload.Summary.NeedsApprovalCount != 1 || payload.Summary.NeedsScheduleCount != 0 || payload.Summary.NeedsVerificationCount != 0 {
		t.Fatalf("unexpected queue action summary: %+v", payload.Summary)
	}
	if payload.Summary.OldestBlocked.ProposalID != blockedID || payload.Summary.OldestBlocked.AgeSeconds < 0 {
		t.Fatalf("unexpected oldest blocked summary: %+v", payload.Summary.OldestBlocked)
	}
	if payload.Summary.OldestReady.ProposalID != readyID || payload.Summary.OldestReady.ReadyAgeSeconds < 0 {
		t.Fatalf("unexpected oldest ready summary: %+v", payload.Summary.OldestReady)
	}
	if payload.Summary.HighestPriority.ProposalID != blockedID || payload.Summary.HighestPriority.Score <= 0 || payload.Summary.HighestPriority.Reason != "approval_blocked" {
		t.Fatalf("unexpected highest priority summary: %+v", payload.Summary.HighestPriority)
	}
	if len(payload.Queue) != 2 {
		t.Fatalf("expected 2 queue entries, got %d", len(payload.Queue))
	}
	if payload.Queue[0].ID != blockedID || payload.Queue[0].ReadyForApply || payload.Queue[0].NextAction != "needs_approval" {
		t.Fatalf("unexpected highest-priority blocked queue entry: %+v", payload.Queue[0])
	}
	if !payload.Queue[0].NeedsApproval || payload.Queue[0].NeedsSchedule || payload.Queue[0].NeedsVerification || payload.Queue[0].PriorityReason != "approval_blocked" || payload.Queue[0].PriorityScore <= 0 {
		t.Fatalf("expected blocked queue entry to carry approval priority: %+v", payload.Queue[0])
	}
	if len(payload.Queue[0].Blockers) == 0 {
		t.Fatalf("expected blocked proposal to include blockers")
	}

	if payload.Queue[1].ID != readyID || !payload.Queue[1].ReadyForApply || payload.Queue[1].NextAction != "apply" {
		t.Fatalf("unexpected ready queue entry: %+v", payload.Queue[1])
	}
	if payload.Queue[1].NeedsApproval || payload.Queue[1].NeedsSchedule || payload.Queue[1].NeedsVerification {
		t.Fatalf("did not expect ready queue entry to require follow-up: %+v", payload.Queue[1])
	}
	if payload.Queue[1].Readiness.ReadyForApply != payload.Queue[1].ReadyForApply {
		t.Fatalf("expected embedded readiness to match ready state for ready entry: %+v", payload.Queue[1])
	}
	if payload.Queue[1].PriorityReason != "ready_to_apply" && payload.Queue[1].PriorityReason != "ready_and_aging" {
		t.Fatalf("unexpected ready priority reason: %+v", payload.Queue[1])
	}
}

func TestResolveProposalQueueUrgencyThresholdsAppliesEnvironmentOverrides(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				ProposalQueue: config.ProposalQueuePolicy{
					DefaultUrgency: config.ProposalQueueUrgencyThresholds{
						ReadyAgingAfter:     "2h",
						ReadyOverdueAfter:   "8h",
						BlockedAgingAfter:   "6h",
						BlockedOverdueAfter: "36h",
					},
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							ReadyAgingAfter:     "30m",
							BlockedOverdueAfter: "12h",
						},
					},
				},
			},
		},
	}

	prod := resolveProposalQueueUrgencyThresholds(cfg, "prod")
	if prod.readyAgingAfter != 30*time.Minute || prod.readyOverdueAfter != 8*time.Hour || prod.blockedAgingAfter != 6*time.Hour || prod.blockedOverdueAfter != 12*time.Hour {
		t.Fatalf("unexpected prod urgency thresholds: %+v", prod)
	}

	staging := resolveProposalQueueUrgencyThresholds(cfg, "staging")
	if staging.readyAgingAfter != 2*time.Hour || staging.readyOverdueAfter != 8*time.Hour || staging.blockedAgingAfter != 6*time.Hour || staging.blockedOverdueAfter != 36*time.Hour {
		t.Fatalf("unexpected staging urgency thresholds: %+v", staging)
	}
}

func TestGetProposalQueueSupportsFiltersAndGroupedSummary(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					DefaultUrgency: config.ProposalQueueUrgencyThresholds{
						ReadyAgingAfter:   "3h",
						ReadyOverdueAfter: "6h",
					},
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"staging": {
							ReadyAgingAfter:   "30m",
							ReadyOverdueAfter: "4h",
						},
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	readyID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "ready", "queue ready", "CHG-Q3", time.Time{}, 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save ready proposal: %v", err)
	}
	readyRecord, err := loadConfigProposal(readyID)
	if err != nil {
		t.Fatalf("failed to load ready proposal: %v", err)
	}
	readyRecord.Status = "approved"
	readyRecord.ReviewedBy = "ops-lead"
	readyRecord.ReviewedAt = time.Now().UTC().Add(-2 * time.Hour)
	readyRecord.CreatedAt = time.Now().UTC().Add(-6 * time.Hour)
	readyRecord.Approvals = []proposalApproval{{
		Reviewer:   "ops-lead",
		ReviewNote: "healthy",
		CreatedAt:  time.Now().UTC().Add(-2 * time.Hour),
	}}
	if err := saveConfigProposalRecord(readyRecord); err != nil {
		t.Fatalf("failed to persist ready proposal: %v", err)
	}

	blockedID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-Q4", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	blockedRecord, err := loadConfigProposal(blockedID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	blockedRecord.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(blockedRecord); err != nil {
		t.Fatalf("failed to persist blocked proposal age override: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue?environment=staging&ready=true", nil)
	resp := httptest.NewRecorder()
	api.getProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Queue []struct {
			ID            string `json:"id"`
			Environment   string `json:"environment"`
			ReadyForApply bool   `json:"ready_for_apply"`
			NextAction    string `json:"next_action"`
			Urgency       string `json:"urgency"`
			SLABreached   bool   `json:"sla_breached"`
		} `json:"queue"`
		Summary struct {
			Total                    int                    `json:"total"`
			ReadyCount               int                    `json:"ready_count"`
			BlockedCount             int                    `json:"blocked_count"`
			ByEnvironment            map[string]int         `json:"by_environment"`
			ByStatus                 map[string]int         `json:"by_status"`
			ByNextAction             map[string]int         `json:"by_next_action"`
			ByUrgency                map[string]int         `json:"by_urgency"`
			SLABreachCount           int                    `json:"sla_breach_count"`
			SLABreachesByEnvironment map[string]int         `json:"sla_breaches_by_environment"`
			OldestOverdue            map[string]interface{} `json:"oldest_overdue"`
			OldestSLABreach          map[string]interface{} `json:"oldest_sla_breach"`
			Filters                  struct {
				Environment string `json:"environment"`
				Status      string `json:"status"`
				NextAction  string `json:"next_action"`
				Urgency     string `json:"urgency"`
				Ready       *bool  `json:"ready"`
			} `json:"filters"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Summary.Total != 1 || payload.Summary.ReadyCount != 1 || payload.Summary.BlockedCount != 0 {
		t.Fatalf("unexpected filtered queue summary: %+v", payload.Summary)
	}
	if payload.Summary.Filters.Environment != "staging" || payload.Summary.Filters.Ready == nil || !*payload.Summary.Filters.Ready {
		t.Fatalf("unexpected applied filters: %+v", payload.Summary.Filters)
	}
	if payload.Summary.ByEnvironment["staging"] != 1 {
		t.Fatalf("expected staging environment count, got %+v", payload.Summary.ByEnvironment)
	}
	if payload.Summary.ByStatus["approved"] != 1 {
		t.Fatalf("expected approved status count, got %+v", payload.Summary.ByStatus)
	}
	if payload.Summary.ByNextAction["apply"] != 1 {
		t.Fatalf("expected apply next-action count, got %+v", payload.Summary.ByNextAction)
	}
	if payload.Summary.ByUrgency["aging"] != 1 {
		t.Fatalf("expected aging urgency count, got %+v", payload.Summary.ByUrgency)
	}
	if payload.Summary.SLABreachCount != 0 {
		t.Fatalf("expected no SLA breaches in ready-only filtered queue, got %+v", payload.Summary)
	}
	if len(payload.Queue) != 1 || payload.Queue[0].ID != readyID || payload.Queue[0].Environment != "staging" || !payload.Queue[0].ReadyForApply || payload.Queue[0].NextAction != "apply" || payload.Queue[0].Urgency != "aging" || payload.Queue[0].SLABreached {
		t.Fatalf("unexpected filtered queue entry: %+v", payload.Queue)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue?next_action=needs_approval", nil)
	resp = httptest.NewRecorder()
	api.getProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for next_action filter, got %d: %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode next_action filtered response: %v", err)
	}
	if payload.Summary.Total != 1 || payload.Summary.Filters.NextAction != "needs_approval" {
		t.Fatalf("unexpected next_action filter summary: %+v", payload.Summary)
	}
	if len(payload.Queue) != 1 || payload.Queue[0].NextAction != "needs_approval" {
		t.Fatalf("unexpected next_action filtered queue: %+v", payload.Queue)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue?urgency=aging", nil)
	resp = httptest.NewRecorder()
	api.getProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for urgency filter, got %d: %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode urgency filtered response: %v", err)
	}
	if payload.Summary.Total != 1 || payload.Summary.Filters.Urgency != "aging" {
		t.Fatalf("unexpected urgency filter summary: %+v", payload.Summary)
	}
	if len(payload.Queue) != 1 || payload.Queue[0].ID != readyID || payload.Queue[0].Urgency != "aging" {
		t.Fatalf("unexpected urgency filtered queue: %+v", payload.Queue)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue?urgency=overdue&status=pending", nil)
	resp = httptest.NewRecorder()
	api.getProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for overdue urgency filter, got %d: %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode overdue urgency response: %v", err)
	}
	if payload.Summary.SLABreachCount != 1 || payload.Summary.SLABreachesByEnvironment["prod"] != 1 {
		t.Fatalf("unexpected SLA breach summary: %+v", payload.Summary)
	}
	if oldestID, _ := payload.Summary.OldestSLABreach["proposal_id"].(string); oldestID == "" {
		t.Fatalf("expected oldest SLA breach proposal id, got %+v", payload.Summary.OldestSLABreach)
	}
	if len(payload.Queue) != 1 || !payload.Queue[0].SLABreached || payload.Queue[0].Urgency != "overdue" {
		t.Fatalf("expected overdue queue item to be marked as SLA-breached, got %+v", payload.Queue)
	}
}

func TestApplyReadyProposalQueueAppliesOnlyReadyCandidates(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	readyID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "ready", "batch apply ready", "CHG-Q5", time.Time{}, 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save ready proposal: %v", err)
	}
	readyRecord, err := loadConfigProposal(readyID)
	if err != nil {
		t.Fatalf("failed to load ready proposal: %v", err)
	}
	readyRecord.Status = "approved"
	readyRecord.ReviewedBy = "ops-lead"
	readyRecord.ReviewedAt = time.Now().UTC().Add(-2 * time.Hour)
	readyRecord.CreatedAt = time.Now().UTC().Add(-6 * time.Hour)
	readyRecord.Approvals = []proposalApproval{{
		Reviewer:   "ops-lead",
		ReviewNote: "batch ready",
		CreatedAt:  time.Now().UTC().Add(-2 * time.Hour),
	}}
	if err := saveConfigProposalRecord(readyRecord); err != nil {
		t.Fatalf("failed to persist ready proposal: %v", err)
	}

	blockedID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "batch apply blocked", "CHG-Q6", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/apply-ready?reviewer=platform-admin&review_note=batch&status=approved&next_action=apply&urgency=aging", nil)
	resp := httptest.NewRecorder()
	api.applyReadyProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			CandidateCount int `json:"candidate_count"`
			AppliedCount   int `json:"applied_count"`
			FailedCount    int `json:"failed_count"`
			Results        []struct {
				ProposalID string `json:"proposal_id"`
				Success    bool   `json:"success"`
				Status     string `json:"status"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.CandidateCount != 1 || payload.Data.AppliedCount != 1 || payload.Data.FailedCount != 0 {
		t.Fatalf("unexpected batch apply payload: %+v", payload)
	}
	if len(payload.Data.Results) != 1 || payload.Data.Results[0].ProposalID != readyID || !payload.Data.Results[0].Success || payload.Data.Results[0].Status != "applied" {
		t.Fatalf("unexpected batch apply result: %+v", payload.Data.Results)
	}

	readyRecord, err = loadConfigProposal(readyID)
	if err != nil {
		t.Fatalf("failed to reload ready proposal: %v", err)
	}
	if readyRecord.Status != "applied" || readyRecord.AppliedAt.IsZero() {
		t.Fatalf("expected ready proposal to be applied, got status=%q applied_at=%v", readyRecord.Status, readyRecord.AppliedAt)
	}
	blockedRecord, err := loadConfigProposal(blockedID)
	if err != nil {
		t.Fatalf("failed to reload blocked proposal: %v", err)
	}
	if blockedRecord.Status != "pending" {
		t.Fatalf("expected blocked proposal to remain pending, got %q", blockedRecord.Status)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/apply-ready?reviewer=platform-admin&next_action=needs_approval", nil)
	resp = httptest.NewRecorder()
	api.applyReadyProposalQueue(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid apply-ready next_action, got %d: %s", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/apply-ready?reviewer=platform-admin&urgency=invalid", nil)
	resp = httptest.NewRecorder()
	api.applyReadyProposalQueue(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid apply-ready urgency, got %d: %s", resp.Code, resp.Body.String())
	}
}

func TestGetBlockedProposalQueueReportAggregatesReasons(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	firstID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked-1", "blocked report one", "CHG-B1", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save first blocked proposal: %v", err)
	}
	secondID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked-2", "blocked report two", "CHG-B2", time.Now().UTC().Add(2*time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save second blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/proposals/queue/blocked-report?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.getBlockedProposalQueueReport(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		BlockedProposalCount int      `json:"blocked_proposal_count"`
		BlockedProposalIDs   []string `json:"blocked_proposal_ids"`
		Blockers             []struct {
			Reason      string   `json:"reason"`
			Count       int      `json:"count"`
			ProposalIDs []string `json:"proposal_ids"`
		} `json:"blockers"`
		ByAction map[string]int `json:"by_action"`
		Filters  struct {
			Environment string `json:"environment"`
		} `json:"filters"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.BlockedProposalCount != 2 || len(payload.BlockedProposalIDs) != 2 {
		t.Fatalf("unexpected blocked proposal summary: %+v", payload)
	}
	if payload.Filters.Environment != "prod" {
		t.Fatalf("unexpected filter summary: %+v", payload.Filters)
	}
	if payload.ByAction["services_replace"] != 2 {
		t.Fatalf("expected services_replace blocker count, got %+v", payload.ByAction)
	}
	if len(payload.Blockers) == 0 {
		t.Fatalf("expected aggregated blocker entries")
	}
	if payload.Blockers[0].Count < 2 {
		t.Fatalf("expected top blocker to affect both proposals, got %+v", payload.Blockers[0])
	}
	joined := strings.Join(payload.Blockers[0].ProposalIDs, ",")
	if !strings.Contains(joined, firstID) || !strings.Contains(joined, secondID) {
		t.Fatalf("expected top blocker to reference both proposal ids, got %+v", payload.Blockers[0])
	}
}

func TestExplainBlockedProposalReturnsDiagnosis(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "explain blocked", "CHG-X1", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/proposals/"+proposalID+"/explain-blocked", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	resp := httptest.NewRecorder()
	api.explainBlockedProposal(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		ProposalID        string   `json:"proposal_id"`
		ReadyForApply     bool     `json:"ready_for_apply"`
		NextAction        string   `json:"next_action"`
		PrimaryBlocker    string   `json:"primary_blocker"`
		NeedsApproval     bool     `json:"needs_approval"`
		NeedsSchedule     bool     `json:"needs_schedule"`
		NeedsVerification bool     `json:"needs_verification"`
		Blockers          []string `json:"blockers"`
		Explanation       string   `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.ProposalID != proposalID || payload.ReadyForApply {
		t.Fatalf("unexpected blocked explanation payload: %+v", payload)
	}
	if payload.NextAction != "needs_approval" || !payload.NeedsApproval || payload.NeedsSchedule || payload.NeedsVerification {
		t.Fatalf("unexpected blocked diagnosis flags: %+v", payload)
	}
	if len(payload.Blockers) == 0 || payload.PrimaryBlocker == "" || payload.Explanation == "" {
		t.Fatalf("expected blockers and explanation, got %+v", payload)
	}
}

func TestApproveReadyProposalQueueApprovesApprovalBlockedCandidates(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:                            true,
				MinApproversForHighImpactProposals: 2,
			},
		},
	}
	gw, err := gatewaypkg.NewGateway(gatewaypkg.Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	approvalBlockedID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "approval-blocked", "approve ready target", "CHG-A1", time.Time{}, 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save approval-blocked proposal: %v", err)
	}
	scheduleBlockedID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "schedule-blocked", "approve ready skip", "CHG-A2", time.Now().UTC().Add(time.Hour), 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save schedule-blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/approve-ready?reviewer=ops-lead&review_note=batch&status=pending&next_action=needs_approval&urgency=fresh", nil)
	resp := httptest.NewRecorder()
	api.approveReadyProposalQueue(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			CandidateCount int `json:"candidate_count"`
			ApprovedCount  int `json:"approved_count"`
			FailedCount    int `json:"failed_count"`
			Results        []struct {
				ProposalID string `json:"proposal_id"`
				Success    bool   `json:"success"`
				Status     string `json:"status"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.CandidateCount != 2 || payload.Data.ApprovedCount != 2 || payload.Data.FailedCount != 0 {
		t.Fatalf("unexpected batch approve payload: %+v", payload)
	}
	if len(payload.Data.Results) != 2 {
		t.Fatalf("unexpected batch approve results: %+v", payload.Data.Results)
	}
	joined := payload.Data.Results[0].ProposalID + "," + payload.Data.Results[1].ProposalID
	if !strings.Contains(joined, approvalBlockedID) || !strings.Contains(joined, scheduleBlockedID) {
		t.Fatalf("expected both proposals to be batch-approved, got %+v", payload.Data.Results)
	}

	approvalBlockedRecord, err := loadConfigProposal(approvalBlockedID)
	if err != nil {
		t.Fatalf("failed to reload approval-blocked proposal: %v", err)
	}
	if approvalBlockedRecord.Status != "pending" && approvalBlockedRecord.Status != "approved" {
		t.Fatalf("expected approval-blocked proposal to remain pending/approved after one batch approval, got %q", approvalBlockedRecord.Status)
	}
	if len(approvalBlockedRecord.Approvals) != 1 {
		t.Fatalf("expected one recorded approval on approval-blocked proposal, got %d", len(approvalBlockedRecord.Approvals))
	}
	scheduleBlockedRecord, err := loadConfigProposal(scheduleBlockedID)
	if err != nil {
		t.Fatalf("failed to reload schedule-blocked proposal: %v", err)
	}
	if len(scheduleBlockedRecord.Approvals) != 1 {
		t.Fatalf("expected schedule-blocked proposal to receive one approval, got approvals=%d", len(scheduleBlockedRecord.Approvals))
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/approve-ready?reviewer=ops-lead&next_action=apply", nil)
	resp = httptest.NewRecorder()
	api.approveReadyProposalQueue(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid approve-ready next_action, got %d: %s", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/approve-ready?reviewer=ops-lead&urgency=invalid", nil)
	resp = httptest.NewRecorder()
	api.approveReadyProposalQueue(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid approve-ready urgency, got %d: %s", resp.Code, resp.Body.String())
	}
}
