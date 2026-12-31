package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestNotifyPolicyIncidentAttentionCommandForwardsControlFlags(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldSeverity := gatewayPolicyIncidentsSeverity
	oldServiceName := gatewayPolicyIncidentsServiceName
	oldRoutePath := gatewayPolicyIncidentsRoutePath
	oldReason := gatewayPolicyIncidentsReason
	oldAudit := gatewayPolicyIncidentsAudit
	oldAssignedTo := gatewayPolicyIncidentsAssignedTo
	oldUnassigned := gatewayPolicyIncidentsUnassigned
	oldAttentionAfter := gatewayPolicyIncidentsAttentionAfter
	oldOnlyOnChange := gatewayPolicyIncidentsOnlyOnChange
	oldMinInterval := gatewayPolicyIncidentsMinInterval
	oldMaxIncidents := gatewayPolicyIncidentsMaxIncidents
	oldForce := gatewayPolicyIncidentsForce
	oldRefresh := gatewayPolicyIncidentsRefresh
	oldWindow := gatewayPolicyIncidentsWindow
	oldMinCount := gatewayPolicyIncidentsMinCount
	oldIncludeAudit := gatewayPolicyIncidentsIncludeAudit
	oldMinSeverity := gatewayPolicyIncidentsMinSeverity
	oldEmitEvents := gatewayPolicyIncidentsEmitEvents
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentsSeverity = oldSeverity
		gatewayPolicyIncidentsServiceName = oldServiceName
		gatewayPolicyIncidentsRoutePath = oldRoutePath
		gatewayPolicyIncidentsReason = oldReason
		gatewayPolicyIncidentsAudit = oldAudit
		gatewayPolicyIncidentsAssignedTo = oldAssignedTo
		gatewayPolicyIncidentsUnassigned = oldUnassigned
		gatewayPolicyIncidentsAttentionAfter = oldAttentionAfter
		gatewayPolicyIncidentsOnlyOnChange = oldOnlyOnChange
		gatewayPolicyIncidentsMinInterval = oldMinInterval
		gatewayPolicyIncidentsMaxIncidents = oldMaxIncidents
		gatewayPolicyIncidentsForce = oldForce
		gatewayPolicyIncidentsRefresh = oldRefresh
		gatewayPolicyIncidentsWindow = oldWindow
		gatewayPolicyIncidentsMinCount = oldMinCount
		gatewayPolicyIncidentsIncludeAudit = oldIncludeAudit
		gatewayPolicyIncidentsMinSeverity = oldMinSeverity
		gatewayPolicyIncidentsEmitEvents = oldEmitEvents
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentsSeverity = ""
	gatewayPolicyIncidentsServiceName = ""
	gatewayPolicyIncidentsRoutePath = ""
	gatewayPolicyIncidentsReason = ""
	gatewayPolicyIncidentsAudit = ""
	gatewayPolicyIncidentsAssignedTo = ""
	gatewayPolicyIncidentsUnassigned = false
	gatewayPolicyIncidentsAttentionAfter = ""
	gatewayPolicyIncidentsOnlyOnChange = false
	gatewayPolicyIncidentsMinInterval = ""
	gatewayPolicyIncidentsMaxIncidents = 0
	gatewayPolicyIncidentsForce = false
	gatewayPolicyIncidentsRefresh = false
	gatewayPolicyIncidentsWindow = ""
	gatewayPolicyIncidentsMinCount = 0
	gatewayPolicyIncidentsIncludeAudit = false
	gatewayPolicyIncidentsMinSeverity = ""
	gatewayPolicyIncidentsEmitEvents = false
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"notify-policy-incident-attention",
		"--assigned-to", "platform-guardrails",
		"--attention-after", "20m",
		"--only-on-change",
		"--min-interval", "30m",
		"--max-incidents", "5",
		"--force",
		"--dry-run",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/attention/notify" {
		t.Fatalf("unexpected notify path: %s", requestedPath)
	}
	expected := map[string]string{
		"assigned_to":     "platform-guardrails",
		"attention_after": "20m",
		"only_on_change":  "true",
		"min_interval":    "30m",
		"max_incidents":   "5",
		"force":           "true",
		"dry_run":         "true",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentHistoryCommandForwardsLeaseRenewWithin(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldIncidentID := gatewayPolicyIncidentID
	oldAction := gatewayPolicyIncidentHistoryAction
	oldEvent := gatewayPolicyIncidentHistoryEvent
	oldActor := gatewayPolicyIncidentHistoryActor
	oldServiceName := gatewayPolicyIncidentHistoryServiceName
	oldRoutePath := gatewayPolicyIncidentHistoryRoutePath
	oldReason := gatewayPolicyIncidentHistoryReason
	oldAssignee := gatewayPolicyIncidentHistoryAssignee
	oldAfterEventID := gatewayPolicyIncidentHistoryAfterEventID
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldAdvanceCheckpoint := gatewayPolicyIncidentHistoryAdvanceCheckpoint
	oldRequireCheckpointLease := gatewayPolicyIncidentHistoryRequireCheckpointLease
	oldRenewCheckpointLease := gatewayPolicyIncidentHistoryRenewCheckpointLease
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldRenewTTL := gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL
	oldRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	oldSince := gatewayPolicyIncidentHistorySince
	oldUntil := gatewayPolicyIncidentHistoryUntil
	oldLimit := gatewayPolicyIncidentHistoryLimit
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentID = oldIncidentID
		gatewayPolicyIncidentHistoryAction = oldAction
		gatewayPolicyIncidentHistoryEvent = oldEvent
		gatewayPolicyIncidentHistoryActor = oldActor
		gatewayPolicyIncidentHistoryServiceName = oldServiceName
		gatewayPolicyIncidentHistoryRoutePath = oldRoutePath
		gatewayPolicyIncidentHistoryReason = oldReason
		gatewayPolicyIncidentHistoryAssignee = oldAssignee
		gatewayPolicyIncidentHistoryAfterEventID = oldAfterEventID
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryAdvanceCheckpoint = oldAdvanceCheckpoint
		gatewayPolicyIncidentHistoryRequireCheckpointLease = oldRequireCheckpointLease
		gatewayPolicyIncidentHistoryRenewCheckpointLease = oldRenewCheckpointLease
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL = oldRenewTTL
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldRenewWithin
		gatewayPolicyIncidentHistorySince = oldSince
		gatewayPolicyIncidentHistoryUntil = oldUntil
		gatewayPolicyIncidentHistoryLimit = oldLimit
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentID = ""
	gatewayPolicyIncidentHistoryAction = ""
	gatewayPolicyIncidentHistoryEvent = ""
	gatewayPolicyIncidentHistoryActor = ""
	gatewayPolicyIncidentHistoryServiceName = ""
	gatewayPolicyIncidentHistoryRoutePath = ""
	gatewayPolicyIncidentHistoryReason = ""
	gatewayPolicyIncidentHistoryAssignee = ""
	gatewayPolicyIncidentHistoryAfterEventID = ""
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryAdvanceCheckpoint = false
	gatewayPolicyIncidentHistoryRequireCheckpointLease = false
	gatewayPolicyIncidentHistoryRenewCheckpointLease = false
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	gatewayPolicyIncidentHistorySince = ""
	gatewayPolicyIncidentHistoryUntil = ""
	gatewayPolicyIncidentHistoryLimit = 0
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incident-history",
		"--checkpoint", "agent-history",
		"--advance-checkpoint",
		"--require-checkpoint-lease",
		"--renew-checkpoint-lease",
		"--lease-token", "tok-1",
		"--renew-lease-ttl", "20m",
		"--renew-within", "2m",
		"--limit", "1",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodGet {
		t.Fatalf("expected GET, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history" {
		t.Fatalf("unexpected policy incident history path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":               "agent-history",
		"advance_checkpoint":       "true",
		"require_checkpoint_lease": "true",
		"renew_checkpoint_lease":   "true",
		"lease_token":              "tok-1",
		"renew_lease_ttl":          "20m",
		"renew_within":             "2m",
		"limit":                    "1",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentHistoryCheckpointAlertPoliciesCommandForwardsFilters(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldEscalationTeam := gatewayPolicyIncidentHistoryCheckpointEscalationTeam
	oldServiceTier := gatewayPolicyIncidentHistoryCheckpointServiceTier
	oldMinAlertSeverity := gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity
	oldAlertPolicy := gatewayPolicyIncidentHistoryCheckpointAlertPolicy
	oldAlertPolicyReason := gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason
	oldActionableOnly := gatewayPolicyIncidentHistoryCheckpointActionableOnly
	oldMissingActionabilityOnly := gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly
	oldMissingRunbookOnly := gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly
	oldMissingBusinessImpactOnly := gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly
	oldMissingRemediationHintOnly := gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly
	oldAlertPolicyLint := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint
	oldAlertPolicyLintProfile := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile
	oldAlertPolicyLintMinSeverity := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity
	oldAlertPolicyLintLimit := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit
	oldAlertPolicyLintFields := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields
	oldAlertPolicyLintReasons := gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons
	oldAlertPolicyFailOnLint := gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint
	oldAlertPolicyFailOnLintMinSeverity := gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryCheckpointEscalationTeam = oldEscalationTeam
		gatewayPolicyIncidentHistoryCheckpointServiceTier = oldServiceTier
		gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = oldMinAlertSeverity
		gatewayPolicyIncidentHistoryCheckpointAlertPolicy = oldAlertPolicy
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = oldAlertPolicyReason
		gatewayPolicyIncidentHistoryCheckpointActionableOnly = oldActionableOnly
		gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly = oldMissingActionabilityOnly
		gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly = oldMissingRunbookOnly
		gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly = oldMissingBusinessImpactOnly
		gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly = oldMissingRemediationHintOnly
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint = oldAlertPolicyLint
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile = oldAlertPolicyLintProfile
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity = oldAlertPolicyLintMinSeverity
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit = oldAlertPolicyLintLimit
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields = oldAlertPolicyLintFields
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons = oldAlertPolicyLintReasons
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint = oldAlertPolicyFailOnLint
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity = oldAlertPolicyFailOnLintMinSeverity
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryCheckpointEscalationTeam = ""
	gatewayPolicyIncidentHistoryCheckpointServiceTier = ""
	gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicy = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = ""
	gatewayPolicyIncidentHistoryCheckpointActionableOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly = false
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint = false
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit = 0
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields = nil
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons = nil
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint = false
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity = ""
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incident-history-checkpoint-alert-policies",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--escalation-team", "platform-oncall",
		"--service-tier", "tier-0",
		"--alert-policy", "platform-incident-sync",
		"--min-alert-severity", "elevated",
		"--alert-policy-reason", "heartbeat_after",
		"--missing-actionability-only",
		"--missing-runbook-only",
		"--missing-business-impact-only",
		"--missing-remediation-hint-only",
		"--lint",
		"--lint-profile", "actionability",
		"--lint-min-severity", "warning",
		"--lint-limit", "3",
		"--lint-field", "runbook_url",
		"--lint-reason", "missing_runbook",
		"--fail-on-lint",
		"--fail-on-lint-min-severity", "error",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodGet {
		t.Fatalf("expected GET, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies" {
		t.Fatalf("unexpected checkpoint alert policy catalog path: %s", requestedPath)
	}
	expected := map[string]string{
		"owner":                         "platform-guardrails",
		"purpose":                       "incident-sync",
		"escalation_team":               "platform-oncall",
		"service_tier":                  "tier-0",
		"alert_policy":                  "platform-incident-sync",
		"min_alert_severity":            "elevated",
		"alert_policy_reason":           "heartbeat_after",
		"missing_actionability_only":    "true",
		"missing_runbook_only":          "true",
		"missing_business_impact_only":  "true",
		"missing_remediation_hint_only": "true",
		"lint":                          "true",
		"lint_profile":                  "actionability",
		"lint_min_severity":             "warning",
		"lint_limit":                    "3",
		"lint_field":                    "runbook_url",
		"lint_reason":                   "missing_runbook",
		"fail_on_lint":                  "true",
		"fail_on_lint_min_severity":     "error",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestNotifyPolicyIncidentHistoryCheckpointsCommandForwardsControlFlags(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldEscalationTeam := gatewayPolicyIncidentHistoryCheckpointEscalationTeam
	oldServiceTier := gatewayPolicyIncidentHistoryCheckpointServiceTier
	oldLeaseOwner := gatewayPolicyIncidentHistoryCheckpointLeaseOwner
	oldStatus := gatewayPolicyIncidentHistoryCheckpointStatus
	oldPendingOnly := gatewayPolicyIncidentHistoryCheckpointPendingOnly
	oldLeasedOnly := gatewayPolicyIncidentHistoryCheckpointLeasedOnly
	oldActiveLeaseOnly := gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly
	oldMissingLeaseOnly := gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly
	oldExpiredLeaseOnly := gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly
	oldLeaseRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	oldLeaseRenewalRecommendedOnly := gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly
	oldMinAlertSeverity := gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity
	oldAlertPolicy := gatewayPolicyIncidentHistoryCheckpointAlertPolicy
	oldAlertPolicyReason := gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason
	oldAttentionReason := gatewayPolicyIncidentHistoryCheckpointAttentionReason
	oldMinPending := gatewayPolicyIncidentHistoryCheckpointMinPending
	oldLagAfter := gatewayPolicyIncidentHistoryCheckpointLagAfter
	oldHeartbeatAfter := gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter
	oldTop := gatewayPolicyIncidentHistoryCheckpointTop
	oldOnlyOnChange := gatewayPolicyIncidentHistoryCheckpointOnlyOnChange
	oldMinInterval := gatewayPolicyIncidentHistoryCheckpointMinInterval
	oldMaxCheckpoints := gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints
	oldForce := gatewayPolicyIncidentHistoryCheckpointForce
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryCheckpointEscalationTeam = oldEscalationTeam
		gatewayPolicyIncidentHistoryCheckpointServiceTier = oldServiceTier
		gatewayPolicyIncidentHistoryCheckpointLeaseOwner = oldLeaseOwner
		gatewayPolicyIncidentHistoryCheckpointStatus = oldStatus
		gatewayPolicyIncidentHistoryCheckpointPendingOnly = oldPendingOnly
		gatewayPolicyIncidentHistoryCheckpointLeasedOnly = oldLeasedOnly
		gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = oldActiveLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = oldMissingLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = oldExpiredLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldLeaseRenewWithin
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = oldLeaseRenewalRecommendedOnly
		gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = oldMinAlertSeverity
		gatewayPolicyIncidentHistoryCheckpointAlertPolicy = oldAlertPolicy
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = oldAlertPolicyReason
		gatewayPolicyIncidentHistoryCheckpointAttentionReason = oldAttentionReason
		gatewayPolicyIncidentHistoryCheckpointMinPending = oldMinPending
		gatewayPolicyIncidentHistoryCheckpointLagAfter = oldLagAfter
		gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = oldHeartbeatAfter
		gatewayPolicyIncidentHistoryCheckpointTop = oldTop
		gatewayPolicyIncidentHistoryCheckpointOnlyOnChange = oldOnlyOnChange
		gatewayPolicyIncidentHistoryCheckpointMinInterval = oldMinInterval
		gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints = oldMaxCheckpoints
		gatewayPolicyIncidentHistoryCheckpointForce = oldForce
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryCheckpointEscalationTeam = ""
	gatewayPolicyIncidentHistoryCheckpointServiceTier = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseOwner = ""
	gatewayPolicyIncidentHistoryCheckpointStatus = ""
	gatewayPolicyIncidentHistoryCheckpointPendingOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeasedOnly = false
	gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = false
	gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicy = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = ""
	gatewayPolicyIncidentHistoryCheckpointAttentionReason = ""
	gatewayPolicyIncidentHistoryCheckpointMinPending = 0
	gatewayPolicyIncidentHistoryCheckpointLagAfter = ""
	gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = ""
	gatewayPolicyIncidentHistoryCheckpointTop = 0
	gatewayPolicyIncidentHistoryCheckpointOnlyOnChange = false
	gatewayPolicyIncidentHistoryCheckpointMinInterval = ""
	gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints = 0
	gatewayPolicyIncidentHistoryCheckpointForce = false
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"notify-policy-incident-history-checkpoints",
		"--checkpoint", "agent-history",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--escalation-team", "platform-oncall",
		"--service-tier", "tier-0",
		"--lease-owner", "worker-a",
		"--status", "pending",
		"--pending-only",
		"--leased-only",
		"--active-lease-only",
		"--missing-lease-only",
		"--lease-renew-within", "2m",
		"--lease-renewal-recommended-only",
		"--min-alert-severity", "elevated",
		"--alert-policy", "platform-incident-sync",
		"--alert-policy-reason", "min_pending",
		"--attention-reason", "heartbeat_stale",
		"--min-pending", "2",
		"--lag-after", "15m",
		"--heartbeat-after", "20m",
		"--top", "3",
		"--only-on-change",
		"--min-interval", "30m",
		"--max-checkpoints", "5",
		"--force",
		"--dry-run",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/notify" {
		t.Fatalf("unexpected notify path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":                     "agent-history",
		"owner":                          "platform-guardrails",
		"purpose":                        "incident-sync",
		"escalation_team":                "platform-oncall",
		"service_tier":                   "tier-0",
		"lease_owner":                    "worker-a",
		"status":                         "pending",
		"pending_only":                   "true",
		"leased_only":                    "true",
		"active_lease_only":              "true",
		"missing_lease_only":             "true",
		"lease_renew_within":             "2m",
		"lease_renewal_recommended_only": "true",
		"min_alert_severity":             "elevated",
		"alert_policy":                   "platform-incident-sync",
		"alert_policy_reason":            "min_pending",
		"attention_reason":               "heartbeat_stale",
		"min_pending":                    "2",
		"lag_after":                      "15m",
		"heartbeat_after":                "20m",
		"top":                            "3",
		"only_on_change":                 "true",
		"min_interval":                   "30m",
		"max_checkpoints":                "5",
		"force":                          "true",
		"dry_run":                        "true",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestHeartbeatPolicyIncidentHistoryCheckpointCommandForwardsMetadata(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldRequireLease := gatewayPolicyIncidentHistoryRequireCheckpointLease
	oldRenewLease := gatewayPolicyIncidentHistoryRenewCheckpointLease
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldRenewTTL := gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL
	oldRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryRequireCheckpointLease = oldRequireLease
		gatewayPolicyIncidentHistoryRenewCheckpointLease = oldRenewLease
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL = oldRenewTTL
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldRenewWithin
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryRequireCheckpointLease = false
	gatewayPolicyIncidentHistoryRenewCheckpointLease = false
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"heartbeat-policy-incident-history-checkpoint",
		"--checkpoint", "agent-history",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--require-checkpoint-lease",
		"--renew-checkpoint-lease",
		"--lease-token", "tok",
		"--renew-lease-ttl", "20m",
		"--renew-within", "30m",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat" {
		t.Fatalf("unexpected heartbeat path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":               "agent-history",
		"owner":                    "platform-guardrails",
		"purpose":                  "incident-sync",
		"require_checkpoint_lease": "true",
		"renew_checkpoint_lease":   "true",
		"lease_token":              "tok",
		"renew_lease_ttl":          "20m",
		"renew_within":             "30m",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestLeasePolicyIncidentHistoryCheckpointCommandForwardsMetadata(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldLeaseOwner := gatewayPolicyIncidentHistoryCheckpointLeaseOwner
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldLeaseTTL := gatewayPolicyIncidentHistoryCheckpointLeaseTTL
	oldForce := gatewayPolicyIncidentHistoryCheckpointForce
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryCheckpointLeaseOwner = oldLeaseOwner
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointLeaseTTL = oldLeaseTTL
		gatewayPolicyIncidentHistoryCheckpointForce = oldForce
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseOwner = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseTTL = ""
	gatewayPolicyIncidentHistoryCheckpointForce = false
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"lease-policy-incident-history-checkpoint",
		"--checkpoint", "agent-history",
		"--lease-owner", "worker-a",
		"--lease-token", "tok-1",
		"--lease-ttl", "10m",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--force",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/lease" {
		t.Fatalf("unexpected lease path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":  "agent-history",
		"lease_owner": "worker-a",
		"lease_token": "tok-1",
		"lease_ttl":   "10m",
		"owner":       "platform-guardrails",
		"purpose":     "incident-sync",
		"force":       "true",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentHistoryCheckpointLeaseCommandForwardsStatusQuery(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldRenewWithin
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incident-history-checkpoint-lease",
		"--checkpoint", "agent-history",
		"--lease-token", "tok-1",
		"--renew-within", "2m",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodGet {
		t.Fatalf("expected GET, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/lease" {
		t.Fatalf("unexpected lease status path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":   "agent-history",
		"lease_token":  "tok-1",
		"renew_within": "2m",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestReleasePolicyIncidentHistoryCheckpointLeaseCommandForwardsControlFlags(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldForce := gatewayPolicyIncidentHistoryCheckpointForce
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointForce = oldForce
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointForce = false
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"release-policy-incident-history-checkpoint-lease",
		"--checkpoint", "agent-history",
		"--lease-token", "tok-1",
		"--force",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodDelete {
		t.Fatalf("expected DELETE, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/lease" {
		t.Fatalf("unexpected release path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":  "agent-history",
		"lease_token": "tok-1",
		"force":       "true",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestResetPolicyIncidentHistoryCheckpointCommandForwardsLeaseControls(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldRequireLease := gatewayPolicyIncidentHistoryRequireCheckpointLease
	oldLeaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseToken
	oldForce := gatewayPolicyIncidentHistoryCheckpointForce
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryRequireCheckpointLease = oldRequireLease
		gatewayPolicyIncidentHistoryCheckpointLeaseToken = oldLeaseToken
		gatewayPolicyIncidentHistoryCheckpointForce = oldForce
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryRequireCheckpointLease = false
	gatewayPolicyIncidentHistoryCheckpointLeaseToken = ""
	gatewayPolicyIncidentHistoryCheckpointForce = false
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"reset-policy-incident-history-checkpoint",
		"--checkpoint", "agent-history",
		"--require-checkpoint-lease",
		"--lease-token", "tok-1",
		"--force",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodDelete {
		t.Fatalf("expected DELETE, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints" {
		t.Fatalf("unexpected reset path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":               "agent-history",
		"require_checkpoint_lease": "true",
		"lease_token":              "tok-1",
		"force":                    "true",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentHistoryCheckpointsCommandForwardsFilters(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldEscalationTeam := gatewayPolicyIncidentHistoryCheckpointEscalationTeam
	oldServiceTier := gatewayPolicyIncidentHistoryCheckpointServiceTier
	oldLeaseOwner := gatewayPolicyIncidentHistoryCheckpointLeaseOwner
	oldStatus := gatewayPolicyIncidentHistoryCheckpointStatus
	oldPendingOnly := gatewayPolicyIncidentHistoryCheckpointPendingOnly
	oldAttentionOnly := gatewayPolicyIncidentHistoryCheckpointAttentionOnly
	oldLeasedOnly := gatewayPolicyIncidentHistoryCheckpointLeasedOnly
	oldActiveLeaseOnly := gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly
	oldMissingLeaseOnly := gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly
	oldExpiredLeaseOnly := gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly
	oldLeaseRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	oldLeaseRenewalRecommendedOnly := gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly
	oldMinAlertSeverity := gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity
	oldAlertPolicy := gatewayPolicyIncidentHistoryCheckpointAlertPolicy
	oldAlertPolicyReason := gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason
	oldAttentionReason := gatewayPolicyIncidentHistoryCheckpointAttentionReason
	oldMinPending := gatewayPolicyIncidentHistoryCheckpointMinPending
	oldLagAfter := gatewayPolicyIncidentHistoryCheckpointLagAfter
	oldHeartbeatAfter := gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryCheckpointEscalationTeam = oldEscalationTeam
		gatewayPolicyIncidentHistoryCheckpointServiceTier = oldServiceTier
		gatewayPolicyIncidentHistoryCheckpointLeaseOwner = oldLeaseOwner
		gatewayPolicyIncidentHistoryCheckpointStatus = oldStatus
		gatewayPolicyIncidentHistoryCheckpointPendingOnly = oldPendingOnly
		gatewayPolicyIncidentHistoryCheckpointAttentionOnly = oldAttentionOnly
		gatewayPolicyIncidentHistoryCheckpointLeasedOnly = oldLeasedOnly
		gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = oldActiveLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = oldMissingLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = oldExpiredLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldLeaseRenewWithin
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = oldLeaseRenewalRecommendedOnly
		gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = oldMinAlertSeverity
		gatewayPolicyIncidentHistoryCheckpointAlertPolicy = oldAlertPolicy
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = oldAlertPolicyReason
		gatewayPolicyIncidentHistoryCheckpointAttentionReason = oldAttentionReason
		gatewayPolicyIncidentHistoryCheckpointMinPending = oldMinPending
		gatewayPolicyIncidentHistoryCheckpointLagAfter = oldLagAfter
		gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = oldHeartbeatAfter
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryCheckpointEscalationTeam = ""
	gatewayPolicyIncidentHistoryCheckpointServiceTier = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseOwner = ""
	gatewayPolicyIncidentHistoryCheckpointStatus = ""
	gatewayPolicyIncidentHistoryCheckpointPendingOnly = false
	gatewayPolicyIncidentHistoryCheckpointAttentionOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeasedOnly = false
	gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = false
	gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicy = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = ""
	gatewayPolicyIncidentHistoryCheckpointAttentionReason = ""
	gatewayPolicyIncidentHistoryCheckpointMinPending = 0
	gatewayPolicyIncidentHistoryCheckpointLagAfter = ""
	gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = ""
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incident-history-checkpoints",
		"--checkpoint", "agent-history",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--escalation-team", "platform-oncall",
		"--service-tier", "tier-0",
		"--lease-owner", "worker-a",
		"--status", "pending",
		"--pending-only",
		"--attention-only",
		"--leased-only",
		"--active-lease-only",
		"--missing-lease-only",
		"--lease-renew-within", "2m",
		"--lease-renewal-recommended-only",
		"--min-alert-severity", "critical",
		"--alert-policy", "platform-incident-sync",
		"--alert-policy-reason", "lease_expired",
		"--attention-reason", "lease_expired",
		"--min-pending", "2",
		"--lag-after", "15m",
		"--heartbeat-after", "20m",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodGet {
		t.Fatalf("expected GET, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints" {
		t.Fatalf("unexpected checkpoints path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":                     "agent-history",
		"owner":                          "platform-guardrails",
		"purpose":                        "incident-sync",
		"escalation_team":                "platform-oncall",
		"service_tier":                   "tier-0",
		"lease_owner":                    "worker-a",
		"status":                         "pending",
		"pending_only":                   "true",
		"attention_only":                 "true",
		"leased_only":                    "true",
		"active_lease_only":              "true",
		"missing_lease_only":             "true",
		"lease_renew_within":             "2m",
		"lease_renewal_recommended_only": "true",
		"min_alert_severity":             "critical",
		"alert_policy":                   "platform-incident-sync",
		"alert_policy_reason":            "lease_expired",
		"attention_reason":               "lease_expired",
		"min_pending":                    "2",
		"lag_after":                      "15m",
		"heartbeat_after":                "20m",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentHistoryCheckpointsSummaryCommandForwardsFilters(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldCheckpoint := gatewayPolicyIncidentHistoryCheckpoint
	oldOwner := gatewayPolicyIncidentHistoryCheckpointOwner
	oldPurpose := gatewayPolicyIncidentHistoryCheckpointPurpose
	oldEscalationTeam := gatewayPolicyIncidentHistoryCheckpointEscalationTeam
	oldServiceTier := gatewayPolicyIncidentHistoryCheckpointServiceTier
	oldLeaseOwner := gatewayPolicyIncidentHistoryCheckpointLeaseOwner
	oldStatus := gatewayPolicyIncidentHistoryCheckpointStatus
	oldPendingOnly := gatewayPolicyIncidentHistoryCheckpointPendingOnly
	oldAttentionOnly := gatewayPolicyIncidentHistoryCheckpointAttentionOnly
	oldLeasedOnly := gatewayPolicyIncidentHistoryCheckpointLeasedOnly
	oldActiveLeaseOnly := gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly
	oldMissingLeaseOnly := gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly
	oldExpiredLeaseOnly := gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly
	oldLeaseRenewWithin := gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin
	oldLeaseRenewalRecommendedOnly := gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly
	oldMinAlertSeverity := gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity
	oldAlertPolicy := gatewayPolicyIncidentHistoryCheckpointAlertPolicy
	oldAlertPolicyReason := gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason
	oldAttentionReason := gatewayPolicyIncidentHistoryCheckpointAttentionReason
	oldMinPending := gatewayPolicyIncidentHistoryCheckpointMinPending
	oldLagAfter := gatewayPolicyIncidentHistoryCheckpointLagAfter
	oldHeartbeatAfter := gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter
	oldTop := gatewayPolicyIncidentHistoryCheckpointTop
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentHistoryCheckpoint = oldCheckpoint
		gatewayPolicyIncidentHistoryCheckpointOwner = oldOwner
		gatewayPolicyIncidentHistoryCheckpointPurpose = oldPurpose
		gatewayPolicyIncidentHistoryCheckpointEscalationTeam = oldEscalationTeam
		gatewayPolicyIncidentHistoryCheckpointServiceTier = oldServiceTier
		gatewayPolicyIncidentHistoryCheckpointLeaseOwner = oldLeaseOwner
		gatewayPolicyIncidentHistoryCheckpointStatus = oldStatus
		gatewayPolicyIncidentHistoryCheckpointPendingOnly = oldPendingOnly
		gatewayPolicyIncidentHistoryCheckpointAttentionOnly = oldAttentionOnly
		gatewayPolicyIncidentHistoryCheckpointLeasedOnly = oldLeasedOnly
		gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = oldActiveLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = oldMissingLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = oldExpiredLeaseOnly
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = oldLeaseRenewWithin
		gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = oldLeaseRenewalRecommendedOnly
		gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = oldMinAlertSeverity
		gatewayPolicyIncidentHistoryCheckpointAlertPolicy = oldAlertPolicy
		gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = oldAlertPolicyReason
		gatewayPolicyIncidentHistoryCheckpointAttentionReason = oldAttentionReason
		gatewayPolicyIncidentHistoryCheckpointMinPending = oldMinPending
		gatewayPolicyIncidentHistoryCheckpointLagAfter = oldLagAfter
		gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = oldHeartbeatAfter
		gatewayPolicyIncidentHistoryCheckpointTop = oldTop
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentHistoryCheckpoint = ""
	gatewayPolicyIncidentHistoryCheckpointOwner = ""
	gatewayPolicyIncidentHistoryCheckpointPurpose = ""
	gatewayPolicyIncidentHistoryCheckpointEscalationTeam = ""
	gatewayPolicyIncidentHistoryCheckpointServiceTier = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseOwner = ""
	gatewayPolicyIncidentHistoryCheckpointStatus = ""
	gatewayPolicyIncidentHistoryCheckpointPendingOnly = false
	gatewayPolicyIncidentHistoryCheckpointAttentionOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeasedOnly = false
	gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly = false
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin = ""
	gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly = false
	gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicy = ""
	gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason = ""
	gatewayPolicyIncidentHistoryCheckpointAttentionReason = ""
	gatewayPolicyIncidentHistoryCheckpointMinPending = 0
	gatewayPolicyIncidentHistoryCheckpointLagAfter = ""
	gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter = ""
	gatewayPolicyIncidentHistoryCheckpointTop = 0
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incident-history-checkpoints-summary",
		"--checkpoint", "agent-history",
		"--owner", "platform-guardrails",
		"--purpose", "incident-sync",
		"--escalation-team", "platform-oncall",
		"--service-tier", "tier-0",
		"--lease-owner", "worker-a",
		"--status", "caught_up",
		"--pending-only",
		"--attention-only",
		"--leased-only",
		"--missing-lease-only",
		"--expired-lease-only",
		"--lease-renew-within", "2m",
		"--lease-renewal-recommended-only",
		"--min-alert-severity", "warning",
		"--alert-policy", "platform-incident-sync",
		"--alert-policy-reason", "heartbeat_after",
		"--attention-reason", "alert_policy",
		"--min-pending", "2",
		"--lag-after", "15m",
		"--heartbeat-after", "20m",
		"--top", "3",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodGet {
		t.Fatalf("expected GET, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/history/checkpoints/summary" {
		t.Fatalf("unexpected summary path: %s", requestedPath)
	}
	expected := map[string]string{
		"checkpoint":                     "agent-history",
		"owner":                          "platform-guardrails",
		"purpose":                        "incident-sync",
		"escalation_team":                "platform-oncall",
		"service_tier":                   "tier-0",
		"lease_owner":                    "worker-a",
		"status":                         "caught_up",
		"pending_only":                   "true",
		"attention_only":                 "true",
		"leased_only":                    "true",
		"missing_lease_only":             "true",
		"expired_lease_only":             "true",
		"lease_renew_within":             "2m",
		"lease_renewal_recommended_only": "true",
		"min_alert_severity":             "warning",
		"alert_policy":                   "platform-incident-sync",
		"alert_policy_reason":            "heartbeat_after",
		"attention_reason":               "alert_policy",
		"min_pending":                    "2",
		"lag_after":                      "15m",
		"heartbeat_after":                "20m",
		"top":                            "3",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestPolicyIncidentsRefreshCommandForwardsDryRun(t *testing.T) {
	var requestedPath string
	var requestedMethod string
	var requestedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedMethod = r.Method
		requestedPath = r.URL.Path
		requestedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	oldAPIClient := apiClient
	oldDryRun := dryRun
	oldRefresh := gatewayPolicyIncidentsRefresh
	oldWindow := gatewayPolicyIncidentsWindow
	oldMinCount := gatewayPolicyIncidentsMinCount
	t.Cleanup(func() {
		apiClient = oldAPIClient
		dryRun = oldDryRun
		gatewayPolicyIncidentsRefresh = oldRefresh
		gatewayPolicyIncidentsWindow = oldWindow
		gatewayPolicyIncidentsMinCount = oldMinCount
	})

	apiClient = &APIClient{BaseURL: server.URL, HTTPClient: server.Client()}
	dryRun = false
	gatewayPolicyIncidentsRefresh = false
	gatewayPolicyIncidentsWindow = ""
	gatewayPolicyIncidentsMinCount = 0
	rootCmd := &cobra.Command{Use: "iket"}
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	initGatewayCmd(rootCmd)
	initGatewayAdminCmds(rootCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"policy-incidents",
		"--refresh",
		"--window", "10m",
		"--min-count", "4",
		"--dry-run",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got %v", err)
	}

	if requestedMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", requestedMethod)
	}
	if requestedPath != "/api/v1/gateway/policy-incidents/refresh" {
		t.Fatalf("unexpected refresh path: %s", requestedPath)
	}
	expected := map[string]string{
		"dry_run":   "true",
		"window":    "10m",
		"min_count": "4",
	}
	for key, value := range expected {
		if requestedQuery.Get(key) != value {
			t.Fatalf("expected %s=%s, got query %v", key, value, requestedQuery)
		}
	}
}

func TestBuildProposalQueueDigest(t *testing.T) {
	queueResp := []byte(`{
	  "queue": [
	    {
	      "id": "prp-ready",
	      "environment": "prod",
	      "next_action": "apply",
	      "urgency": "overdue",
	      "sla_breached": true,
	      "sla_age_seconds": 7200,
	      "sla_threshold_seconds": 3600,
	      "ready_for_apply": true,
	      "priority_score": 55,
	      "priority_reason": "ready_to_apply",
	      "ready_age_seconds": 7200,
	      "blocker_count": 0,
	      "blockers": []
	    },
	    {
	      "id": "prp-blocked",
	      "environment": "prod",
	      "next_action": "needs_approval",
	      "ready_for_apply": false,
	      "priority_score": 91,
	      "priority_reason": "approval_blocked",
	      "ready_age_seconds": 0,
	      "blocker_count": 2,
	      "blockers": ["requires 2 approval(s); current fresh approvals: 0"]
	    }
	  ],
	  "summary": {
	    "total": 2,
	    "ready_count": 1,
	    "blocked_count": 1,
	    "sla_breach_count": 1,
	    "sla_breaches_by_environment": {"prod": 1},
	    "oldest_sla_breach": {"proposal_id": "prp-ready", "age_seconds": 7200}
	  }
	}`)

	blockedResp := []byte(`{
	  "blocked_proposal_count": 1,
	  "blockers": [
	    {
	      "reason": "requires 2 approval(s); current fresh approvals: 0",
	      "count": 1,
	      "proposal_ids": ["prp-blocked"]
	    }
	  ]
	}`)

	out, err := buildProposalQueueDigest(queueResp, blockedResp)
	if err != nil {
		t.Fatalf("expected digest build to succeed, got %v", err)
	}

	var payload struct {
		BlockedProposalCount int `json:"blocked_proposal_count"`
		TopReady             []struct {
			ProposalID string `json:"proposal_id"`
		} `json:"top_ready"`
		TopBlocked []struct {
			ProposalID     string `json:"proposal_id"`
			PrimaryBlocker string `json:"primary_blocker"`
		} `json:"top_blocked"`
		AttentionRequired struct {
			SLABreachCount int `json:"sla_breach_count"`
			TopSLABreaches []struct {
				ProposalID string `json:"proposal_id"`
			} `json:"top_sla_breaches"`
			SLABreachesByEnvironment map[string]int `json:"sla_breaches_by_environment"`
		} `json:"attention_required"`
		TopBlockers []struct {
			Reason string `json:"reason"`
		} `json:"top_blockers"`
	}
	if err := json.Unmarshal(out, &payload); err != nil {
		t.Fatalf("failed to decode digest: %v", err)
	}
	if payload.BlockedProposalCount != 1 {
		t.Fatalf("expected blocked proposal count 1, got %d", payload.BlockedProposalCount)
	}
	if len(payload.TopReady) != 1 || payload.TopReady[0].ProposalID != "prp-ready" {
		t.Fatalf("unexpected top ready payload: %+v", payload.TopReady)
	}
	if len(payload.TopBlocked) != 1 || payload.TopBlocked[0].ProposalID != "prp-blocked" {
		t.Fatalf("unexpected top blocked payload: %+v", payload.TopBlocked)
	}
	if payload.AttentionRequired.SLABreachCount != 1 || len(payload.AttentionRequired.TopSLABreaches) != 1 || payload.AttentionRequired.TopSLABreaches[0].ProposalID != "prp-ready" {
		t.Fatalf("unexpected attention-required payload: %+v", payload.AttentionRequired)
	}
	if payload.AttentionRequired.SLABreachesByEnvironment["prod"] != 1 {
		t.Fatalf("expected prod SLA breach count in digest attention section, got %+v", payload.AttentionRequired.SLABreachesByEnvironment)
	}
	if payload.TopBlocked[0].PrimaryBlocker == "" {
		t.Fatalf("expected primary blocker in blocked digest")
	}
	if len(payload.TopBlockers) != 1 || payload.TopBlockers[0].Reason == "" {
		t.Fatalf("unexpected top blockers payload: %+v", payload.TopBlockers)
	}
}

func TestEvaluateRoutePolicyInspectionGateFailsOnUnmatchedGraphQLOperation(t *testing.T) {
	resp := []byte(`{
	  "inspection": {
	    "graphql_operation": "MissingMutation",
	    "graphql_operation_matched": false
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyInspectionGate(resp, routePolicyInspectionGateOptions{RequireGraphQLOperationMatch: true})
	if err != nil {
		t.Fatalf("expected route policy inspection gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected unmatched GraphQL operation inspection gate to fail")
	}
	if !strings.Contains(reason, "blocked=unmatched_graphql_operation") || !strings.Contains(reason, "MissingMutation") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyInspectionGatePassesOnMatchedGraphQLOperation(t *testing.T) {
	resp := []byte(`{
	  "inspection": {
	    "graphql_operation": "ToolMutation",
	    "graphql_operation_matched": true
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyInspectionGate(resp, routePolicyInspectionGateOptions{RequireGraphQLOperationMatch: true})
	if err != nil {
		t.Fatalf("expected route policy inspection gate to parse response, got %v", err)
	}
	if failed {
		t.Fatalf("expected matched GraphQL operation inspection to pass, reason=%q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnGraphQLOperationChange(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "changed_graphql_operation_field_count": 1,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnGraphQLOperationChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected GraphQL operation diff gate to fail")
	}
	if !strings.Contains(reason, "blocked=graphql_operation") || !strings.Contains(reason, "graphql_operation=1") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnUnmatchedGraphQLOperation(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "from": {
	      "graphql_operation": "MissingMutation",
	      "graphql_operation_matched": false
	    },
	    "to": {
	      "graphql_operation": "ToolMutation",
	      "graphql_operation_matched": true
	    },
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnUnmatchedGraphQLOperation: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected unmatched GraphQL operation diff gate to fail")
	}
	if !strings.Contains(reason, "blocked=unmatched_graphql_operation") || !strings.Contains(reason, "unmatched_graphql_operation=1") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnAnyChange(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 1,
	    "available_only_on_to": ["strict-agent"]
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected any-change gate to fail")
	}
	if !strings.Contains(reason, "blocked=any") || !strings.Contains(reason, "identity_projection=1") || !strings.Contains(reason, "preset_catalog=1") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnAnyChangeForUnmatchedGraphQLOperation(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "from": {
	      "graphql_operation": "MissingMutation",
	      "graphql_operation_matched": false
	    },
	    "to": {
	      "graphql_operation": "MissingMutation",
	      "graphql_operation_matched": false
	    },
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected any-change gate to fail on unmatched GraphQL operation")
	}
	if !strings.Contains(reason, "blocked=any") || !strings.Contains(reason, "unmatched_graphql_operation=2") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnPresetCatalogChange(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0,
	    "available_only_on_from": ["chat-safe"],
	    "available_only_on_to": ["tool-safe"]
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnPresetCatalogChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected preset catalog diff gate to fail")
	}
	if !strings.Contains(reason, "blocked=preset_catalog") || !strings.Contains(reason, "preset_catalog=2") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateFailsOnGraphQLOperationCatalogChange(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0,
	    "available_graphql_operations_only_on_from": ["ToolMutation"],
	    "available_graphql_operations_only_on_to": ["ChatQuery"],
	    "available_graphql_operation_presets_only_on_from": ["tool-risk"],
	    "available_graphql_operation_presets_only_on_to": ["chat-risk"]
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnGraphQLOperationCatalogChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if !failed {
		t.Fatalf("expected GraphQL operation catalog diff gate to fail")
	}
	if !strings.Contains(reason, "blocked=graphql_operation_catalog") || !strings.Contains(reason, "graphql_operation_catalog=4") {
		t.Fatalf("unexpected gate reason: %q", reason)
	}
}

func TestEvaluateRoutePolicyDiffGateIgnoresUnselectedChangeKind(t *testing.T) {
	resp := []byte(`{
	  "diff": {
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 2,
	    "changed_identity_projection_field_count": 0
	  }
	}`)

	failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{FailOnGraphQLOperationChange: true})
	if err != nil {
		t.Fatalf("expected route policy diff gate to parse response, got %v", err)
	}
	if failed {
		t.Fatalf("expected unselected guardrail change to pass, reason=%q", reason)
	}
}

func TestRoutePolicyDiffGateConflictReasonParsesServerGate(t *testing.T) {
	resp := []byte(`{
	  "error": {
	    "message": "route-policy-diff gate failed",
	    "details": {
	      "gate": {
	        "blocked": true,
	        "blocked_reasons": ["graphql_operation"],
	        "change_summary": {
	          "graphql_operation": 1,
	          "unmatched_graphql_operation": 0,
	          "guardrail": 2,
	          "identity_projection": 0,
	          "preset_catalog": 0
	        }
	      }
	    }
	  }
	}`)

	reason, ok := routePolicyDiffGateConflictReason(resp)
	if !ok {
		t.Fatalf("expected server-side gate conflict to parse")
	}
	if !strings.Contains(reason, "blocked=graphql_operation") || !strings.Contains(reason, "guardrail=2") {
		t.Fatalf("unexpected server gate reason: %q", reason)
	}
}

func TestBuildProposalBatchBlockedView(t *testing.T) {
	queueResp := []byte(`{
	  "queue": [
	    {
	      "id": "prp-ready",
	      "action": "merge",
	      "status": "approved",
	      "environment": "prod",
	      "next_action": "apply",
	      "ready_for_apply": true,
	      "blocker_count": 0,
	      "blockers": []
	    },
	    {
	      "id": "prp-blocked-1",
	      "action": "replace",
	      "status": "pending",
	      "environment": "prod",
	      "next_action": "needs_approval",
	      "ready_for_apply": false,
	      "blocker_count": 1,
	      "blockers": ["requires approval"]
	    },
	    {
	      "id": "prp-blocked-2",
	      "action": "replace",
	      "status": "pending",
	      "environment": "prod",
	      "next_action": "needs_approval",
	      "ready_for_apply": false,
	      "blocker_count": 2,
	      "blockers": ["requires approval", "outside window"]
	    }
	  ],
	  "summary": {
	    "filters": {
	      "environment": "prod",
	      "status": "pending",
	      "next_action": "needs_approval"
	    }
	  }
	}`)

	out, err := buildProposalBatchBlockedView(queueResp)
	if err != nil {
		t.Fatalf("expected blocked batch view build to succeed, got %v", err)
	}

	var payload struct {
		BlockedProposalCount int            `json:"blocked_proposal_count"`
		BlockedProposalIDs   []string       `json:"blocked_proposal_ids"`
		ByNextAction         map[string]int `json:"by_next_action"`
		ByAction             map[string]int `json:"by_action"`
		Blockers             []struct {
			Reason string `json:"reason"`
			Count  int    `json:"count"`
		} `json:"blockers"`
	}
	if err := json.Unmarshal(out, &payload); err != nil {
		t.Fatalf("failed to decode blocked batch view: %v", err)
	}
	if payload.BlockedProposalCount != 2 || len(payload.BlockedProposalIDs) != 2 {
		t.Fatalf("unexpected blocked proposal summary: %+v", payload)
	}
	if payload.ByNextAction["needs_approval"] != 2 {
		t.Fatalf("unexpected next-action grouping: %+v", payload.ByNextAction)
	}
	if payload.ByAction["replace"] != 2 {
		t.Fatalf("unexpected action grouping: %+v", payload.ByAction)
	}
	if len(payload.Blockers) != 2 || payload.Blockers[0].Reason != "requires approval" || payload.Blockers[0].Count != 2 {
		t.Fatalf("unexpected blocker aggregation: %+v", payload.Blockers)
	}
}

func TestBuildProposalBatchExplainView(t *testing.T) {
	queueResp := []byte(`{
	  "queue": [
	    {
	      "id": "prp-blocked-1",
	      "action": "replace",
	      "status": "pending",
	      "environment": "prod",
	      "next_action": "needs_approval",
	      "ready_for_apply": false,
	      "blocker_count": 1,
	      "blockers": ["requires approval"]
	    },
	    {
	      "id": "prp-blocked-2",
	      "action": "replace",
	      "status": "pending",
	      "environment": "prod",
	      "next_action": "needs_approval",
	      "ready_for_apply": false,
	      "blocker_count": 2,
	      "blockers": ["requires approval", "outside window"]
	    }
	  ],
	  "summary": {
	    "filters": {
	      "environment": "prod",
	      "status": "pending",
	      "next_action": "needs_approval"
	    }
	  }
	}`)

	out, err := buildProposalBatchExplainView(queueResp)
	if err != nil {
		t.Fatalf("expected batch explain view build to succeed, got %v", err)
	}

	var payload struct {
		AffectedCount        int            `json:"affected_count"`
		AffectedProposalIDs  []string       `json:"affected_proposal_ids"`
		PrimaryBlocker       string         `json:"primary_blocker"`
		NextAction           string         `json:"next_action"`
		ByNextAction         map[string]int `json:"by_next_action"`
		ByBlocker            map[string]int `json:"by_blocker"`
		SuggestedAction      string         `json:"suggested_action"`
		SuggestedCommand     string         `json:"suggested_command"`
		SuggestedSteps       []string       `json:"suggested_steps"`
		SuggestedStepObjects []struct {
			Kind        string `json:"kind"`
			Status      string `json:"status"`
			StepIndex   string `json:"step_index"`
			Command     string `json:"command"`
			Description string `json:"description"`
			Reason      string `json:"reason"`
		} `json:"suggested_step_objects"`
		SuggestedPlan struct {
			PlanID           string `json:"plan_id"`
			GeneratedAt      string `json:"generated_at"`
			Summary          string `json:"summary"`
			Status           string `json:"status"`
			NextAction       string `json:"next_action"`
			PrimaryBlocker   string `json:"primary_blocker"`
			CurrentStepIndex int    `json:"current_step_index"`
			CurrentStep      struct {
				Kind      string `json:"kind"`
				Status    string `json:"status"`
				StepIndex string `json:"step_index"`
			} `json:"current_step"`
			ExecutionHints struct {
				ReadyToExecute    bool   `json:"ready_to_execute"`
				RequiresReviewer  bool   `json:"requires_reviewer"`
				ExecutionMode     string `json:"execution_mode"`
				RecommendedAction string `json:"recommended_action"`
				NextCommand       string `json:"next_command"`
				DryRunCommand     string `json:"dry_run_command"`
				ExecuteCommand    string `json:"execute_command"`
			} `json:"execution_hints"`
			StepCount int `json:"step_count"`
			Steps     []struct {
				Kind      string `json:"kind"`
				Status    string `json:"status"`
				StepIndex string `json:"step_index"`
			} `json:"steps"`
		} `json:"suggested_plan"`
		Explanation string `json:"explanation"`
	}
	if err := json.Unmarshal(out, &payload); err != nil {
		t.Fatalf("failed to decode batch explain view: %v", err)
	}
	if payload.AffectedCount != 2 || len(payload.AffectedProposalIDs) != 2 {
		t.Fatalf("unexpected affected proposal summary: %+v", payload)
	}
	if payload.NextAction != "needs_approval" || payload.PrimaryBlocker != "requires approval" {
		t.Fatalf("unexpected dominant blocker summary: %+v", payload)
	}
	if payload.ByNextAction["needs_approval"] != 2 || payload.ByBlocker["requires approval"] != 2 {
		t.Fatalf("unexpected explanation grouping: %+v", payload)
	}
	if !strings.Contains(payload.Explanation, "blocked on approval") {
		t.Fatalf("expected remediation-oriented explanation, got %q", payload.Explanation)
	}
	if payload.SuggestedAction != "approve_batch" {
		t.Fatalf("expected approve_batch suggestion, got %q", payload.SuggestedAction)
	}
	if !strings.Contains(payload.SuggestedCommand, "iket proposal batch act --action approve") || !strings.Contains(payload.SuggestedCommand, "--env prod") || !strings.Contains(payload.SuggestedCommand, "--next-action needs_approval") {
		t.Fatalf("unexpected suggested command: %q", payload.SuggestedCommand)
	}
	if len(payload.SuggestedSteps) < 3 {
		t.Fatalf("expected multi-step remediation plan, got %+v", payload.SuggestedSteps)
	}
	if !strings.Contains(payload.SuggestedSteps[1], "batch act --action approve --dry-run") {
		t.Fatalf("expected preview step in remediation plan, got %+v", payload.SuggestedSteps)
	}
	if len(payload.SuggestedStepObjects) < 3 {
		t.Fatalf("expected structured remediation plan, got %+v", payload.SuggestedStepObjects)
	}
	if payload.SuggestedStepObjects[0].Status != "current" || payload.SuggestedStepObjects[0].StepIndex != "0" {
		t.Fatalf("expected first step to be current with index 0, got %+v", payload.SuggestedStepObjects[0])
	}
	if payload.SuggestedStepObjects[1].Kind != "preview" || payload.SuggestedStepObjects[1].Status != "pending" || payload.SuggestedStepObjects[1].StepIndex != "1" || !strings.Contains(payload.SuggestedStepObjects[1].Command, "batch act --action approve --dry-run") || payload.SuggestedStepObjects[1].Reason == "" {
		t.Fatalf("unexpected structured remediation preview step: %+v", payload.SuggestedStepObjects[1])
	}
	if payload.SuggestedPlan.PlanID == "" || payload.SuggestedPlan.GeneratedAt == "" || payload.SuggestedPlan.Status != "pending" || payload.SuggestedPlan.NextAction != "needs_approval" || payload.SuggestedPlan.PrimaryBlocker != "requires approval" {
		t.Fatalf("unexpected suggested plan envelope: %+v", payload.SuggestedPlan)
	}
	if payload.SuggestedPlan.StepCount != len(payload.SuggestedStepObjects) || len(payload.SuggestedPlan.Steps) != len(payload.SuggestedStepObjects) {
		t.Fatalf("expected suggested plan step counts to match structured step objects: plan=%+v steps=%+v", payload.SuggestedPlan, payload.SuggestedStepObjects)
	}
	if payload.SuggestedPlan.CurrentStepIndex != 0 || payload.SuggestedPlan.CurrentStep.Kind != "inspect" || payload.SuggestedPlan.CurrentStep.Status != "current" || payload.SuggestedPlan.CurrentStep.StepIndex != "0" {
		t.Fatalf("unexpected current step metadata: %+v", payload.SuggestedPlan.CurrentStep)
	}
	if !payload.SuggestedPlan.ExecutionHints.ReadyToExecute || !payload.SuggestedPlan.ExecutionHints.RequiresReviewer || payload.SuggestedPlan.ExecutionHints.ExecutionMode != "mutation" || payload.SuggestedPlan.ExecutionHints.RecommendedAction != "approve" {
		t.Fatalf("unexpected execution hints: %+v", payload.SuggestedPlan.ExecutionHints)
	}
	if !strings.Contains(payload.SuggestedPlan.ExecutionHints.NextCommand, "batch act --action approve") || !strings.Contains(payload.SuggestedPlan.ExecutionHints.DryRunCommand, "batch act --action approve --dry-run") || !strings.Contains(payload.SuggestedPlan.ExecutionHints.ExecuteCommand, "batch act --action approve") {
		t.Fatalf("unexpected execution hint commands: %+v", payload.SuggestedPlan.ExecutionHints)
	}
	if payload.SuggestedPlan.Steps[0].Status != "current" || payload.SuggestedPlan.Steps[0].StepIndex != "0" {
		t.Fatalf("expected first plan step to be current with index 0, got %+v", payload.SuggestedPlan.Steps[0])
	}
}

func TestBuildProposalBatchMutationPath(t *testing.T) {
	path, err := buildProposalBatchMutationPath(true, "apply", "platform-admin", "batch", "prod", "approved", "apply", "aging", 3)
	if err != nil {
		t.Fatalf("expected apply batch path to succeed, got %v", err)
	}
	expectedParts := []string{
		"/api/v1/proposals/queue/apply-ready",
		"dry_run=true",
		"reviewer=platform-admin",
		"review_note=batch",
		"environment=prod",
		"status=approved",
		"next_action=apply",
		"urgency=aging",
		"limit=3",
	}
	for _, part := range expectedParts {
		if !strings.Contains(path, part) {
			t.Fatalf("expected path %q to contain %q", path, part)
		}
	}

	if _, err := buildProposalBatchMutationPath(false, "ship", "", "", "", "", "", "", 0); err == nil {
		t.Fatalf("expected invalid batch action to fail")
	}
}

func TestBuildProposalQueuePath(t *testing.T) {
	path, err := buildProposalQueuePath("prod", "approved", "apply", "overdue", true, false, 2)
	if err != nil {
		t.Fatalf("expected queue path to succeed, got %v", err)
	}
	expectedParts := []string{
		"/api/v1/proposals/queue",
		"environment=prod",
		"status=approved",
		"next_action=apply",
		"urgency=overdue",
		"ready=true",
		"limit=2",
	}
	for _, part := range expectedParts {
		if !strings.Contains(path, part) {
			t.Fatalf("expected path %q to contain %q", path, part)
		}
	}
	if _, err := buildProposalQueuePath("", "", "", "", true, true, 0); err == nil {
		t.Fatalf("expected mutually exclusive ready filters to fail")
	}
}

func TestLoadProposalBatchViewRejectsInvalidView(t *testing.T) {
	if _, _, err := loadProposalBatchView("report", "", "", "", "", false, false, 0); err == nil {
		t.Fatalf("expected invalid batch view to fail")
	}
}

func TestValidateProposalBatchActOptions(t *testing.T) {
	action, view, err := validateProposalBatchActOptions("export", "", "/tmp/out.json")
	if err != nil {
		t.Fatalf("expected export batch act options to succeed, got %v", err)
	}
	if action != "export" || view != "queue" {
		t.Fatalf("unexpected normalized export act options: action=%q view=%q", action, view)
	}

	if _, _, err := validateProposalBatchActOptions("export", "digest", ""); err == nil {
		t.Fatalf("expected export without output to fail")
	}
	if _, _, err := validateProposalBatchActOptions("preview", "", ""); err == nil {
		t.Fatalf("expected unsupported preview act action to fail")
	}
}

func TestProposalBatchSelectorFlags(t *testing.T) {
	flags := proposalBatchSelectorFlags(map[string]interface{}{
		"environment": "prod",
		"status":      "approved",
		"next_action": "apply",
		"ready":       true,
	})
	for _, part := range []string{"--env prod", "--status approved", "--next-action apply", "--ready-only"} {
		if !strings.Contains(flags, part) {
			t.Fatalf("expected selector flags %q to contain %q", flags, part)
		}
	}
}

func TestBuildProposalBatchSuggestedStepsForSchedule(t *testing.T) {
	steps := buildProposalBatchSuggestedSteps("needs_schedule", map[string]interface{}{
		"environment": "prod",
		"status":      "pending",
		"next_action": "needs_schedule",
	})
	if len(steps) < 3 {
		t.Fatalf("expected schedule remediation plan, got %+v", steps)
	}
	if !strings.Contains(steps[0], "batch blocked") || !strings.Contains(steps[2], "batch explain") {
		t.Fatalf("unexpected schedule remediation steps: %+v", steps)
	}
}

func TestBuildProposalBatchSuggestedStepObjectsForVerification(t *testing.T) {
	steps := buildProposalBatchSuggestedStepObjects("needs_verification", map[string]interface{}{
		"environment": "prod",
		"status":      "approved",
		"next_action": "needs_verification",
	})
	if len(steps) < 3 {
		t.Fatalf("expected verification remediation step objects, got %+v", steps)
	}
	if steps[0]["status"] != "current" || steps[0]["step_index"] != "0" {
		t.Fatalf("expected first verification step to be current, got %+v", steps[0])
	}
	if steps[1]["kind"] != "verify" || steps[1]["reason"] == "" || steps[1]["status"] != "pending" || steps[1]["step_index"] != "1" {
		t.Fatalf("unexpected verification remediation step object: %+v", steps[1])
	}
	if !strings.Contains(steps[2]["command"], "iket proposal batch explain") {
		t.Fatalf("unexpected verification follow-up command: %+v", steps[2])
	}
}

func TestBuildProposalBatchExecutionHintsForSchedule(t *testing.T) {
	hints := buildProposalBatchExecutionHints("needs_schedule", map[string]interface{}{
		"environment": "prod",
		"status":      "pending",
		"next_action": "needs_schedule",
	}, "iket proposal batch blocked --env prod --status pending --next-action needs_schedule")
	if ready, _ := hints["ready_to_execute"].(bool); ready {
		t.Fatalf("expected schedule hints to not be ready to execute: %+v", hints)
	}
	if mode, _ := hints["execution_mode"].(string); mode != "inspection" {
		t.Fatalf("expected schedule hints to be inspection mode: %+v", hints)
	}
	if next, _ := hints["next_command"].(string); !strings.Contains(next, "iket proposal batch blocked") {
		t.Fatalf("unexpected schedule hint next command: %+v", hints)
	}
}
