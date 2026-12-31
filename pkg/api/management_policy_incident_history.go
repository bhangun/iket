package api

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

const (
	gatewayPolicyIncidentHistoryCheckpointLeaseDefaultTTL = 5 * time.Minute
	gatewayPolicyIncidentHistoryCheckpointLeaseMaxTTL     = 24 * time.Hour
	gatewayPolicyIncidentHistoryCheckpointRenewWithin     = time.Minute
)

type gatewayPolicyIncidentHistoryRecord struct {
	Version          int       `json:"version"`
	EventID          string    `json:"event_id"`
	IncidentID       string    `json:"incident_id"`
	IncidentKey      string    `json:"incident_key,omitempty"`
	IncidentKeyHash  string    `json:"incident_key_hash,omitempty"`
	Action           string    `json:"action"`
	Event            string    `json:"event"`
	OccurredAt       time.Time `json:"occurred_at"`
	Severity         string    `json:"severity,omitempty"`
	ServiceName      string    `json:"service_name,omitempty"`
	RoutePath        string    `json:"route_path,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	Count            int       `json:"count,omitempty"`
	Actor            string    `json:"actor,omitempty"`
	Assignee         string    `json:"assignee,omitempty"`
	Note             string    `json:"note,omitempty"`
	PreviousSeverity string    `json:"previous_severity,omitempty"`
	SnoozedUntil     time.Time `json:"snoozed_until,omitempty"`
	StatePersisted   bool      `json:"state_persisted,omitempty"`
	RecordedAt       time.Time `json:"recorded_at"`
}

type gatewayPolicyIncidentHistoryQuery struct {
	IncidentID        string
	Action            string
	Event             string
	Actor             string
	ServiceName       string
	RoutePath         string
	Reason            string
	Assignee          string
	AfterEventID      string
	Checkpoint        string
	AdvanceCheckpoint bool
	RequireLease      bool
	RenewLease        bool
	RenewLeaseTTL     time.Duration
	RenewLeaseTTLText string
	LeaseToken        string
	Since             time.Time
	Until             time.Time
	Limit             int
}

type gatewayPolicyIncidentHistoryCheckpointRecord struct {
	Version        int       `json:"version"`
	Consumer       string    `json:"consumer"`
	ConsumerHash   string    `json:"consumer_hash"`
	EventID        string    `json:"event_id"`
	UpdatedAt      time.Time `json:"updated_at"`
	Owner          string    `json:"owner,omitempty"`
	Purpose        string    `json:"purpose,omitempty"`
	LastSeenAt     time.Time `json:"last_seen_at,omitempty"`
	LeaseOwner     string    `json:"lease_owner,omitempty"`
	LeaseTokenHash string    `json:"lease_token_hash,omitempty"`
	LeaseUntil     time.Time `json:"lease_until,omitempty"`
	LeaseUpdatedAt time.Time `json:"lease_updated_at,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointListOptions struct {
	Consumer                    string
	Owner                       string
	Purpose                     string
	EscalationTeam              string
	ServiceTier                 string
	LeaseOwner                  string
	Status                      string
	PendingOnly                 bool
	AttentionOnly               bool
	LeasedOnly                  bool
	ActiveLeaseOnly             bool
	MissingLeaseOnly            bool
	ExpiredLeaseOnly            bool
	LeaseRenewWithin            time.Duration
	LeaseRenewWithinSource      string
	LeaseRenewalRecommendedOnly bool
	MinAlertSeverity            string
	AlertPolicy                 string
	AlertPolicyReason           string
	AttentionReason             string
	MinPending                  int
	LagAfter                    time.Duration
	LagAfterSource              string
	HeartbeatAfter              time.Duration
	HeartbeatAfterSource        string
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions struct {
	Name                       string
	Owner                      string
	Purpose                    string
	EscalationTeam             string
	ServiceTier                string
	MinAlertSeverity           string
	Reason                     string
	Lint                       bool
	LintProfile                string
	LintMinSeverity            string
	LintLimit                  int
	LintFields                 []string
	LintReasons                []string
	FailOnLint                 bool
	FailOnLintMinSeverity      string
	ActionableOnly             bool
	MissingActionabilityOnly   bool
	MissingRunbookOnly         bool
	MissingBusinessImpactOnly  bool
	MissingRemediationHintOnly bool
}

type gatewayPolicyIncidentHistoryCheckpointView struct {
	Version                 int                                                      `json:"version"`
	Consumer                string                                                   `json:"consumer"`
	ConsumerHash            string                                                   `json:"consumer_hash"`
	EventID                 string                                                   `json:"event_id"`
	UpdatedAt               time.Time                                                `json:"updated_at"`
	Owner                   string                                                   `json:"owner,omitempty"`
	Purpose                 string                                                   `json:"purpose,omitempty"`
	LastSeenAt              time.Time                                                `json:"last_seen_at,omitempty"`
	LastSeenAgeSeconds      int64                                                    `json:"last_seen_age_seconds,omitempty"`
	HeartbeatMissing        bool                                                     `json:"heartbeat_missing,omitempty"`
	HeartbeatStale          bool                                                     `json:"heartbeat_stale,omitempty"`
	LeaseOwner              string                                                   `json:"lease_owner,omitempty"`
	LeaseTokenHash          string                                                   `json:"lease_token_hash,omitempty"`
	LeaseUntil              time.Time                                                `json:"lease_until,omitempty"`
	LeaseUpdatedAt          time.Time                                                `json:"lease_updated_at,omitempty"`
	LeaseActive             bool                                                     `json:"lease_active,omitempty"`
	LeaseMissing            bool                                                     `json:"lease_missing,omitempty"`
	LeaseExpired            bool                                                     `json:"lease_expired,omitempty"`
	LeaseExpiresInSeconds   int64                                                    `json:"lease_expires_in_seconds,omitempty"`
	LeaseAgeSeconds         int64                                                    `json:"lease_age_seconds,omitempty"`
	LeaseRenewalRecommended bool                                                     `json:"lease_renewal_recommended,omitempty"`
	Status                  string                                                   `json:"status"`
	CursorFound             bool                                                     `json:"cursor_found"`
	HasPending              bool                                                     `json:"has_pending"`
	PendingEvents           int                                                      `json:"pending_events"`
	AttentionRequired       bool                                                     `json:"attention_required"`
	AttentionReasons        []string                                                 `json:"attention_reasons,omitempty"`
	AlertSeverity           string                                                   `json:"alert_severity,omitempty"`
	AlertPolicyMatches      []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch `json:"alert_policy_matches,omitempty"`
	NextEventID             string                                                   `json:"next_event_id,omitempty"`
	NextOccurredAt          time.Time                                                `json:"next_occurred_at,omitempty"`
	LastEventID             string                                                   `json:"last_event_id,omitempty"`
	LastOccurredAt          time.Time                                                `json:"last_occurred_at,omitempty"`
	LagSeconds              int64                                                    `json:"lag_seconds,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointHealthSummary struct {
	TotalCheckpoints                   int                                                        `json:"total_checkpoints"`
	MatchedCheckpoints                 int                                                        `json:"matched_checkpoints"`
	StatusCounts                       map[string]int                                             `json:"status_counts"`
	PendingCheckpoints                 int                                                        `json:"pending_checkpoints"`
	StaleCheckpoints                   int                                                        `json:"stale_checkpoints"`
	CursorMissingCheckpoints           int                                                        `json:"cursor_missing_checkpoints"`
	HeartbeatMissingCheckpoints        int                                                        `json:"heartbeat_missing_checkpoints"`
	HeartbeatStaleCheckpoints          int                                                        `json:"heartbeat_stale_checkpoints"`
	HeartbeatAttentionCheckpoints      int                                                        `json:"heartbeat_attention_checkpoints"`
	ActiveLeases                       int                                                        `json:"active_leases"`
	MissingLeases                      int                                                        `json:"missing_leases"`
	ExpiredLeases                      int                                                        `json:"expired_leases"`
	LeaseRenewalRecommendedCheckpoints int                                                        `json:"lease_renewal_recommended_checkpoints"`
	AttentionReasonCounts              []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"attention_reason_counts,omitempty"`
	AlertSeverityCounts                []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_severity_counts,omitempty"`
	AlertPolicyReasonCounts            []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_reason_counts,omitempty"`
	AlertPolicyEscalationTeamCounts    []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_escalation_team_counts,omitempty"`
	AlertPolicyServiceTierCounts       []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_service_tier_counts,omitempty"`
	TotalPendingEvents                 int                                                        `json:"total_pending_events"`
	MaxPendingEvents                   int                                                        `json:"max_pending_events"`
	MaxLagSeconds                      int64                                                      `json:"max_lag_seconds"`
	MaxLastSeenAgeSeconds              int64                                                      `json:"max_last_seen_age_seconds"`
	OldestHeartbeatConsumer            string                                                     `json:"oldest_heartbeat_consumer,omitempty"`
	OldestPendingConsumer              string                                                     `json:"oldest_pending_consumer,omitempty"`
	OldestPendingEventID               string                                                     `json:"oldest_pending_event_id,omitempty"`
	OldestPendingEventAt               time.Time                                                  `json:"oldest_pending_event_at,omitempty"`
	AttentionRequired                  bool                                                       `json:"attention_required"`
	OwnerSummary                       []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary  `json:"owner_summary,omitempty"`
	PurposeSummary                     []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary  `json:"purpose_summary,omitempty"`
	AlertPolicyEscalationTeamSummary   []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary  `json:"alert_policy_escalation_team_summary,omitempty"`
	AlertPolicyServiceTierSummary      []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary  `json:"alert_policy_service_tier_summary,omitempty"`
	AlertPolicyMatches                 []gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary `json:"alert_policy_matches,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch struct {
	Name            string   `json:"name"`
	Severity        string   `json:"severity,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	Purpose         string   `json:"purpose,omitempty"`
	RunbookURL      string   `json:"runbook_url,omitempty"`
	EscalationTeam  string   `json:"escalation_team,omitempty"`
	ServiceTier     string   `json:"service_tier,omitempty"`
	BusinessImpact  string   `json:"business_impact,omitempty"`
	RemediationHint string   `json:"remediation_hint,omitempty"`
	Reasons         []string `json:"reasons,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary struct {
	Name            string   `json:"name"`
	Severity        string   `json:"severity,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	Purpose         string   `json:"purpose,omitempty"`
	RunbookURL      string   `json:"runbook_url,omitempty"`
	EscalationTeam  string   `json:"escalation_team,omitempty"`
	ServiceTier     string   `json:"service_tier,omitempty"`
	BusinessImpact  string   `json:"business_impact,omitempty"`
	RemediationHint string   `json:"remediation_hint,omitempty"`
	Checkpoints     int      `json:"checkpoints"`
	Reasons         []string `json:"reasons,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow struct {
	Name                    string   `json:"name,omitempty"`
	Severity                string   `json:"severity,omitempty"`
	SeverityRank            int      `json:"severity_rank,omitempty"`
	Owner                   string   `json:"owner,omitempty"`
	Purpose                 string   `json:"purpose,omitempty"`
	RunbookURL              string   `json:"runbook_url,omitempty"`
	EscalationTeam          string   `json:"escalation_team,omitempty"`
	ServiceTier             string   `json:"service_tier,omitempty"`
	BusinessImpact          string   `json:"business_impact,omitempty"`
	RemediationHint         string   `json:"remediation_hint,omitempty"`
	Reasons                 []string `json:"reasons,omitempty"`
	Statuses                []string `json:"statuses,omitempty"`
	MinPending              int      `json:"min_pending,omitempty"`
	LagAfter                string   `json:"lag_after,omitempty"`
	HeartbeatAfter          string   `json:"heartbeat_after,omitempty"`
	LeaseMissing            bool     `json:"lease_missing,omitempty"`
	LeaseExpired            bool     `json:"lease_expired,omitempty"`
	LeaseRenewWithin        string   `json:"lease_renew_within,omitempty"`
	LeaseRenewalRecommended bool     `json:"lease_renewal_recommended,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary struct {
	Policies                       int                                                 `json:"policies"`
	MissingOwnerPolicies           int                                                 `json:"missing_owner_policies,omitempty"`
	MissingPurposePolicies         int                                                 `json:"missing_purpose_policies,omitempty"`
	MissingEscalationTeamPolicies  int                                                 `json:"missing_escalation_team_policies,omitempty"`
	MissingServiceTierPolicies     int                                                 `json:"missing_service_tier_policies,omitempty"`
	RunbookPolicies                int                                                 `json:"runbook_policies,omitempty"`
	BusinessImpactPolicies         int                                                 `json:"business_impact_policies,omitempty"`
	RemediationHintPolicies        int                                                 `json:"remediation_hint_policies,omitempty"`
	ActionablePolicies             int                                                 `json:"actionable_policies,omitempty"`
	MissingRunbookPolicies         int                                                 `json:"missing_runbook_policies,omitempty"`
	MissingBusinessImpactPolicies  int                                                 `json:"missing_business_impact_policies,omitempty"`
	MissingRemediationHintPolicies int                                                 `json:"missing_remediation_hint_policies,omitempty"`
	SeverityCounts                 []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"severity_counts,omitempty"`
	OwnerCounts                    []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"owner_counts,omitempty"`
	PurposeCounts                  []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"purpose_counts,omitempty"`
	EscalationTeamCounts           []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"escalation_team_counts,omitempty"`
	ServiceTierCounts              []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"service_tier_counts,omitempty"`
	ReasonCounts                   []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"reason_counts,omitempty"`
	StatusCounts                   []gatewayPolicyIncidentHistoryCheckpointCountBucket `json:"status_counts,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint struct {
	Profile          string                                                                `json:"profile,omitempty"`
	MinSeverity      string                                                                `json:"min_severity"`
	Limit            int                                                                   `json:"limit,omitempty"`
	FieldFilters     []string                                                              `json:"field_filters,omitempty"`
	ReasonFilters    []string                                                              `json:"reason_filters,omitempty"`
	Passed           bool                                                                  `json:"passed"`
	FindingCount     int                                                                   `json:"finding_count"`
	ReturnedFindings int                                                                   `json:"returned_findings"`
	Truncated        bool                                                                  `json:"truncated,omitempty"`
	ErrorCount       int                                                                   `json:"error_count"`
	WarningCount     int                                                                   `json:"warning_count"`
	SeverityCounts   []gatewayPolicyIncidentHistoryCheckpointCountBucket                   `json:"severity_counts,omitempty"`
	FieldCounts      []gatewayPolicyIncidentHistoryCheckpointCountBucket                   `json:"field_counts,omitempty"`
	ReasonCounts     []gatewayPolicyIncidentHistoryCheckpointCountBucket                   `json:"reason_counts,omitempty"`
	PolicyCounts     []gatewayPolicyIncidentHistoryCheckpointCountBucket                   `json:"policy_counts,omitempty"`
	Findings         []gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFinding `json:"findings,omitempty"`
}

type gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFinding struct {
	Severity string `json:"severity"`
	Policy   string `json:"policy,omitempty"`
	Field    string `json:"field"`
	Reason   string `json:"reason"`
	Message  string `json:"message"`
}

type gatewayPolicyIncidentHistoryCheckpointCountBucket struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary struct {
	Value                              string                                                     `json:"value"`
	Missing                            bool                                                       `json:"missing,omitempty"`
	Checkpoints                        int                                                        `json:"checkpoints"`
	StatusCounts                       map[string]int                                             `json:"status_counts"`
	AttentionRequired                  bool                                                       `json:"attention_required"`
	AttentionCheckpoints               int                                                        `json:"attention_checkpoints"`
	ActiveLeases                       int                                                        `json:"active_leases"`
	MissingLeases                      int                                                        `json:"missing_leases"`
	ExpiredLeases                      int                                                        `json:"expired_leases"`
	LeaseRenewalRecommendedCheckpoints int                                                        `json:"lease_renewal_recommended_checkpoints"`
	AttentionReasonCounts              []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"attention_reason_counts,omitempty"`
	AlertSeverityCounts                []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_severity_counts,omitempty"`
	AlertPolicyReasonCounts            []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_reason_counts,omitempty"`
	AlertPolicyEscalationTeamCounts    []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_escalation_team_counts,omitempty"`
	AlertPolicyServiceTierCounts       []gatewayPolicyIncidentHistoryCheckpointCountBucket        `json:"alert_policy_service_tier_counts,omitempty"`
	AlertPolicyMatches                 []gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary `json:"alert_policy_matches,omitempty"`
	PendingCheckpoints                 int                                                        `json:"pending_checkpoints"`
	StaleCheckpoints                   int                                                        `json:"stale_checkpoints"`
	CursorMissingCheckpoints           int                                                        `json:"cursor_missing_checkpoints"`
	HeartbeatAttentionCheckpoints      int                                                        `json:"heartbeat_attention_checkpoints"`
	TotalPendingEvents                 int                                                        `json:"total_pending_events"`
	MaxPendingEvents                   int                                                        `json:"max_pending_events"`
	MaxLagSeconds                      int64                                                      `json:"max_lag_seconds"`
	MaxLastSeenAgeSeconds              int64                                                      `json:"max_last_seen_age_seconds"`
	attentionReasonCounts              map[string]int
	alertSeverityCounts                map[string]int
	alertPolicyReasonCounts            map[string]int
	alertPolicyEscalationTeamCounts    map[string]int
	alertPolicyServiceTierCounts       map[string]int
	alertPolicyMatches                 []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch
}

type gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow struct {
	Consumer                string                                                   `json:"consumer"`
	ConsumerHash            string                                                   `json:"consumer_hash"`
	Owner                   string                                                   `json:"owner,omitempty"`
	Purpose                 string                                                   `json:"purpose,omitempty"`
	EventID                 string                                                   `json:"event_id"`
	Status                  string                                                   `json:"status"`
	PendingEvents           int                                                      `json:"pending_events"`
	LagSeconds              int64                                                    `json:"lag_seconds,omitempty"`
	LastSeenAt              time.Time                                                `json:"last_seen_at,omitempty"`
	LastSeenAgeSeconds      int64                                                    `json:"last_seen_age_seconds,omitempty"`
	HeartbeatMissing        bool                                                     `json:"heartbeat_missing,omitempty"`
	HeartbeatStale          bool                                                     `json:"heartbeat_stale,omitempty"`
	LeaseOwner              string                                                   `json:"lease_owner,omitempty"`
	LeaseTokenHash          string                                                   `json:"lease_token_hash,omitempty"`
	LeaseUntil              time.Time                                                `json:"lease_until,omitempty"`
	LeaseActive             bool                                                     `json:"lease_active,omitempty"`
	LeaseMissing            bool                                                     `json:"lease_missing,omitempty"`
	LeaseExpired            bool                                                     `json:"lease_expired,omitempty"`
	LeaseExpiresInSeconds   int64                                                    `json:"lease_expires_in_seconds,omitempty"`
	LeaseRenewalRecommended bool                                                     `json:"lease_renewal_recommended,omitempty"`
	AttentionRequired       bool                                                     `json:"attention_required"`
	AttentionReasons        []string                                                 `json:"attention_reasons,omitempty"`
	AlertSeverity           string                                                   `json:"alert_severity,omitempty"`
	AlertPolicyMatches      []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch `json:"alert_policy_matches,omitempty"`
	NextEventID             string                                                   `json:"next_event_id,omitempty"`
	LastEventID             string                                                   `json:"last_event_id,omitempty"`
}

type gatewayPolicyIncidentHistorySummaryResponse struct {
	IncidentID                string                                        `json:"incident_id"`
	Action                    string                                        `json:"action"`
	Event                     string                                        `json:"event"`
	Actor                     string                                        `json:"actor"`
	ServiceName               string                                        `json:"service_name"`
	RoutePath                 string                                        `json:"route_path"`
	Reason                    string                                        `json:"reason"`
	Assignee                  string                                        `json:"assignee"`
	AfterEventID              string                                        `json:"after_event_id"`
	CursorFound               bool                                          `json:"cursor_found"`
	NextCursor                string                                        `json:"next_cursor"`
	Checkpoint                string                                        `json:"checkpoint"`
	CheckpointLoaded          bool                                          `json:"checkpoint_loaded"`
	CheckpointCursor          string                                        `json:"checkpoint_cursor"`
	CheckpointStoreConfigured bool                                          `json:"checkpoint_store_configured"`
	CheckpointAdvanced        bool                                          `json:"checkpoint_advanced"`
	CheckpointPersisted       bool                                          `json:"checkpoint_persisted"`
	RequireCheckpointLease    bool                                          `json:"require_checkpoint_lease,omitempty"`
	RenewCheckpointLease      bool                                          `json:"renew_checkpoint_lease,omitempty"`
	CheckpointLeaseRenewed    bool                                          `json:"checkpoint_lease_renewed,omitempty"`
	CheckpointLease           map[string]interface{}                        `json:"checkpoint_lease,omitempty"`
	Since                     time.Time                                     `json:"since"`
	Until                     time.Time                                     `json:"until"`
	Limit                     int                                           `json:"limit"`
	GeneratedAt               time.Time                                     `json:"generated_at"`
	HistoryStoreConfigured    bool                                          `json:"history_store_configured"`
	TotalEvents               int                                           `json:"total_events"`
	MatchedEvents             int                                           `json:"matched_events"`
	DistinctIncidents         int                                           `json:"distinct_incidents"`
	FirstOccurredAt           time.Time                                     `json:"first_occurred_at"`
	LastOccurredAt            time.Time                                     `json:"last_occurred_at"`
	ByAction                  []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_action"`
	ByEvent                   []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_event"`
	ByService                 []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_service"`
	ByRoute                   []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_route"`
	ByReason                  []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_reason"`
	ByAssignee                []gatewayPolicyIncidentHistorySummaryBucket   `json:"by_assignee"`
	Incidents                 []gatewayPolicyIncidentHistoryIncidentSummary `json:"incidents"`
}

type gatewayPolicyIncidentHistorySummaryBucket struct {
	Value           string    `json:"value"`
	Count           int       `json:"count"`
	FirstOccurredAt time.Time `json:"first_occurred_at"`
	LastOccurredAt  time.Time `json:"last_occurred_at"`
}

type gatewayPolicyIncidentHistoryIncidentSummary struct {
	IncidentID      string    `json:"incident_id"`
	EventCount      int       `json:"event_count"`
	ServiceName     string    `json:"service_name,omitempty"`
	RoutePath       string    `json:"route_path,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	Severity        string    `json:"severity,omitempty"`
	FirstAction     string    `json:"first_action,omitempty"`
	LastAction      string    `json:"last_action,omitempty"`
	LastEvent       string    `json:"last_event,omitempty"`
	LastActor       string    `json:"last_actor,omitempty"`
	LastAssignee    string    `json:"last_assignee,omitempty"`
	LastNote        string    `json:"last_note,omitempty"`
	FirstOccurredAt time.Time `json:"first_occurred_at"`
	LastOccurredAt  time.Time `json:"last_occurred_at"`
	lastEventID     string
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistoryIndex(w http.ResponseWriter, r *http.Request) {
	api.writeGatewayPolicyIncidentHistory(w, r, "")
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistoryCheckpoints(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history checkpoint query", err), http.StatusBadRequest)
		return
	}
	records, totalCheckpoints, err := api.listGatewayPolicyIncidentHistoryCheckpointViews(options, now)
	if err != nil {
		api.writeManagedError(w, managedError("policy_incident_history_checkpoints_unavailable", "Failed to load policy incident history checkpoints", err), http.StatusInternalServerError)
		return
	}
	summary := buildGatewayPolicyIncidentHistoryCheckpointHealthSummary(records, totalCheckpoints)
	api.writeJSON(w, map[string]interface{}{
		"checkpoint":                     options.Consumer,
		"owner":                          options.Owner,
		"purpose":                        options.Purpose,
		"escalation_team":                options.EscalationTeam,
		"service_tier":                   options.ServiceTier,
		"lease_owner":                    options.LeaseOwner,
		"status":                         options.Status,
		"pending_only":                   options.PendingOnly,
		"attention_only":                 options.AttentionOnly,
		"leased_only":                    options.LeasedOnly,
		"active_lease_only":              options.ActiveLeaseOnly,
		"missing_lease_only":             options.MissingLeaseOnly,
		"expired_lease_only":             options.ExpiredLeaseOnly,
		"lease_renew_within":             options.LeaseRenewWithinSource,
		"lease_renewal_recommended_only": options.LeaseRenewalRecommendedOnly,
		"min_alert_severity":             options.MinAlertSeverity,
		"alert_policy":                   options.AlertPolicy,
		"alert_policy_reason":            options.AlertPolicyReason,
		"attention_reason":               options.AttentionReason,
		"min_pending":                    options.MinPending,
		"lag_after":                      options.LagAfterSource,
		"heartbeat_after":                options.HeartbeatAfterSource,
		"checkpoint_store_configured":    api.policyIncidentHistoryCheckpointConfigured(),
		"total_checkpoints":              totalCheckpoints,
		"matched_checkpoints":            len(records),
		"summary":                        summary,
		"checkpoints":                    records,
		"generated_at":                   now,
	})
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistoryCheckpointSummary(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history checkpoint summary query", err), http.StatusBadRequest)
		return
	}
	topLimit := parsePositiveIntQuery(r, "top", 5)
	records, totalCheckpoints, err := api.listGatewayPolicyIncidentHistoryCheckpointViews(options, now)
	if err != nil {
		api.writeManagedError(w, managedError("policy_incident_history_checkpoint_summary_unavailable", "Failed to load policy incident history checkpoint summary", err), http.StatusInternalServerError)
		return
	}
	summary := buildGatewayPolicyIncidentHistoryCheckpointHealthSummary(records, totalCheckpoints)
	api.writeJSON(w, map[string]interface{}{
		"checkpoint":                     options.Consumer,
		"owner":                          options.Owner,
		"purpose":                        options.Purpose,
		"escalation_team":                options.EscalationTeam,
		"service_tier":                   options.ServiceTier,
		"lease_owner":                    options.LeaseOwner,
		"status":                         options.Status,
		"pending_only":                   options.PendingOnly,
		"attention_only":                 options.AttentionOnly,
		"leased_only":                    options.LeasedOnly,
		"active_lease_only":              options.ActiveLeaseOnly,
		"missing_lease_only":             options.MissingLeaseOnly,
		"expired_lease_only":             options.ExpiredLeaseOnly,
		"lease_renew_within":             options.LeaseRenewWithinSource,
		"lease_renewal_recommended_only": options.LeaseRenewalRecommendedOnly,
		"min_alert_severity":             options.MinAlertSeverity,
		"alert_policy":                   options.AlertPolicy,
		"alert_policy_reason":            options.AlertPolicyReason,
		"attention_reason":               options.AttentionReason,
		"min_pending":                    options.MinPending,
		"lag_after":                      options.LagAfterSource,
		"heartbeat_after":                options.HeartbeatAfterSource,
		"top":                            topLimit,
		"checkpoint_store_configured":    api.policyIncidentHistoryCheckpointConfigured(),
		"total_checkpoints":              totalCheckpoints,
		"matched_checkpoints":            len(records),
		"summary":                        summary,
		"top_alert_policy_checkpoints":   gatewayPolicyIncidentHistoryCheckpointTopAlertPolicyRows(records, topLimit),
		"top_attention_checkpoints":      gatewayPolicyIncidentHistoryCheckpointTopAttentionRows(records, topLimit),
		"top_lease_missing_checkpoints":  gatewayPolicyIncidentHistoryCheckpointTopLeaseMissingRows(records, topLimit),
		"top_lease_renewal_checkpoints":  gatewayPolicyIncidentHistoryCheckpointTopLeaseRenewalRows(records, topLimit),
		"top_pending_checkpoints":        gatewayPolicyIncidentHistoryCheckpointTopPendingRows(records, topLimit),
		"top_lagging_checkpoints":        gatewayPolicyIncidentHistoryCheckpointTopLaggingRows(records, topLimit),
		"top_heartbeat_checkpoints":      gatewayPolicyIncidentHistoryCheckpointTopHeartbeatRows(records, topLimit),
		"generated_at":                   now,
	})
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistoryCheckpointAlertPolicies(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	options, err := parseGatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history checkpoint alert policy query", err), http.StatusBadRequest)
		return
	}
	policies := api.gatewayPolicyIncidentHistoryCheckpointAlertPolicies()
	rows := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRows(policies, options)
	response := map[string]interface{}{
		"policy":                        options.Name,
		"owner":                         options.Owner,
		"purpose":                       options.Purpose,
		"escalation_team":               options.EscalationTeam,
		"service_tier":                  options.ServiceTier,
		"min_alert_severity":            options.MinAlertSeverity,
		"reason":                        options.Reason,
		"lint_enabled":                  options.Lint,
		"lint_profile":                  options.LintProfile,
		"lint_min_severity":             options.LintMinSeverity,
		"lint_limit":                    options.LintLimit,
		"lint_fields":                   options.LintFields,
		"lint_reasons":                  options.LintReasons,
		"fail_on_lint":                  options.FailOnLint,
		"fail_on_lint_min_severity":     options.FailOnLintMinSeverity,
		"actionable_only":               options.ActionableOnly,
		"missing_actionability_only":    options.MissingActionabilityOnly,
		"missing_runbook_only":          options.MissingRunbookOnly,
		"missing_business_impact_only":  options.MissingBusinessImpactOnly,
		"missing_remediation_hint_only": options.MissingRemediationHintOnly,
		"configured":                    len(policies) > 0,
		"total_policies":                len(policies),
		"matched_policies":              len(rows),
		"summary":                       gatewayPolicyIncidentHistoryCheckpointBuildAlertPolicyCatalogSummary(rows),
		"reason_values":                 gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogReasonValues(),
		"lint_profile_values":           gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValues(),
		"lint_severity_values":          gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValues(),
		"lint_field_values":             gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFieldValues(),
		"lint_reason_values":            gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintReasonValues(),
		"policies":                      rows,
		"generated_at":                  now,
	}
	if options.Lint {
		lint := gatewayPolicyIncidentHistoryCheckpointBuildAlertPolicyCatalogLint(rows, options.LintProfile, options.LintMinSeverity, options.LintLimit, options.LintFields, options.LintReasons)
		response["lint"] = lint
		response["lint_passed"] = lint.Passed
		failLint := lint
		if options.FailOnLintMinSeverity != options.LintMinSeverity {
			failLint = gatewayPolicyIncidentHistoryCheckpointBuildAlertPolicyCatalogLint(rows, options.LintProfile, options.FailOnLintMinSeverity, options.LintLimit, options.LintFields, options.LintReasons)
		}
		response["fail_on_lint_passed"] = failLint.Passed
		if options.FailOnLint && !failLint.Passed {
			api.writeStructuredErrorWithCode(w, coreerrors.CodeConflict, "Checkpoint alert policy catalog lint failed", http.StatusConflict, map[string]interface{}{
				"lint":                      failLint,
				"reported_lint":             lint,
				"matched_policies":          len(rows),
				"lint_profile":              options.LintProfile,
				"lint_min_severity":         options.LintMinSeverity,
				"lint_limit":                options.LintLimit,
				"lint_fields":               options.LintFields,
				"lint_reasons":              options.LintReasons,
				"fail_on_lint_min_severity": options.FailOnLintMinSeverity,
			})
			return
		}
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) heartbeatGatewayPolicyIncidentHistoryCheckpoint(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	consumer := gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r)
	if consumer == "" {
		api.writeManagedError(w, managedRequiredFieldError("checkpoint or consumer query parameter is required"), http.StatusBadRequest)
		return
	}
	requireLease := parseBoolQuery(r, "require_checkpoint_lease", parseBoolQuery(r, "require_lease", false))
	renewLease := parseBoolQuery(r, "renew_checkpoint_lease", parseBoolQuery(r, "renew_lease", false))
	leaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r)
	renewLeaseTTL, renewLeaseTTLText, err := gatewayPolicyIncidentHistoryCheckpointRenewLeaseTTLFromRequest(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError(err.Error(), err), http.StatusBadRequest)
		return
	}

	configured := api.policyIncidentHistoryCheckpointConfigured()
	var record gatewayPolicyIncidentHistoryCheckpointRecord
	var found bool
	persisted := false
	leaseRenewed := false
	heartbeat := func() error {
		record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
		if record.Consumer == "" {
			record.Consumer = consumer
		}
		if record.ConsumerHash == "" {
			record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		}
		if record.UpdatedAt.IsZero() {
			record.UpdatedAt = now
		}
		if r.URL.Query().Has("owner") {
			record.Owner = strings.TrimSpace(r.URL.Query().Get("owner"))
		}
		if r.URL.Query().Has("purpose") {
			record.Purpose = strings.TrimSpace(r.URL.Query().Get("purpose"))
		}
		record.Owner = strings.TrimSpace(record.Owner)
		record.Purpose = strings.TrimSpace(record.Purpose)
		record.Version = 1
		record.Consumer = consumer
		record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		record.LastSeenAt = now
		if !configured {
			if requireLease {
				return managedError(coreerrors.CodeConflict, "Policy incident history checkpoint lease enforcement requires checkpoint storage", nil)
			}
			if renewLease {
				return managedError(coreerrors.CodeConflict, "Policy incident history checkpoint lease renewal requires checkpoint storage", nil)
			}
			return nil
		}
		if requireLease || renewLease {
			leaseActive := gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
			leaseTokenMatches := gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record, consumer, leaseToken)
			if leaseActive && !leaseTokenMatches {
				return gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record)
			}
			if !leaseActive || !leaseTokenMatches {
				return gatewayPolicyIncidentHistoryCheckpointLeaseRequiredError(record, now)
			}
		}
		if renewLease {
			record.LeaseUntil = now.Add(renewLeaseTTL)
			record.LeaseUpdatedAt = now
			leaseRenewed = true
		}
		if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), record); err != nil {
			return err
		}
		persisted = true
		api.recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(record, now, false, false)
		return nil
	}
	if configured {
		if err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, heartbeat); err != nil {
			api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_heartbeat_failed", "Failed to persist policy incident history checkpoint heartbeat")
			return
		}
	} else if err := heartbeat(); err != nil {
		api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_heartbeat_failed", "Failed to persist policy incident history checkpoint heartbeat")
		return
	}

	payload := map[string]interface{}{
		"checkpoint":                  consumer,
		"checkpoint_store_configured": configured,
		"found":                       found,
		"created":                     persisted && !found,
		"updated":                     persisted && found,
		"require_checkpoint_lease":    requireLease,
		"renew_checkpoint_lease":      renewLease,
		"checkpoint_lease_renewed":    leaseRenewed,
		"owner":                       record.Owner,
		"purpose":                     record.Purpose,
		"event_id":                    record.EventID,
		"updated_at":                  record.UpdatedAt,
		"last_seen_at":                record.LastSeenAt,
		"generated_at":                now,
	}
	if requireLease || renewLease || strings.TrimSpace(record.LeaseTokenHash) != "" || !record.LeaseUntil.IsZero() || strings.TrimSpace(leaseToken) != "" {
		renewWithin, renewWithinSource := parseDurationQuery(r, "renew_within", gatewayPolicyIncidentHistoryCheckpointRenewWithin, "1m")
		leaseStatus := buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(consumer, configured, found, record, leaseToken, renewWithin, renewWithinSource, requireLease || renewLease, now)
		addGatewayPolicyIncidentHistoryCheckpointLeaseRenewalStatus(leaseStatus, gatewayPolicyIncidentHistoryQuery{
			RenewLease:        renewLease,
			RenewLeaseTTL:     renewLeaseTTL,
			RenewLeaseTTLText: renewLeaseTTLText,
		}, leaseRenewed)
		payload["checkpoint_lease"] = leaseStatus
	}
	api.writeJSON(w, payload)
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistoryCheckpointLease(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	consumer := gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r)
	if consumer == "" {
		api.writeManagedError(w, managedRequiredFieldError("checkpoint or consumer query parameter is required"), http.StatusBadRequest)
		return
	}
	leaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r)
	renewWithin, renewWithinSource := parseDurationQuery(r, "renew_within", gatewayPolicyIncidentHistoryCheckpointRenewWithin, "1m")
	configured := api.policyIncidentHistoryCheckpointConfigured()

	var record gatewayPolicyIncidentHistoryCheckpointRecord
	var found bool
	if configured {
		if err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, func() error {
			record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
			return nil
		}); err != nil {
			api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_lease_status_failed", "Failed to load policy incident history checkpoint lease")
			return
		}
	}

	api.writeJSON(w, buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(consumer, configured, found, record, leaseToken, renewWithin, renewWithinSource, false, now))
}

func (api *ManagementAPI) leaseGatewayPolicyIncidentHistoryCheckpoint(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	consumer := gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r)
	if consumer == "" {
		api.writeManagedError(w, managedRequiredFieldError("checkpoint or consumer query parameter is required"), http.StatusBadRequest)
		return
	}
	leaseOwner := gatewayPolicyIncidentHistoryCheckpointLeaseOwnerFromRequest(r)
	if leaseOwner == "" {
		api.writeManagedError(w, managedRequiredFieldError("lease_owner or worker query parameter is required"), http.StatusBadRequest)
		return
	}
	leaseTTL, leaseTTLSource, err := gatewayPolicyIncidentHistoryCheckpointLeaseTTLFromRequest(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history checkpoint lease query", err), http.StatusBadRequest)
		return
	}
	leaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r)
	if leaseToken == "" {
		leaseToken, err = gatewayPolicyIncidentHistoryCheckpointGenerateLeaseToken()
		if err != nil {
			api.writeManagedError(w, managedError("policy_incident_history_checkpoint_lease_token_failed", "Failed to generate policy incident history checkpoint lease token", err), http.StatusInternalServerError)
			return
		}
	}

	configured := api.policyIncidentHistoryCheckpointConfigured()
	if !configured {
		api.writeJSON(w, map[string]interface{}{
			"checkpoint":                  consumer,
			"checkpoint_store_configured": false,
			"lease_acquired":              false,
			"lease_owner":                 leaseOwner,
			"lease_ttl":                   leaseTTLSource,
			"lease_ttl_seconds":           int64(leaseTTL.Seconds()),
			"generated_at":                now,
		})
		return
	}

	var record gatewayPolicyIncidentHistoryCheckpointRecord
	var found bool
	leaseTokenHash := gatewayPolicyIncidentHistoryCheckpointLeaseTokenHash(consumer, leaseToken)
	renewed := false
	force := parseBoolQuery(r, "force", false)
	if err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, func() error {
		record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
		renewed = gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now) && strings.TrimSpace(record.LeaseTokenHash) == leaseTokenHash
		if gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now) && !renewed && !force {
			return gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record)
		}
		if record.Consumer == "" {
			record.Consumer = consumer
		}
		if record.ConsumerHash == "" {
			record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		}
		if record.UpdatedAt.IsZero() {
			record.UpdatedAt = now
		}
		if r.URL.Query().Has("owner") {
			record.Owner = strings.TrimSpace(r.URL.Query().Get("owner"))
		}
		if r.URL.Query().Has("purpose") {
			record.Purpose = strings.TrimSpace(r.URL.Query().Get("purpose"))
		}
		record.Version = 1
		record.Consumer = consumer
		record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		record.Owner = strings.TrimSpace(record.Owner)
		record.Purpose = strings.TrimSpace(record.Purpose)
		record.LastSeenAt = now
		record.LeaseOwner = leaseOwner
		record.LeaseTokenHash = leaseTokenHash
		record.LeaseUntil = now.Add(leaseTTL)
		record.LeaseUpdatedAt = now

		if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), record); err != nil {
			return err
		}
		api.recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(record, now, false, false)
		return nil
	}); err != nil {
		api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_lease_failed", "Failed to persist policy incident history checkpoint lease")
		return
	}

	api.writeJSON(w, map[string]interface{}{
		"checkpoint":                  consumer,
		"checkpoint_store_configured": configured,
		"found":                       found,
		"created":                     !found,
		"lease_acquired":              true,
		"lease_renewed":               renewed,
		"lease_forced":                force && !renewed,
		"lease_owner":                 record.LeaseOwner,
		"lease_token":                 leaseToken,
		"lease_token_hash":            record.LeaseTokenHash,
		"lease_until":                 record.LeaseUntil,
		"lease_updated_at":            record.LeaseUpdatedAt,
		"lease_active":                true,
		"lease_ttl":                   leaseTTLSource,
		"lease_ttl_seconds":           int64(leaseTTL.Seconds()),
		"owner":                       record.Owner,
		"purpose":                     record.Purpose,
		"event_id":                    record.EventID,
		"updated_at":                  record.UpdatedAt,
		"last_seen_at":                record.LastSeenAt,
		"generated_at":                now,
	})
}

func (api *ManagementAPI) releaseGatewayPolicyIncidentHistoryCheckpointLease(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	consumer := gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r)
	if consumer == "" {
		api.writeManagedError(w, managedRequiredFieldError("checkpoint or consumer query parameter is required"), http.StatusBadRequest)
		return
	}
	force := parseBoolQuery(r, "force", false)
	leaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r)
	if strings.TrimSpace(leaseToken) == "" && !force {
		api.writeManagedError(w, managedRequiredFieldError("lease_token or token query parameter is required unless force=true"), http.StatusBadRequest)
		return
	}

	configured := api.policyIncidentHistoryCheckpointConfigured()
	if !configured {
		_, found := api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
		api.writeJSON(w, map[string]interface{}{
			"checkpoint":                  consumer,
			"checkpoint_store_configured": configured,
			"found":                       found,
			"lease_released":              false,
			"generated_at":                now,
		})
		return
	}
	var record gatewayPolicyIncidentHistoryCheckpointRecord
	var found bool
	var wasActive bool
	var wasExpired bool
	var previousOwner string
	if err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, func() error {
		record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
		if !found {
			return nil
		}
		if strings.TrimSpace(record.LeaseTokenHash) != "" && !force && !gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record, consumer, leaseToken) {
			return gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record)
		}
		wasActive = gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
		wasExpired = gatewayPolicyIncidentHistoryCheckpointLeaseExpired(record, now)
		previousOwner = strings.TrimSpace(record.LeaseOwner)
		record.LeaseOwner = ""
		record.LeaseTokenHash = ""
		record.LeaseUntil = time.Time{}
		record.LeaseUpdatedAt = time.Time{}
		if !force {
			record.LastSeenAt = now
		}
		if record.UpdatedAt.IsZero() {
			record.UpdatedAt = now
		}
		if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), record); err != nil {
			return err
		}
		if !force {
			api.recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(record, now, false, false)
		}
		return nil
	}); err != nil {
		api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_lease_release_failed", "Failed to release policy incident history checkpoint lease")
		return
	}
	if !found {
		api.writeJSON(w, map[string]interface{}{
			"checkpoint":                  consumer,
			"checkpoint_store_configured": configured,
			"found":                       false,
			"lease_released":              false,
			"generated_at":                now,
		})
		return
	}

	api.writeJSON(w, map[string]interface{}{
		"checkpoint":                  consumer,
		"checkpoint_store_configured": configured,
		"found":                       found,
		"lease_released":              wasActive || wasExpired || previousOwner != "",
		"lease_owner":                 previousOwner,
		"lease_active":                false,
		"lease_was_active":            wasActive,
		"lease_was_expired":           wasExpired,
		"force":                       force,
		"owner":                       record.Owner,
		"purpose":                     record.Purpose,
		"event_id":                    record.EventID,
		"updated_at":                  record.UpdatedAt,
		"last_seen_at":                record.LastSeenAt,
		"generated_at":                now,
	})
}

func (api *ManagementAPI) deleteGatewayPolicyIncidentHistoryCheckpoint(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	consumer := gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r)
	if consumer == "" {
		api.writeManagedError(w, managedRequiredFieldError("checkpoint or consumer query parameter is required"), http.StatusBadRequest)
		return
	}
	requireLease := parseBoolQuery(r, "require_checkpoint_lease", parseBoolQuery(r, "require_lease", false))
	leaseToken := gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r)
	force := parseBoolQuery(r, "force", false)
	configured := api.policyIncidentHistoryCheckpointConfigured()
	var record gatewayPolicyIncidentHistoryCheckpointRecord
	var found bool
	removed := false
	if configured {
		err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, func() error {
			record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
			if found && requireLease && !force {
				leaseActive := gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
				leaseTokenMatches := gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record, consumer, leaseToken)
				if leaseActive && !leaseTokenMatches {
					return gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record)
				}
				if !leaseActive || !leaseTokenMatches {
					return gatewayPolicyIncidentHistoryCheckpointLeaseRequiredError(record, now)
				}
			}
			err := api.effectiveAdminStore().RemoveJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer))
			if err != nil && !isAdminRecordNotFound(err) {
				return err
			}
			removed = err == nil
			return nil
		})
		if err != nil {
			api.writeGatewayPolicyIncidentHistoryCheckpointMutationError(w, err, "policy_incident_history_checkpoint_remove_failed", "Failed to remove policy incident history checkpoint")
			return
		}
	} else {
		record, found = api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
	}
	if removed {
		api.clearGatewayPolicyIncidentHistoryCheckpointMetrics(record)
	}
	payload := map[string]interface{}{
		"checkpoint":                  consumer,
		"checkpoint_store_configured": configured,
		"found":                       found,
		"removed":                     removed,
		"require_checkpoint_lease":    requireLease,
		"force":                       force,
		"event_id":                    record.EventID,
		"updated_at":                  record.UpdatedAt,
		"generated_at":                now,
	}
	if requireLease || strings.TrimSpace(record.LeaseTokenHash) != "" || !record.LeaseUntil.IsZero() || strings.TrimSpace(leaseToken) != "" {
		payload["checkpoint_lease"] = buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(consumer, configured, found, record, leaseToken, gatewayPolicyIncidentHistoryCheckpointRenewWithin, "1m", requireLease, now)
	}
	api.writeJSON(w, payload)
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistorySummary(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	query, err := parseGatewayPolicyIncidentHistoryQuery(r, "")
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history summary query", err), http.StatusBadRequest)
		return
	}
	query, checkpointRecord, checkpointLoaded, err := api.prepareGatewayPolicyIncidentHistoryCheckpoint(query)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history summary query", err), http.StatusBadRequest)
		return
	}
	records, matchedEvents, cursorFound, err := api.listGatewayPolicyIncidentHistoryRecords(query, false)
	if err != nil {
		api.writeManagedError(w, managedError("policy_incident_history_unavailable", "Failed to load policy incident history summary", err), http.StatusInternalServerError)
		return
	}
	nextCursor := gatewayPolicyIncidentHistoryNextCursor(query.AfterEventID, records)
	responseCheckpointRecord := checkpointRecord
	checkpointRecord, checkpointFound, checkpointAdvanced, checkpointPersisted, checkpointLeaseRenewed, err := api.advanceGatewayPolicyIncidentHistoryCheckpoint(query, checkpointRecord, checkpointLoaded, nextCursor, now)
	if err != nil {
		api.writeManagedError(w, err, http.StatusConflict)
		return
	}
	response := buildGatewayPolicyIncidentHistorySummary(query, records, matchedEvents, cursorFound, responseCheckpointRecord, checkpointLoaded, checkpointAdvanced, checkpointPersisted, api.policyIncidentHistoryConfigured(), api.policyIncidentHistoryCheckpointConfigured(), now)
	response.CheckpointLeaseRenewed = checkpointLeaseRenewed
	if strings.TrimSpace(query.Checkpoint) != "" {
		renewWithin, renewWithinSource := parseDurationQuery(r, "renew_within", gatewayPolicyIncidentHistoryCheckpointRenewWithin, "1m")
		response.CheckpointLease = buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(query.Checkpoint, response.CheckpointStoreConfigured, checkpointFound, checkpointRecord, query.LeaseToken, renewWithin, renewWithinSource, query.RequireLease, now)
		addGatewayPolicyIncidentHistoryCheckpointLeaseRenewalStatus(response.CheckpointLease, query, checkpointLeaseRenewed)
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) getGatewayPolicyIncidentHistory(w http.ResponseWriter, r *http.Request) {
	incidentID := strings.TrimSpace(mux.Vars(r)["id"])
	if incidentID == "" {
		api.writeManagedError(w, managedRequiredFieldError("Incident ID is required"), http.StatusBadRequest)
		return
	}
	api.writeGatewayPolicyIncidentHistory(w, r, incidentID)
}

func (api *ManagementAPI) writeGatewayPolicyIncidentHistory(w http.ResponseWriter, r *http.Request, incidentID string) {
	now := time.Now().UTC()
	query, err := parseGatewayPolicyIncidentHistoryQuery(r, incidentID)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history query", err), http.StatusBadRequest)
		return
	}
	query, checkpointRecord, checkpointLoaded, err := api.prepareGatewayPolicyIncidentHistoryCheckpoint(query)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history query", err), http.StatusBadRequest)
		return
	}
	records, matchedEvents, cursorFound, err := api.listGatewayPolicyIncidentHistory(query)
	if err != nil {
		api.writeManagedError(w, managedError("policy_incident_history_unavailable", "Failed to load policy incident history", err), http.StatusInternalServerError)
		return
	}
	nextCursor := gatewayPolicyIncidentHistoryNextCursor(query.AfterEventID, records)
	responseCheckpointCursor := checkpointRecord.EventID
	checkpointRecord, checkpointFound, checkpointAdvanced, checkpointPersisted, checkpointLeaseRenewed, err := api.advanceGatewayPolicyIncidentHistoryCheckpoint(query, checkpointRecord, checkpointLoaded, nextCursor, now)
	if err != nil {
		api.writeManagedError(w, err, http.StatusConflict)
		return
	}
	payload := map[string]interface{}{
		"incident_id":                 query.IncidentID,
		"total_events":                len(records),
		"matched_events":              matchedEvents,
		"has_more":                    matchedEvents > len(records),
		"events":                      records,
		"generated_at":                now,
		"history_store_configured":    api.policyIncidentHistoryConfigured(),
		"action":                      query.Action,
		"event":                       query.Event,
		"actor":                       query.Actor,
		"service_name":                query.ServiceName,
		"route_path":                  query.RoutePath,
		"reason":                      query.Reason,
		"assignee":                    query.Assignee,
		"after_event_id":              query.AfterEventID,
		"cursor_found":                cursorFound,
		"next_cursor":                 nextCursor,
		"last_event_id":               nextCursor,
		"checkpoint":                  query.Checkpoint,
		"checkpoint_loaded":           checkpointLoaded,
		"checkpoint_cursor":           responseCheckpointCursor,
		"checkpoint_store_configured": api.policyIncidentHistoryCheckpointConfigured(),
		"checkpoint_advanced":         checkpointAdvanced,
		"checkpoint_persisted":        checkpointPersisted,
		"require_checkpoint_lease":    query.RequireLease,
		"renew_checkpoint_lease":      query.RenewLease,
		"checkpoint_lease_renewed":    checkpointLeaseRenewed,
		"since":                       query.Since,
		"until":                       query.Until,
		"limit":                       query.Limit,
	}
	if strings.TrimSpace(query.Checkpoint) != "" {
		renewWithin, renewWithinSource := parseDurationQuery(r, "renew_within", gatewayPolicyIncidentHistoryCheckpointRenewWithin, "1m")
		leaseStatus := buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(query.Checkpoint, api.policyIncidentHistoryCheckpointConfigured(), checkpointFound, checkpointRecord, query.LeaseToken, renewWithin, renewWithinSource, query.RequireLease, now)
		addGatewayPolicyIncidentHistoryCheckpointLeaseRenewalStatus(leaseStatus, query, checkpointLeaseRenewed)
		payload["checkpoint_lease"] = leaseStatus
	}
	api.writeJSON(w, payload)
}

func (api *ManagementAPI) policyIncidentHistoryConfigured() bool {
	return api != nil && adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistory)
}

func (api *ManagementAPI) policyIncidentHistoryCheckpointConfigured() bool {
	return api != nil && adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistoryCheckpoints)
}

func (api *ManagementAPI) withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer string, fn func() error) error {
	return api.withAdminJSONRecordLock(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), fn)
}

func (api *ManagementAPI) withAdminJSONRecordLock(collection AdminCollection, id string, fn func() error) error {
	if fn == nil {
		return nil
	}
	store := api.effectiveAdminStore()
	if locker, ok := store.(AdminRecordLocker); ok {
		return locker.WithJSONRecordLock(collection, id, fn)
	}
	if api == nil {
		return fn()
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	return fn()
}

func (api *ManagementAPI) writeGatewayPolicyIncidentHistoryCheckpointMutationError(w http.ResponseWriter, err error, code, message string) {
	if err == nil {
		return
	}
	if coreerrors.CodeOf(err) == coreerrors.CodeConflict {
		api.writeManagedError(w, err, http.StatusConflict)
		return
	}
	if errors.Is(err, errAdminRecordLockBusy) {
		api.writeManagedError(w, managedError(coreerrors.CodeConflict, "Policy incident history checkpoint is currently locked by another writer", err), http.StatusConflict)
		return
	}
	api.writeManagedError(w, managedError(code, message, err), http.StatusInternalServerError)
}

func parseGatewayPolicyIncidentHistoryQuery(r *http.Request, incidentID string) (gatewayPolicyIncidentHistoryQuery, error) {
	query := gatewayPolicyIncidentHistoryQuery{
		IncidentID:        strings.TrimSpace(incidentID),
		Action:            strings.TrimSpace(r.URL.Query().Get("action")),
		Event:             strings.TrimSpace(r.URL.Query().Get("event")),
		Actor:             strings.TrimSpace(r.URL.Query().Get("actor")),
		ServiceName:       strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("service_name"), r.URL.Query().Get("service"))),
		RoutePath:         strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("route_path"), r.URL.Query().Get("route"))),
		Reason:            strings.TrimSpace(r.URL.Query().Get("reason")),
		Assignee:          strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("assignee"), r.URL.Query().Get("assigned_to"))),
		AfterEventID:      strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("after_event_id"), r.URL.Query().Get("after"))),
		Checkpoint:        strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("checkpoint"), r.URL.Query().Get("consumer"))),
		AdvanceCheckpoint: parseBoolQuery(r, "advance_checkpoint", false),
		RequireLease:      parseBoolQuery(r, "require_checkpoint_lease", parseBoolQuery(r, "require_lease", false)),
		RenewLease:        parseBoolQuery(r, "renew_checkpoint_lease", parseBoolQuery(r, "renew_lease", false)),
		LeaseToken:        gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r),
		Limit:             parsePositiveIntQuery(r, "limit", 0),
	}
	var err error
	query.RenewLeaseTTL, query.RenewLeaseTTLText, err = gatewayPolicyIncidentHistoryCheckpointRenewLeaseTTLFromRequest(r)
	if err != nil {
		return gatewayPolicyIncidentHistoryQuery{}, err
	}
	if query.IncidentID == "" {
		query.IncidentID = strings.TrimSpace(r.URL.Query().Get("incident_id"))
	}
	query.Since, err = parseOptionalRFC3339QueryTime(r, "since")
	if err != nil {
		return gatewayPolicyIncidentHistoryQuery{}, err
	}
	query.Until, err = parseOptionalRFC3339QueryTime(r, "until")
	if err != nil {
		return gatewayPolicyIncidentHistoryQuery{}, err
	}
	if !query.Since.IsZero() && !query.Until.IsZero() && query.Since.After(query.Until) {
		return gatewayPolicyIncidentHistoryQuery{}, fmt.Errorf("since must be before until")
	}
	return query, nil
}

func parseGatewayPolicyIncidentHistoryCheckpointListOptions(r *http.Request) (gatewayPolicyIncidentHistoryCheckpointListOptions, error) {
	lagAfter, lagAfterSource := parseDurationQuery(r, "lag_after", 0, "")
	heartbeatAfter, heartbeatAfterSource := parseDurationQuery(r, "heartbeat_after", 0, "")
	leaseRenewWithin, leaseRenewWithinSource := parseDurationQuery(r, "lease_renew_within", 0, "")
	if strings.TrimSpace(r.URL.Query().Get("lease_renew_within")) == "" {
		leaseRenewWithin, leaseRenewWithinSource = parseDurationQuery(r, "renew_within", 0, "")
	}
	options := gatewayPolicyIncidentHistoryCheckpointListOptions{
		Consumer:                    gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r),
		Owner:                       strings.TrimSpace(r.URL.Query().Get("owner")),
		Purpose:                     strings.TrimSpace(r.URL.Query().Get("purpose")),
		EscalationTeam:              strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("escalation_team"), r.URL.Query().Get("escalationTeam"))),
		ServiceTier:                 strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("service_tier"), r.URL.Query().Get("serviceTier"))),
		LeaseOwner:                  strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lease_owner"), r.URL.Query().Get("worker"))),
		Status:                      strings.TrimSpace(r.URL.Query().Get("status")),
		PendingOnly:                 parseBoolQuery(r, "pending_only", false),
		AttentionOnly:               parseBoolQuery(r, "attention_only", false),
		LeasedOnly:                  parseBoolQuery(r, "leased_only", false),
		ActiveLeaseOnly:             parseBoolQuery(r, "active_lease_only", parseBoolQuery(r, "lease_active", false)),
		MissingLeaseOnly:            parseBoolQuery(r, "missing_lease_only", parseBoolQuery(r, "lease_missing", false)),
		ExpiredLeaseOnly:            parseBoolQuery(r, "expired_lease_only", parseBoolQuery(r, "lease_expired", false)),
		LeaseRenewWithin:            leaseRenewWithin,
		LeaseRenewWithinSource:      leaseRenewWithinSource,
		LeaseRenewalRecommendedOnly: parseBoolQuery(r, "lease_renewal_recommended_only", parseBoolQuery(r, "renewal_recommended_only", false)),
		MinAlertSeverity:            strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("min_alert_severity"), r.URL.Query().Get("min_severity")))),
		AlertPolicy:                 strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("alert_policy"), r.URL.Query().Get("alert_policy_name"))),
		AlertPolicyReason:           strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("alert_policy_reason"), r.URL.Query().Get("alert_reason")))),
		AttentionReason:             strings.ToLower(strings.TrimSpace(r.URL.Query().Get("attention_reason"))),
		MinPending:                  parsePositiveIntQuery(r, "min_pending", 0),
		LagAfter:                    lagAfter,
		LagAfterSource:              lagAfterSource,
		HeartbeatAfter:              heartbeatAfter,
		HeartbeatAfterSource:        heartbeatAfterSource,
	}
	if options.Status != "" && !gatewayPolicyIncidentHistoryCheckpointStatusValid(options.Status) {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("status must be caught_up, pending, stale, or cursor_missing")
	}
	if options.MinAlertSeverity != "" && gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(options.MinAlertSeverity) == 0 {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("min_alert_severity must be info, warning, elevated, or critical")
	}
	if options.AttentionReason != "" && !gatewayPolicyIncidentHistoryCheckpointAttentionReasonValid(options.AttentionReason) {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("attention_reason must be pending_events, stale_pending_events, cursor_missing, heartbeat_missing, heartbeat_stale, lease_expired, lease_renewal_recommended, or alert_policy")
	}
	if options.AlertPolicyReason != "" && !gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonValid(options.AlertPolicyReason) {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("alert_policy_reason must be status:<checkpoint_status>, min_pending, lag_after, heartbeat_missing, heartbeat_after, lease_missing, lease_expired, lease_renew_within, lease_renewal_recommended, or attention_required")
	}
	if options.ActiveLeaseOnly && options.ExpiredLeaseOnly {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("active_lease_only and expired_lease_only cannot both be true")
	}
	if options.ActiveLeaseOnly && options.MissingLeaseOnly {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("active_lease_only and missing_lease_only cannot both be true")
	}
	if options.MissingLeaseOnly && options.ExpiredLeaseOnly {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("missing_lease_only and expired_lease_only cannot both be true")
	}
	if options.LeasedOnly && options.MissingLeaseOnly {
		return gatewayPolicyIncidentHistoryCheckpointListOptions{}, fmt.Errorf("leased_only and missing_lease_only cannot both be true")
	}
	return options, nil
}

func parseGatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions(r *http.Request) (gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions, error) {
	lintLimit, err := parseOptionalNonNegativeIntQuery(r, "lint_limit", "lint_findings_limit")
	if err != nil {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, err
	}
	options := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{
		Name:                       strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("policy"), r.URL.Query().Get("alert_policy"), r.URL.Query().Get("name"))),
		Owner:                      strings.TrimSpace(r.URL.Query().Get("owner")),
		Purpose:                    strings.TrimSpace(r.URL.Query().Get("purpose")),
		EscalationTeam:             strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("escalation_team"), r.URL.Query().Get("escalationTeam"))),
		ServiceTier:                strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("service_tier"), r.URL.Query().Get("serviceTier"))),
		MinAlertSeverity:           strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("min_alert_severity"), r.URL.Query().Get("min_severity")))),
		Reason:                     strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("alert_policy_reason"), r.URL.Query().Get("alert_reason"), r.URL.Query().Get("reason")))),
		Lint:                       parseBoolQuery(r, "lint", false),
		LintProfile:                strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lint_profile"), r.URL.Query().Get("lintProfile")))),
		LintMinSeverity:            strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lint_min_severity"), r.URL.Query().Get("lint_severity")))),
		LintLimit:                  lintLimit,
		LintFields:                 parseNormalizedStringListQuery(r, "lint_field", "lint_fields"),
		LintReasons:                parseNormalizedStringListQuery(r, "lint_reason", "lint_reasons"),
		FailOnLint:                 parseBoolQuery(r, "fail_on_lint", false),
		FailOnLintMinSeverity:      strings.ToLower(strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("fail_on_lint_min_severity"), r.URL.Query().Get("fail_on_lint_severity"), r.URL.Query().Get("lint_fail_severity")))),
		ActionableOnly:             parseBoolQuery(r, "actionable_only", false),
		MissingActionabilityOnly:   parseBoolQuery(r, "missing_actionability_only", false),
		MissingRunbookOnly:         parseBoolQuery(r, "missing_runbook_only", false),
		MissingBusinessImpactOnly:  parseBoolQuery(r, "missing_business_impact_only", false),
		MissingRemediationHintOnly: parseBoolQuery(r, "missing_remediation_hint_only", false),
	}
	if options.LintMinSeverity == "" {
		options.LintMinSeverity = "warning"
	}
	if options.LintProfile == "" {
		options.LintProfile = "all"
	}
	if options.FailOnLintMinSeverity == "" {
		options.FailOnLintMinSeverity = options.LintMinSeverity
	}
	if options.FailOnLint {
		options.Lint = true
	}
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValid(options.LintMinSeverity) {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("lint_min_severity must be warning or error")
	}
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValid(options.FailOnLintMinSeverity) {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("fail_on_lint_min_severity must be warning or error")
	}
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValid(options.LintProfile) {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("lint_profile must be one of %s", strings.Join(gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValues(), ", "))
	}
	options.LintFields = mergeNormalizedStringLists(gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileFields(options.LintProfile), options.LintFields)
	if invalid := gatewayPolicyIncidentHistoryCheckpointInvalidAlertPolicyCatalogLintField(options.LintFields); invalid != "" {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("lint_field must be one of %s", strings.Join(gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFieldValues(), ", "))
	}
	if invalid := gatewayPolicyIncidentHistoryCheckpointInvalidAlertPolicyCatalogLintReason(options.LintReasons); invalid != "" {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("lint_reason must be one of %s", strings.Join(gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintReasonValues(), ", "))
	}
	if options.MinAlertSeverity != "" && gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(options.MinAlertSeverity) == 0 {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("min_alert_severity must be info, warning, elevated, or critical")
	}
	if options.Reason != "" && !gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonValid(options.Reason) {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("reason must be status:<checkpoint_status>, min_pending, lag_after, heartbeat_missing, heartbeat_after, lease_missing, lease_expired, lease_renew_within, lease_renewal_recommended, or attention_required")
	}
	if options.ActionableOnly && options.MissingActionabilityOnly {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("actionable_only and missing_actionability_only cannot both be true")
	}
	if options.ActionableOnly && (options.MissingRunbookOnly || options.MissingBusinessImpactOnly || options.MissingRemediationHintOnly) {
		return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions{}, fmt.Errorf("actionable_only cannot be combined with missing runbook, business impact, or remediation hint filters")
	}
	return options, nil
}

func parseOptionalNonNegativeIntQuery(r *http.Request, keys ...string) (int, error) {
	for _, key := range keys {
		raw := strings.TrimSpace(r.URL.Query().Get(key))
		if raw == "" {
			continue
		}
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return 0, fmt.Errorf("%s must be zero or greater", key)
		}
		return parsed, nil
	}
	return 0, nil
}

func parseNormalizedStringListQuery(r *http.Request, keys ...string) []string {
	values := make(map[string]bool)
	for _, key := range keys {
		for _, raw := range r.URL.Query()[key] {
			for _, part := range strings.Split(raw, ",") {
				value := strings.ToLower(strings.TrimSpace(part))
				if value != "" {
					values[value] = true
				}
			}
		}
	}
	if len(values) == 0 {
		return nil
	}
	rows := make([]string, 0, len(values))
	for value := range values {
		rows = append(rows, value)
	}
	sort.Strings(rows)
	return rows
}

func mergeNormalizedStringLists(lists ...[]string) []string {
	values := make(map[string]bool)
	for _, list := range lists {
		for _, value := range list {
			value = strings.ToLower(strings.TrimSpace(value))
			if value != "" {
				values[value] = true
			}
		}
	}
	if len(values) == 0 {
		return nil
	}
	rows := make([]string, 0, len(values))
	for value := range values {
		rows = append(rows, value)
	}
	sort.Strings(rows)
	return rows
}

func parseOptionalRFC3339QueryTime(r *http.Request, key string) (time.Time, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be RFC3339 timestamp", key)
	}
	return parsed.UTC(), nil
}

func (api *ManagementAPI) listGatewayPolicyIncidentHistory(query gatewayPolicyIncidentHistoryQuery) ([]gatewayPolicyIncidentHistoryRecord, int, bool, error) {
	return api.listGatewayPolicyIncidentHistoryRecords(query, true)
}

func (api *ManagementAPI) listGatewayPolicyIncidentHistoryRecords(query gatewayPolicyIncidentHistoryQuery, applyLimit bool) ([]gatewayPolicyIncidentHistoryRecord, int, bool, error) {
	query.IncidentID = strings.TrimSpace(query.IncidentID)
	if !api.policyIncidentHistoryConfigured() {
		return nil, 0, false, nil
	}
	records, err := listAdminJSONRecordValues[gatewayPolicyIncidentHistoryRecord](api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistory)
	if err != nil {
		return nil, 0, false, err
	}
	filtered := make([]gatewayPolicyIncidentHistoryRecord, 0, len(records))
	for _, record := range records {
		if !gatewayPolicyIncidentHistoryRecordMatches(query, record) {
			continue
		}
		filtered = append(filtered, record)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if !filtered[i].OccurredAt.Equal(filtered[j].OccurredAt) {
			return filtered[i].OccurredAt.Before(filtered[j].OccurredAt)
		}
		return filtered[i].EventID < filtered[j].EventID
	})
	cursorFound := false
	filtered, cursorFound = gatewayPolicyIncidentHistoryRecordsAfterCursor(filtered, query.AfterEventID)
	matchedEvents := len(filtered)
	if applyLimit && query.Limit > 0 && len(filtered) > query.Limit {
		if strings.TrimSpace(query.AfterEventID) != "" || strings.TrimSpace(query.Checkpoint) != "" {
			filtered = filtered[:query.Limit]
		} else {
			filtered = filtered[len(filtered)-query.Limit:]
		}
	}
	return filtered, matchedEvents, cursorFound, nil
}

func gatewayPolicyIncidentHistoryRecordsAfterCursor(records []gatewayPolicyIncidentHistoryRecord, afterEventID string) ([]gatewayPolicyIncidentHistoryRecord, bool) {
	afterEventID = strings.TrimSpace(afterEventID)
	if afterEventID == "" {
		return records, false
	}
	for i, record := range records {
		if strings.TrimSpace(record.EventID) == afterEventID {
			return records[i+1:], true
		}
	}
	firstAfter := len(records)
	for i, record := range records {
		if strings.TrimSpace(record.EventID) > afterEventID {
			firstAfter = i
			break
		}
	}
	return records[firstAfter:], false
}

func gatewayPolicyIncidentHistoryNextCursor(afterEventID string, records []gatewayPolicyIncidentHistoryRecord) string {
	if len(records) == 0 {
		return strings.TrimSpace(afterEventID)
	}
	return strings.TrimSpace(records[len(records)-1].EventID)
}

func (api *ManagementAPI) prepareGatewayPolicyIncidentHistoryCheckpoint(query gatewayPolicyIncidentHistoryQuery) (gatewayPolicyIncidentHistoryQuery, gatewayPolicyIncidentHistoryCheckpointRecord, bool, error) {
	query.Checkpoint = strings.TrimSpace(query.Checkpoint)
	if query.AdvanceCheckpoint && query.Checkpoint == "" {
		return query, gatewayPolicyIncidentHistoryCheckpointRecord{}, false, fmt.Errorf("checkpoint is required when advance_checkpoint is true")
	}
	if query.RequireLease && query.Checkpoint == "" {
		return query, gatewayPolicyIncidentHistoryCheckpointRecord{}, false, fmt.Errorf("checkpoint is required when require_checkpoint_lease is true")
	}
	if query.RenewLease && query.Checkpoint == "" {
		return query, gatewayPolicyIncidentHistoryCheckpointRecord{}, false, fmt.Errorf("checkpoint is required when renew_checkpoint_lease is true")
	}
	if query.Checkpoint == "" {
		return query, gatewayPolicyIncidentHistoryCheckpointRecord{}, false, nil
	}
	record, loaded := api.loadGatewayPolicyIncidentHistoryCheckpoint(query.Checkpoint)
	if strings.TrimSpace(query.AfterEventID) == "" && loaded {
		query.AfterEventID = strings.TrimSpace(record.EventID)
	}
	return query, record, loaded, nil
}

func (api *ManagementAPI) loadGatewayPolicyIncidentHistoryCheckpoint(consumer string) (gatewayPolicyIncidentHistoryCheckpointRecord, bool) {
	consumer = strings.TrimSpace(consumer)
	if consumer == "" || !api.policyIncidentHistoryCheckpointConfigured() {
		return gatewayPolicyIncidentHistoryCheckpointRecord{}, false
	}
	var record gatewayPolicyIncidentHistoryCheckpointRecord
	err := api.effectiveAdminStore().ReadJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), &record)
	if err != nil {
		if !isAdminRecordNotFound(err) && api != nil && api.logger != nil {
			api.logger.Warn("Failed to load policy incident history checkpoint", logging.Error(err))
		}
		return gatewayPolicyIncidentHistoryCheckpointRecord{}, false
	}
	if strings.TrimSpace(record.Consumer) != consumer {
		return gatewayPolicyIncidentHistoryCheckpointRecord{}, false
	}
	return record, true
}

func (api *ManagementAPI) listGatewayPolicyIncidentHistoryCheckpointRecords(consumer string) ([]gatewayPolicyIncidentHistoryCheckpointRecord, error) {
	consumer = strings.TrimSpace(consumer)
	if !api.policyIncidentHistoryCheckpointConfigured() {
		return nil, nil
	}
	records, err := listAdminJSONRecordValues[gatewayPolicyIncidentHistoryCheckpointRecord](api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistoryCheckpoints)
	if err != nil {
		return nil, err
	}
	filtered := make([]gatewayPolicyIncidentHistoryCheckpointRecord, 0, len(records))
	for _, record := range records {
		record.Consumer = strings.TrimSpace(record.Consumer)
		record.EventID = strings.TrimSpace(record.EventID)
		record.Owner = strings.TrimSpace(record.Owner)
		record.Purpose = strings.TrimSpace(record.Purpose)
		record.LeaseOwner = strings.TrimSpace(record.LeaseOwner)
		record.LeaseTokenHash = strings.TrimSpace(record.LeaseTokenHash)
		if record.Consumer == "" {
			continue
		}
		if consumer != "" && record.Consumer != consumer {
			continue
		}
		if record.ConsumerHash == "" {
			record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(record.Consumer)
		}
		filtered = append(filtered, record)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if !filtered[i].UpdatedAt.Equal(filtered[j].UpdatedAt) {
			return filtered[i].UpdatedAt.After(filtered[j].UpdatedAt)
		}
		return filtered[i].Consumer < filtered[j].Consumer
	})
	return filtered, nil
}

func (api *ManagementAPI) listGatewayPolicyIncidentHistoryCheckpointViews(options gatewayPolicyIncidentHistoryCheckpointListOptions, now time.Time) ([]gatewayPolicyIncidentHistoryCheckpointView, int, error) {
	records, err := api.listGatewayPolicyIncidentHistoryCheckpointRecords(options.Consumer)
	if err != nil {
		return nil, 0, err
	}
	history, err := api.listGatewayPolicyIncidentHistoryRecordsForCheckpointStatus()
	if err != nil {
		return nil, 0, err
	}
	alertPolicies := api.gatewayPolicyIncidentHistoryCheckpointAlertPolicies()
	views := make([]gatewayPolicyIncidentHistoryCheckpointView, 0, len(records))
	allViews := make([]gatewayPolicyIncidentHistoryCheckpointView, 0, len(records))
	for _, record := range records {
		view := gatewayPolicyIncidentHistoryCheckpointView{
			Version:        record.Version,
			Consumer:       record.Consumer,
			ConsumerHash:   record.ConsumerHash,
			EventID:        record.EventID,
			UpdatedAt:      record.UpdatedAt,
			Owner:          record.Owner,
			Purpose:        record.Purpose,
			LastSeenAt:     record.LastSeenAt,
			LeaseOwner:     record.LeaseOwner,
			LeaseTokenHash: record.LeaseTokenHash,
			LeaseUntil:     record.LeaseUntil,
			LeaseUpdatedAt: record.LeaseUpdatedAt,
		}
		if !record.LastSeenAt.IsZero() {
			age := now.Sub(record.LastSeenAt)
			if age > 0 {
				view.LastSeenAgeSeconds = int64(age.Seconds())
			}
		}
		view.LeaseActive = gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
		view.LeaseExpired = gatewayPolicyIncidentHistoryCheckpointLeaseExpired(record, now)
		view.LeaseMissing = gatewayPolicyIncidentHistoryCheckpointLeaseMissing(view)
		if view.LeaseActive {
			view.LeaseExpiresInSeconds = int64(record.LeaseUntil.Sub(now).Seconds())
			if options.LeaseRenewWithin > 0 && record.LeaseUntil.Sub(now) <= options.LeaseRenewWithin {
				view.LeaseRenewalRecommended = true
			}
		}
		if !record.LeaseUpdatedAt.IsZero() {
			age := now.Sub(record.LeaseUpdatedAt)
			if age > 0 {
				view.LeaseAgeSeconds = int64(age.Seconds())
			}
		}
		if options.HeartbeatAfter > 0 {
			if record.LastSeenAt.IsZero() {
				view.HeartbeatMissing = true
			} else if now.Sub(record.LastSeenAt) >= options.HeartbeatAfter {
				view.HeartbeatStale = true
			}
		}
		pending, cursorFound := gatewayPolicyIncidentHistoryRecordsAfterCursor(history, record.EventID)
		view.CursorFound = cursorFound
		view.PendingEvents = len(pending)
		view.HasPending = len(pending) > 0
		if len(pending) > 0 {
			next := pending[0]
			last := pending[len(pending)-1]
			view.NextEventID = strings.TrimSpace(next.EventID)
			view.NextOccurredAt = next.OccurredAt
			view.LastEventID = strings.TrimSpace(last.EventID)
			view.LastOccurredAt = last.OccurredAt
			if !view.NextOccurredAt.IsZero() {
				lag := now.Sub(view.NextOccurredAt)
				if lag > 0 {
					view.LagSeconds = int64(lag.Seconds())
				}
			}
		}
		view.Status = gatewayPolicyIncidentHistoryCheckpointStatus(view, len(history), options.LagAfter)
		view.AttentionReasons = gatewayPolicyIncidentHistoryCheckpointAttentionReasons(view)
		if view.LeaseRenewalRecommended {
			view.AttentionReasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(view.AttentionReasons, "lease_renewal_recommended")
		}
		view.AttentionRequired = len(view.AttentionReasons) > 0
		view.AlertPolicyMatches = gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(view, alertPolicies)
		view.AlertSeverity = gatewayPolicyIncidentHistoryCheckpointHighestAlertSeverity(view.AlertPolicyMatches)
		if len(view.AlertPolicyMatches) > 0 {
			view.AttentionReasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(view.AttentionReasons, "alert_policy")
			view.AttentionRequired = true
		}
		allViews = append(allViews, view)
		if !gatewayPolicyIncidentHistoryCheckpointViewMatches(view, options) {
			continue
		}
		views = append(views, view)
	}
	api.recordGatewayPolicyIncidentHistoryCheckpointMetrics(allViews, now)
	return views, len(records), nil
}

func (api *ManagementAPI) gatewayPolicyIncidentHistoryCheckpointAlertPolicies() []config.PolicyIncidentHistoryCheckpointAlertPolicy {
	if api == nil || api.gateway == nil || api.gateway.GetConfig() == nil {
		return nil
	}
	return api.gateway.GetConfig().Security.MutationPolicy.PolicyIncidentHistoryCheckpointAlertPolicies
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRows(policies []config.PolicyIncidentHistoryCheckpointAlertPolicy, options gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions) []gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow {
	rows := make([]gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow, 0, len(policies))
	for _, policy := range policies {
		row := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow{
			Name:                    strings.TrimSpace(policy.Name),
			Severity:                gatewayPolicyIncidentHistoryCheckpointAlertPolicySeverity(policy),
			Owner:                   strings.TrimSpace(policy.Owner),
			Purpose:                 strings.TrimSpace(policy.Purpose),
			RunbookURL:              strings.TrimSpace(policy.RunbookURL),
			EscalationTeam:          strings.TrimSpace(policy.EscalationTeam),
			ServiceTier:             strings.TrimSpace(policy.ServiceTier),
			BusinessImpact:          strings.TrimSpace(policy.BusinessImpact),
			RemediationHint:         strings.TrimSpace(policy.RemediationHint),
			Reasons:                 gatewayPolicyIncidentHistoryCheckpointAlertPolicyConfiguredReasons(policy),
			Statuses:                gatewayPolicyIncidentHistoryCheckpointAlertPolicyConfiguredStatuses(policy),
			MinPending:              policy.MinPending,
			LagAfter:                strings.TrimSpace(policy.LagAfter),
			HeartbeatAfter:          strings.TrimSpace(policy.HeartbeatAfter),
			LeaseMissing:            policy.LeaseMissing,
			LeaseExpired:            policy.LeaseExpired,
			LeaseRenewWithin:        strings.TrimSpace(policy.LeaseRenewWithin),
			LeaseRenewalRecommended: policy.LeaseRenewalRecommended,
		}
		row.SeverityRank = gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(row.Severity)
		if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRowMatches(row, options) {
			continue
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].SeverityRank != rows[j].SeverityRank {
			return rows[i].SeverityRank > rows[j].SeverityRank
		}
		if rows[i].Owner != rows[j].Owner {
			return rows[i].Owner < rows[j].Owner
		}
		if rows[i].Purpose != rows[j].Purpose {
			return rows[i].Purpose < rows[j].Purpose
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointBuildAlertPolicyCatalogSummary(rows []gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow) gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary {
	summary := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogSummary{
		Policies: len(rows),
	}
	severityCounts := make(map[string]int)
	ownerCounts := make(map[string]int)
	purposeCounts := make(map[string]int)
	escalationTeamCounts := make(map[string]int)
	serviceTierCounts := make(map[string]int)
	reasonCounts := make(map[string]int)
	statusCounts := make(map[string]int)
	for _, row := range rows {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAlertSeverity(severityCounts, row.Severity)
		if !gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(ownerCounts, row.Owner) {
			summary.MissingOwnerPolicies++
		}
		if !gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(purposeCounts, row.Purpose) {
			summary.MissingPurposePolicies++
		}
		if !gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(escalationTeamCounts, row.EscalationTeam) {
			summary.MissingEscalationTeamPolicies++
		}
		if !gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(serviceTierCounts, row.ServiceTier) {
			summary.MissingServiceTierPolicies++
		}
		hasRunbook, hasBusinessImpact, hasRemediationHint, actionable := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRowActionability(row)
		if hasRunbook {
			summary.RunbookPolicies++
		} else {
			summary.MissingRunbookPolicies++
		}
		if hasBusinessImpact {
			summary.BusinessImpactPolicies++
		} else {
			summary.MissingBusinessImpactPolicies++
		}
		if hasRemediationHint {
			summary.RemediationHintPolicies++
		} else {
			summary.MissingRemediationHintPolicies++
		}
		if actionable {
			summary.ActionablePolicies++
		}
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValues(reasonCounts, row.Reasons)
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValues(statusCounts, row.Statuses)
	}
	summary.SeverityCounts = gatewayPolicyIncidentHistoryCheckpointSeverityCountBuckets(severityCounts)
	summary.OwnerCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(ownerCounts)
	summary.PurposeCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(purposeCounts)
	summary.EscalationTeamCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(escalationTeamCounts)
	summary.ServiceTierCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(serviceTierCounts)
	summary.ReasonCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(reasonCounts)
	summary.StatusCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(statusCounts)
	return summary
}

func gatewayPolicyIncidentHistoryCheckpointBuildAlertPolicyCatalogLint(rows []gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow, profile string, minSeverity string, limit int, fieldFilters []string, reasonFilters []string) gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint {
	profile = gatewayPolicyIncidentHistoryCheckpointNormalizeAlertPolicyCatalogLintProfile(profile)
	minSeverity = gatewayPolicyIncidentHistoryCheckpointNormalizeAlertPolicyCatalogLintSeverity(minSeverity)
	if limit < 0 {
		limit = 0
	}
	lint := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint{
		Profile:       profile,
		MinSeverity:   minSeverity,
		Limit:         limit,
		FieldFilters:  append([]string(nil), fieldFilters...),
		ReasonFilters: append([]string(nil), reasonFilters...),
		Passed:        true,
	}
	for _, row := range rows {
		if strings.TrimSpace(row.Name) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "name", "missing_name", "checkpoint alert policy is missing a stable name")
		}
		if strings.TrimSpace(row.Owner) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "owner", "missing_owner", "checkpoint alert policy is missing owner metadata")
		}
		if strings.TrimSpace(row.Purpose) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "warning", "purpose", "missing_purpose", "checkpoint alert policy is missing purpose metadata")
		}
		if strings.TrimSpace(row.EscalationTeam) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "escalation_team", "missing_escalation_team", "checkpoint alert policy is missing escalation team routing metadata")
		}
		if strings.TrimSpace(row.ServiceTier) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "warning", "service_tier", "missing_service_tier", "checkpoint alert policy is missing service tier metadata")
		}
		if strings.TrimSpace(row.RunbookURL) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "runbook_url", "missing_runbook", "checkpoint alert policy is missing runbook metadata")
		}
		if strings.TrimSpace(row.BusinessImpact) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "warning", "business_impact", "missing_business_impact", "checkpoint alert policy is missing business impact metadata")
		}
		if strings.TrimSpace(row.RemediationHint) == "" {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "remediation_hint", "missing_remediation_hint", "checkpoint alert policy is missing remediation guidance")
		}
		if len(row.Reasons) == 0 {
			gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(&lint, row, minSeverity, fieldFilters, reasonFilters, "error", "reasons", "missing_trigger", "checkpoint alert policy has no configured match trigger")
		}
	}
	gatewayPolicyIncidentHistoryCheckpointFinalizeAlertPolicyCatalogLint(&lint)
	return lint
}

func gatewayPolicyIncidentHistoryCheckpointFinalizeAlertPolicyCatalogLint(lint *gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint) {
	if lint == nil {
		return
	}
	findings := lint.Findings
	lint.FindingCount = len(findings)
	lint.Passed = lint.FindingCount == 0

	severityCounts := make(map[string]int)
	fieldCounts := make(map[string]int)
	reasonCounts := make(map[string]int)
	policyCounts := make(map[string]int)
	for _, finding := range findings {
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(severityCounts, finding.Severity)
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(fieldCounts, finding.Field)
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(reasonCounts, finding.Reason)
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(policyCounts, finding.Policy)
	}
	lint.SeverityCounts = gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityCountBuckets(severityCounts)
	lint.FieldCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(fieldCounts)
	lint.ReasonCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(reasonCounts)
	lint.PolicyCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(policyCounts)

	if lint.Limit > 0 && len(findings) > lint.Limit {
		lint.Findings = append([]gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFinding(nil), findings[:lint.Limit]...)
		lint.Truncated = true
	}
	lint.ReturnedFindings = len(lint.Findings)
}

func gatewayPolicyIncidentHistoryCheckpointAddAlertPolicyCatalogLintFinding(lint *gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLint, row gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow, minSeverity string, fieldFilters []string, reasonFilters []string, severity string, field string, reason string, message string) {
	if lint == nil {
		return
	}
	severity = strings.ToLower(strings.TrimSpace(severity))
	field = strings.ToLower(strings.TrimSpace(field))
	reason = strings.ToLower(strings.TrimSpace(reason))
	if gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(severity) < gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(minSeverity) {
		return
	}
	if len(fieldFilters) > 0 && !stringSliceContainsTrimmed(fieldFilters, field) {
		return
	}
	if len(reasonFilters) > 0 && !stringSliceContainsTrimmed(reasonFilters, reason) {
		return
	}
	finding := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFinding{
		Severity: severity,
		Policy:   strings.TrimSpace(row.Name),
		Field:    field,
		Reason:   reason,
		Message:  strings.TrimSpace(message),
	}
	lint.Findings = append(lint.Findings, finding)
	switch severity {
	case "warning":
		lint.WarningCount++
	default:
		lint.ErrorCount++
	}
}

func gatewayPolicyIncidentHistoryCheckpointNormalizeAlertPolicyCatalogLintSeverity(severity string) string {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValid(severity) {
		return "warning"
	}
	return severity
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValid(severity string) bool {
	return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(severity) > 0
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "warning":
		return 1
	case "error":
		return 2
	default:
		return 0
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityValues() []string {
	return []string{
		"warning",
		"error",
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValues() []string {
	return []string{
		"all",
		"ownership",
		"routing",
		"actionability",
		"trigger",
	}
}

func gatewayPolicyIncidentHistoryCheckpointNormalizeAlertPolicyCatalogLintProfile(profile string) string {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValid(profile) {
		return "all"
	}
	return profile
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValid(profile string) bool {
	return stringSliceContainsTrimmed(gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileValues(), profile)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintProfileFields(profile string) []string {
	switch gatewayPolicyIncidentHistoryCheckpointNormalizeAlertPolicyCatalogLintProfile(profile) {
	case "ownership":
		return []string{"name", "owner", "purpose"}
	case "routing":
		return []string{"escalation_team", "service_tier"}
	case "actionability":
		return []string{"runbook_url", "business_impact", "remediation_hint"}
	case "trigger":
		return []string{"reasons"}
	default:
		return nil
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFieldValues() []string {
	return []string{
		"name",
		"owner",
		"purpose",
		"escalation_team",
		"service_tier",
		"runbook_url",
		"business_impact",
		"remediation_hint",
		"reasons",
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintReasonValues() []string {
	return []string{
		"missing_name",
		"missing_owner",
		"missing_purpose",
		"missing_escalation_team",
		"missing_service_tier",
		"missing_runbook",
		"missing_business_impact",
		"missing_remediation_hint",
		"missing_trigger",
	}
}

func gatewayPolicyIncidentHistoryCheckpointInvalidAlertPolicyCatalogLintField(fields []string) string {
	return gatewayPolicyIncidentHistoryCheckpointInvalidCatalogValue(fields, gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintFieldValues())
}

func gatewayPolicyIncidentHistoryCheckpointInvalidAlertPolicyCatalogLintReason(reasons []string) string {
	return gatewayPolicyIncidentHistoryCheckpointInvalidCatalogValue(reasons, gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintReasonValues())
}

func gatewayPolicyIncidentHistoryCheckpointInvalidCatalogValue(values []string, allowed []string) string {
	if len(values) == 0 {
		return ""
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, value := range allowed {
		allowedSet[strings.TrimSpace(value)] = true
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !allowedSet[value] {
			return value
		}
	}
	return ""
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityCountBuckets(counts map[string]int) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	rows := gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
	sort.SliceStable(rows, func(i, j int) bool {
		if gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(rows[i].Value) != gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(rows[j].Value) {
			return gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(rows[i].Value) > gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogLintSeverityRank(rows[j].Value)
		}
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Value < rows[j].Value
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(counts map[string]int, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	counts[value]++
	return true
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValues(counts map[string]int, values []string) {
	for _, value := range values {
		gatewayPolicyIncidentHistoryCheckpointAccumulateCatalogValue(counts, value)
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRowMatches(row gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow, options gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogOptions) bool {
	if options.Name != "" && row.Name != options.Name {
		return false
	}
	if options.Owner != "" && row.Owner != options.Owner {
		return false
	}
	if options.Purpose != "" && row.Purpose != options.Purpose {
		return false
	}
	if options.EscalationTeam != "" && !strings.EqualFold(row.EscalationTeam, options.EscalationTeam) {
		return false
	}
	if options.ServiceTier != "" && !strings.EqualFold(row.ServiceTier, options.ServiceTier) {
		return false
	}
	if options.MinAlertSeverity != "" && row.SeverityRank < gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(options.MinAlertSeverity) {
		return false
	}
	if options.Reason != "" && !stringSliceContainsTrimmed(row.Reasons, options.Reason) {
		return false
	}
	hasRunbook, hasBusinessImpact, hasRemediationHint, actionable := gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRowActionability(row)
	if options.ActionableOnly && !actionable {
		return false
	}
	if options.MissingActionabilityOnly && actionable {
		return false
	}
	if options.MissingRunbookOnly && hasRunbook {
		return false
	}
	if options.MissingBusinessImpactOnly && hasBusinessImpact {
		return false
	}
	if options.MissingRemediationHintOnly && hasRemediationHint {
		return false
	}
	return true
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRowActionability(row gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogRow) (bool, bool, bool, bool) {
	hasRunbook := strings.TrimSpace(row.RunbookURL) != ""
	hasBusinessImpact := strings.TrimSpace(row.BusinessImpact) != ""
	hasRemediationHint := strings.TrimSpace(row.RemediationHint) != ""
	return hasRunbook, hasBusinessImpact, hasRemediationHint, hasRunbook && hasBusinessImpact && hasRemediationHint
}

func stringSliceContainsTrimmed(values []string, target string) bool {
	target = strings.TrimSpace(target)
	for _, value := range values {
		if strings.TrimSpace(value) == target {
			return true
		}
	}
	return false
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyConfiguredStatuses(policy config.PolicyIncidentHistoryCheckpointAlertPolicy) []string {
	statuses := make([]string, 0, len(policy.Statuses))
	for _, status := range policy.Statuses {
		status = strings.ToLower(strings.TrimSpace(status))
		if status == "" {
			continue
		}
		statuses = append(statuses, status)
	}
	return statuses
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyConfiguredReasons(policy config.PolicyIncidentHistoryCheckpointAlertPolicy) []string {
	reasons := make([]string, 0, 4)
	hasExplicitTrigger := false
	for _, status := range gatewayPolicyIncidentHistoryCheckpointAlertPolicyConfiguredStatuses(policy) {
		hasExplicitTrigger = true
		if gatewayPolicyIncidentHistoryCheckpointStatusValid(status) {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "status:"+status)
		}
	}
	if policy.MinPending > 0 {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "min_pending")
	}
	if lagAfter, err := time.ParseDuration(strings.TrimSpace(policy.LagAfter)); err == nil && lagAfter > 0 {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lag_after")
	}
	if heartbeatAfter, err := time.ParseDuration(strings.TrimSpace(policy.HeartbeatAfter)); err == nil && heartbeatAfter > 0 {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "heartbeat_missing")
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "heartbeat_after")
	}
	if policy.LeaseMissing {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_missing")
	}
	if policy.LeaseExpired {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_expired")
	}
	if leaseRenewWithin, err := time.ParseDuration(strings.TrimSpace(policy.LeaseRenewWithin)); err == nil && leaseRenewWithin > 0 {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_renew_within")
	}
	if policy.LeaseRenewalRecommended {
		hasExplicitTrigger = true
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_renewal_recommended")
	}
	if !hasExplicitTrigger {
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "attention_required")
	}
	return reasons
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyCatalogReasonValues() []string {
	return []string{
		"status:caught_up",
		"status:pending",
		"status:stale",
		"status:cursor_missing",
		"min_pending",
		"lag_after",
		"heartbeat_missing",
		"heartbeat_after",
		"lease_missing",
		"lease_expired",
		"lease_renew_within",
		"lease_renewal_recommended",
		"attention_required",
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatches(view gatewayPolicyIncidentHistoryCheckpointView, policies []config.PolicyIncidentHistoryCheckpointAlertPolicy) []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch {
	if len(policies) == 0 {
		return nil
	}
	matches := make([]gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch, 0, len(policies))
	for _, policy := range policies {
		if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyScopeMatches(view, policy) {
			continue
		}
		reasons := gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasons(view, policy)
		if len(reasons) == 0 {
			continue
		}
		matches = append(matches, gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch{
			Name:            strings.TrimSpace(policy.Name),
			Severity:        gatewayPolicyIncidentHistoryCheckpointAlertPolicySeverity(policy),
			Owner:           strings.TrimSpace(policy.Owner),
			Purpose:         strings.TrimSpace(policy.Purpose),
			RunbookURL:      strings.TrimSpace(policy.RunbookURL),
			EscalationTeam:  strings.TrimSpace(policy.EscalationTeam),
			ServiceTier:     strings.TrimSpace(policy.ServiceTier),
			BusinessImpact:  strings.TrimSpace(policy.BusinessImpact),
			RemediationHint: strings.TrimSpace(policy.RemediationHint),
			Reasons:         reasons,
		})
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(matches[i].Severity) != gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(matches[j].Severity) {
			return gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(matches[i].Severity) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(matches[j].Severity)
		}
		return matches[i].Name < matches[j].Name
	})
	return matches
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyScopeMatches(view gatewayPolicyIncidentHistoryCheckpointView, policy config.PolicyIncidentHistoryCheckpointAlertPolicy) bool {
	owner := strings.TrimSpace(policy.Owner)
	if owner != "" && owner != strings.TrimSpace(view.Owner) {
		return false
	}
	purpose := strings.TrimSpace(policy.Purpose)
	if purpose != "" && purpose != strings.TrimSpace(view.Purpose) {
		return false
	}
	return true
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasons(view gatewayPolicyIncidentHistoryCheckpointView, policy config.PolicyIncidentHistoryCheckpointAlertPolicy) []string {
	reasons := make([]string, 0, 4)
	hasExplicitTrigger := false
	if len(policy.Statuses) > 0 {
		hasExplicitTrigger = true
		for _, status := range policy.Statuses {
			if strings.TrimSpace(view.Status) == strings.ToLower(strings.TrimSpace(status)) {
				reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "status:"+strings.TrimSpace(view.Status))
				break
			}
		}
	}
	if policy.MinPending > 0 {
		hasExplicitTrigger = true
		if view.PendingEvents >= policy.MinPending {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "min_pending")
		}
	}
	if lagAfter, err := time.ParseDuration(strings.TrimSpace(policy.LagAfter)); err == nil && lagAfter > 0 {
		hasExplicitTrigger = true
		if view.LagSeconds >= int64(lagAfter.Seconds()) {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lag_after")
		}
	}
	if heartbeatAfter, err := time.ParseDuration(strings.TrimSpace(policy.HeartbeatAfter)); err == nil && heartbeatAfter > 0 {
		hasExplicitTrigger = true
		if view.LastSeenAt.IsZero() {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "heartbeat_missing")
		} else if view.LastSeenAgeSeconds >= int64(heartbeatAfter.Seconds()) {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "heartbeat_after")
		}
	}
	if policy.LeaseMissing {
		hasExplicitTrigger = true
		if gatewayPolicyIncidentHistoryCheckpointLeaseMissing(view) {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_missing")
		}
	}
	if policy.LeaseExpired {
		hasExplicitTrigger = true
		if view.LeaseExpired {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_expired")
		}
	}
	if leaseRenewWithin, err := time.ParseDuration(strings.TrimSpace(policy.LeaseRenewWithin)); err == nil && leaseRenewWithin > 0 {
		hasExplicitTrigger = true
		if gatewayPolicyIncidentHistoryCheckpointLeaseRenewsWithin(view, leaseRenewWithin) {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_renew_within")
		}
	}
	if policy.LeaseRenewalRecommended {
		hasExplicitTrigger = true
		if view.LeaseRenewalRecommended {
			reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "lease_renewal_recommended")
		}
	}
	if !hasExplicitTrigger && len(view.AttentionReasons) > 0 {
		reasons = appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons, "attention_required")
	}
	return reasons
}

func gatewayPolicyIncidentHistoryCheckpointLeaseMissing(view gatewayPolicyIncidentHistoryCheckpointView) bool {
	return !view.LeaseActive && !view.LeaseExpired
}

func gatewayPolicyIncidentHistoryCheckpointLeaseRenewsWithin(view gatewayPolicyIncidentHistoryCheckpointView, renewWithin time.Duration) bool {
	if renewWithin <= 0 || !view.LeaseActive || view.LeaseExpired || view.LeaseExpiresInSeconds <= 0 {
		return false
	}
	return view.LeaseExpiresInSeconds <= int64(renewWithin.Seconds())
}

func appendGatewayPolicyIncidentHistoryCheckpointAttentionReason(reasons []string, reason string) []string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return reasons
	}
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	return append(reasons, reason)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicySeverity(policy config.PolicyIncidentHistoryCheckpointAlertPolicy) string {
	severity := strings.ToLower(strings.TrimSpace(policy.Severity))
	if severity == "" {
		return "warning"
	}
	return severity
}

func gatewayPolicyIncidentHistoryCheckpointHighestAlertSeverity(matches []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
	highest := ""
	for _, match := range matches {
		severity := strings.ToLower(strings.TrimSpace(match.Severity))
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(severity) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(highest) {
			highest = severity
		}
	}
	return highest
}

func gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 4
	case "elevated":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func (api *ManagementAPI) recordGatewayPolicyIncidentHistoryCheckpointMetrics(views []gatewayPolicyIncidentHistoryCheckpointView, now time.Time) {
	if api == nil || api.gateway == nil || api.gateway.Metrics() == nil {
		return
	}
	collector := api.gateway.Metrics()
	for _, view := range views {
		collector.SetPolicyIncidentHistoryCheckpointState(
			strings.TrimSpace(view.Consumer),
			strings.TrimSpace(view.ConsumerHash),
			strings.TrimSpace(view.Status),
			view.PendingEvents,
			view.LagSeconds,
			view.AttentionRequired,
		)
		collector.SetPolicyIncidentHistoryCheckpointLeaseState(
			strings.TrimSpace(view.Consumer),
			strings.TrimSpace(view.ConsumerHash),
			view.LeaseActive,
			view.LeaseMissing,
			view.LeaseExpired,
			view.LeaseRenewalRecommended,
			view.LeaseExpiresInSeconds,
		)
		api.recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(
			gatewayPolicyIncidentHistoryCheckpointRecord{
				Consumer:     view.Consumer,
				ConsumerHash: view.ConsumerHash,
				LastSeenAt:   view.LastSeenAt,
			},
			now,
			view.HeartbeatMissing,
			view.HeartbeatStale,
		)
	}
}

func (api *ManagementAPI) recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(record gatewayPolicyIncidentHistoryCheckpointRecord, now time.Time, heartbeatMissing, heartbeatStale bool) {
	if api == nil || api.gateway == nil || api.gateway.Metrics() == nil {
		return
	}
	consumer := strings.TrimSpace(record.Consumer)
	if consumer == "" {
		return
	}
	consumerHash := strings.TrimSpace(record.ConsumerHash)
	if consumerHash == "" {
		consumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
	}
	lastSeenTimestamp := 0.0
	lastSeenAgeSeconds := int64(0)
	if !record.LastSeenAt.IsZero() {
		lastSeenTimestamp = float64(record.LastSeenAt.Unix())
		age := now.Sub(record.LastSeenAt)
		if age > 0 {
			lastSeenAgeSeconds = int64(age.Seconds())
		}
	} else {
		heartbeatMissing = true
	}
	api.gateway.Metrics().SetPolicyIncidentHistoryCheckpointHeartbeatState(
		consumer,
		consumerHash,
		lastSeenTimestamp,
		lastSeenAgeSeconds,
		heartbeatMissing,
		heartbeatStale,
	)
}

func (api *ManagementAPI) clearGatewayPolicyIncidentHistoryCheckpointMetrics(record gatewayPolicyIncidentHistoryCheckpointRecord) {
	if api == nil || api.gateway == nil || api.gateway.Metrics() == nil {
		return
	}
	consumer := strings.TrimSpace(record.Consumer)
	if consumer == "" {
		return
	}
	consumerHash := strings.TrimSpace(record.ConsumerHash)
	if consumerHash == "" {
		consumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
	}
	api.gateway.Metrics().ClearPolicyIncidentHistoryCheckpointState(consumer, consumerHash)
}

func buildGatewayPolicyIncidentHistoryCheckpointHealthSummary(views []gatewayPolicyIncidentHistoryCheckpointView, total int) gatewayPolicyIncidentHistoryCheckpointHealthSummary {
	summary := gatewayPolicyIncidentHistoryCheckpointHealthSummary{
		TotalCheckpoints:   total,
		MatchedCheckpoints: len(views),
		StatusCounts: map[string]int{
			"caught_up":      0,
			"pending":        0,
			"stale":          0,
			"cursor_missing": 0,
		},
	}

	for _, view := range views {
		status := strings.TrimSpace(view.Status)
		if status == "" {
			status = "unknown"
		}
		summary.StatusCounts[status]++

		switch status {
		case "stale":
			summary.StaleCheckpoints++
		case "cursor_missing":
			summary.CursorMissingCheckpoints++
		}

		if view.HeartbeatMissing {
			summary.HeartbeatMissingCheckpoints++
			summary.HeartbeatAttentionCheckpoints++
			if summary.OldestHeartbeatConsumer == "" {
				summary.OldestHeartbeatConsumer = strings.TrimSpace(view.Consumer)
			}
		}
		if view.HeartbeatStale {
			summary.HeartbeatStaleCheckpoints++
			summary.HeartbeatAttentionCheckpoints++
			if view.LastSeenAgeSeconds > summary.MaxLastSeenAgeSeconds {
				summary.MaxLastSeenAgeSeconds = view.LastSeenAgeSeconds
				summary.OldestHeartbeatConsumer = strings.TrimSpace(view.Consumer)
			}
		}
		if view.LeaseActive {
			summary.ActiveLeases++
		}
		if view.LeaseMissing {
			summary.MissingLeases++
		}
		if view.LeaseExpired {
			summary.ExpiredLeases++
		}
		if view.LeaseRenewalRecommended {
			summary.LeaseRenewalRecommendedCheckpoints++
		}

		if !view.HasPending {
			continue
		}
		summary.PendingCheckpoints++
		summary.TotalPendingEvents += view.PendingEvents
		if view.PendingEvents > summary.MaxPendingEvents {
			summary.MaxPendingEvents = view.PendingEvents
		}
		if view.LagSeconds > summary.MaxLagSeconds {
			summary.MaxLagSeconds = view.LagSeconds
		}
		replaceOldestPending := summary.OldestPendingConsumer == ""
		if !view.NextOccurredAt.IsZero() && (summary.OldestPendingEventAt.IsZero() || view.NextOccurredAt.Before(summary.OldestPendingEventAt)) {
			replaceOldestPending = true
		}
		if replaceOldestPending {
			summary.OldestPendingConsumer = strings.TrimSpace(view.Consumer)
			summary.OldestPendingEventID = strings.TrimSpace(view.NextEventID)
			summary.OldestPendingEventAt = view.NextOccurredAt
		}
	}

	summary.OwnerSummary = gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaries(views, func(view gatewayPolicyIncidentHistoryCheckpointView) string {
		return view.Owner
	})
	summary.PurposeSummary = gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaries(views, func(view gatewayPolicyIncidentHistoryCheckpointView) string {
		return view.Purpose
	})
	summary.AlertPolicyEscalationTeamSummary = gatewayPolicyIncidentHistoryCheckpointFleetAlertPolicyMetadataGroupSummaries(views, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
		return match.EscalationTeam
	})
	summary.AlertPolicyServiceTierSummary = gatewayPolicyIncidentHistoryCheckpointFleetAlertPolicyMetadataGroupSummaries(views, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
		return match.ServiceTier
	})
	summary.AttentionReasonCounts = gatewayPolicyIncidentHistoryCheckpointAttentionReasonCounts(views)
	summary.AlertSeverityCounts = gatewayPolicyIncidentHistoryCheckpointAlertSeverityCounts(views)
	summary.AlertPolicyReasonCounts = gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonCounts(views)
	summary.AlertPolicyEscalationTeamCounts = gatewayPolicyIncidentHistoryCheckpointAlertPolicyEscalationTeamCounts(views)
	summary.AlertPolicyServiceTierCounts = gatewayPolicyIncidentHistoryCheckpointAlertPolicyServiceTierCounts(views)
	summary.AlertPolicyMatches = gatewayPolicyIncidentHistoryCheckpointAlertPolicySummaries(views)
	summary.AttentionRequired = summary.PendingCheckpoints > 0 || summary.StaleCheckpoints > 0 || summary.CursorMissingCheckpoints > 0 || summary.HeartbeatAttentionCheckpoints > 0 || summary.ExpiredLeases > 0 || summary.LeaseRenewalRecommendedCheckpoints > 0 || len(summary.AlertPolicyMatches) > 0
	return summary
}

func gatewayPolicyIncidentHistoryCheckpointAttentionReasonCounts(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	counts := make(map[string]int)
	for _, view := range views {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAttentionReasons(counts, view.AttentionReasons)
	}
	return gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
}

func gatewayPolicyIncidentHistoryCheckpointAlertSeverityCounts(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	counts := make(map[string]int)
	for _, view := range views {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAlertSeverity(counts, view.AlertSeverity)
	}
	return gatewayPolicyIncidentHistoryCheckpointSeverityCountBuckets(counts)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonCounts(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	counts := make(map[string]int)
	for _, view := range views {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyReasons(counts, view.AlertPolicyMatches)
	}
	return gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyEscalationTeamCounts(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	counts := make(map[string]int)
	for _, view := range views {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyMetadata(counts, view.AlertPolicyMatches, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
			return match.EscalationTeam
		})
	}
	return gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyServiceTierCounts(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	counts := make(map[string]int)
	for _, view := range views {
		gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyMetadata(counts, view.AlertPolicyMatches, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
			return match.ServiceTier
		})
	}
	return gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateAttentionReasons(counts map[string]int, reasons []string) {
	for _, reason := range reasons {
		reason = strings.TrimSpace(reason)
		if reason == "" {
			continue
		}
		counts[reason]++
	}
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateAlertSeverity(counts map[string]int, severity string) {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity == "" {
		return
	}
	counts[severity]++
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyReasons(counts map[string]int, matches []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) {
	for _, match := range matches {
		for _, reason := range match.Reasons {
			reason = strings.TrimSpace(reason)
			if reason == "" {
				continue
			}
			counts[reason]++
		}
	}
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyMetadata(counts map[string]int, matches []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch, value func(gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string) {
	if value == nil {
		return
	}
	for _, match := range matches {
		key := strings.TrimSpace(value(match))
		if key == "" {
			continue
		}
		counts[key]++
	}
}

func gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts map[string]int) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	if len(counts) == 0 {
		return nil
	}
	rows := make([]gatewayPolicyIncidentHistoryCheckpointCountBucket, 0, len(counts))
	for value, count := range counts {
		if count <= 0 {
			continue
		}
		rows = append(rows, gatewayPolicyIncidentHistoryCheckpointCountBucket{
			Value: value,
			Count: count,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Value < rows[j].Value
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointSeverityCountBuckets(counts map[string]int) []gatewayPolicyIncidentHistoryCheckpointCountBucket {
	rows := gatewayPolicyIncidentHistoryCheckpointCountBuckets(counts)
	sort.SliceStable(rows, func(i, j int) bool {
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[i].Value) != gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[j].Value) {
			return gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[i].Value) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[j].Value)
		}
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Value < rows[j].Value
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicySummaries(views []gatewayPolicyIncidentHistoryCheckpointView) []gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary {
	matches := make([]gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch, 0)
	for _, view := range views {
		matches = append(matches, view.AlertPolicyMatches...)
	}
	return gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatchSummaries(matches)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatchSummaries(matches []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) []gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary {
	type policyAggregate struct {
		row     gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary
		reasons map[string]bool
	}
	groups := make(map[string]*policyAggregate)
	for _, match := range matches {
		name := strings.TrimSpace(match.Name)
		if name == "" {
			continue
		}
		group := groups[name]
		if group == nil {
			group = &policyAggregate{
				row: gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary{
					Name:            name,
					Severity:        strings.TrimSpace(match.Severity),
					Owner:           strings.TrimSpace(match.Owner),
					Purpose:         strings.TrimSpace(match.Purpose),
					RunbookURL:      strings.TrimSpace(match.RunbookURL),
					EscalationTeam:  strings.TrimSpace(match.EscalationTeam),
					ServiceTier:     strings.TrimSpace(match.ServiceTier),
					BusinessImpact:  strings.TrimSpace(match.BusinessImpact),
					RemediationHint: strings.TrimSpace(match.RemediationHint),
				},
				reasons: make(map[string]bool),
			}
			groups[name] = group
		}
		group.row.Checkpoints++
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(match.Severity) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(group.row.Severity) {
			group.row.Severity = strings.TrimSpace(match.Severity)
		}
		for _, reason := range match.Reasons {
			reason = strings.TrimSpace(reason)
			if reason != "" {
				group.reasons[reason] = true
			}
		}
	}
	if len(groups) == 0 {
		return nil
	}
	rows := make([]gatewayPolicyIncidentHistoryCheckpointAlertPolicySummary, 0, len(groups))
	for _, group := range groups {
		for reason := range group.reasons {
			group.row.Reasons = append(group.row.Reasons, reason)
		}
		sort.Strings(group.row.Reasons)
		rows = append(rows, group.row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[i].Severity) != gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[j].Severity) {
			return gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[i].Severity) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(rows[j].Severity)
		}
		if rows[i].Checkpoints != rows[j].Checkpoints {
			return rows[i].Checkpoints > rows[j].Checkpoints
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaries(views []gatewayPolicyIncidentHistoryCheckpointView, value func(gatewayPolicyIncidentHistoryCheckpointView) string) []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary {
	if len(views) == 0 {
		return nil
	}
	groups := make(map[string]*gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary)
	for _, view := range views {
		key := strings.TrimSpace(value(view))
		group := groups[key]
		if group == nil {
			group = gatewayPolicyIncidentHistoryCheckpointNewFleetGroupSummary(key)
			groups[key] = group
		}
		gatewayPolicyIncidentHistoryCheckpointAccumulateFleetGroupSummary(group, view)
	}

	rows := make([]gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary, 0, len(groups))
	for _, group := range groups {
		rows = append(rows, gatewayPolicyIncidentHistoryCheckpointFinalizeFleetGroupSummary(group))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaryLess(rows[i], rows[j])
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointFleetAlertPolicyMetadataGroupSummaries(views []gatewayPolicyIncidentHistoryCheckpointView, value func(gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string) []gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary {
	if len(views) == 0 || value == nil {
		return nil
	}
	groups := make(map[string]*gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary)
	for _, view := range views {
		matchesByKey := make(map[string][]gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch)
		for _, match := range view.AlertPolicyMatches {
			key := strings.TrimSpace(value(match))
			matchesByKey[key] = append(matchesByKey[key], match)
		}
		for key, matches := range matchesByKey {
			group := groups[key]
			if group == nil {
				group = gatewayPolicyIncidentHistoryCheckpointNewFleetGroupSummary(key)
				groups[key] = group
			}
			scopedView := view
			scopedView.AlertPolicyMatches = matches
			scopedView.AlertSeverity = gatewayPolicyIncidentHistoryCheckpointHighestAlertSeverity(matches)
			gatewayPolicyIncidentHistoryCheckpointAccumulateFleetGroupSummary(group, scopedView)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	rows := make([]gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary, 0, len(groups))
	for _, group := range groups {
		rows = append(rows, gatewayPolicyIncidentHistoryCheckpointFinalizeFleetGroupSummary(group))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaryLess(rows[i], rows[j])
	})
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointNewFleetGroupSummary(key string) *gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary {
	return &gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary{
		Value:   key,
		Missing: key == "",
		StatusCounts: map[string]int{
			"caught_up":      0,
			"pending":        0,
			"stale":          0,
			"cursor_missing": 0,
		},
		attentionReasonCounts:           make(map[string]int),
		alertSeverityCounts:             make(map[string]int),
		alertPolicyReasonCounts:         make(map[string]int),
		alertPolicyEscalationTeamCounts: make(map[string]int),
		alertPolicyServiceTierCounts:    make(map[string]int),
	}
}

func gatewayPolicyIncidentHistoryCheckpointFinalizeFleetGroupSummary(group *gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary) gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary {
	if group == nil {
		return gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary{}
	}
	group.AttentionReasonCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(group.attentionReasonCounts)
	group.AlertSeverityCounts = gatewayPolicyIncidentHistoryCheckpointSeverityCountBuckets(group.alertSeverityCounts)
	group.AlertPolicyReasonCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(group.alertPolicyReasonCounts)
	group.AlertPolicyEscalationTeamCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(group.alertPolicyEscalationTeamCounts)
	group.AlertPolicyServiceTierCounts = gatewayPolicyIncidentHistoryCheckpointCountBuckets(group.alertPolicyServiceTierCounts)
	group.AlertPolicyMatches = gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatchSummaries(group.alertPolicyMatches)
	group.attentionReasonCounts = nil
	group.alertSeverityCounts = nil
	group.alertPolicyReasonCounts = nil
	group.alertPolicyEscalationTeamCounts = nil
	group.alertPolicyServiceTierCounts = nil
	group.alertPolicyMatches = nil
	return *group
}

func gatewayPolicyIncidentHistoryCheckpointAccumulateFleetGroupSummary(group *gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary, view gatewayPolicyIncidentHistoryCheckpointView) {
	group.Checkpoints++
	status := strings.TrimSpace(view.Status)
	if status == "" {
		status = "unknown"
	}
	group.StatusCounts[status]++

	switch status {
	case "stale":
		group.StaleCheckpoints++
	case "cursor_missing":
		group.CursorMissingCheckpoints++
	}
	if view.AttentionRequired {
		group.AttentionRequired = true
		group.AttentionCheckpoints++
	}
	gatewayPolicyIncidentHistoryCheckpointAccumulateAttentionReasons(group.attentionReasonCounts, view.AttentionReasons)
	gatewayPolicyIncidentHistoryCheckpointAccumulateAlertSeverity(group.alertSeverityCounts, view.AlertSeverity)
	gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyReasons(group.alertPolicyReasonCounts, view.AlertPolicyMatches)
	gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyMetadata(group.alertPolicyEscalationTeamCounts, view.AlertPolicyMatches, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
		return match.EscalationTeam
	})
	gatewayPolicyIncidentHistoryCheckpointAccumulateAlertPolicyMetadata(group.alertPolicyServiceTierCounts, view.AlertPolicyMatches, func(match gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
		return match.ServiceTier
	})
	group.alertPolicyMatches = append(group.alertPolicyMatches, view.AlertPolicyMatches...)
	if view.HeartbeatMissing || view.HeartbeatStale {
		group.HeartbeatAttentionCheckpoints++
		if view.LastSeenAgeSeconds > group.MaxLastSeenAgeSeconds {
			group.MaxLastSeenAgeSeconds = view.LastSeenAgeSeconds
		}
	}
	if view.LeaseActive {
		group.ActiveLeases++
	}
	if view.LeaseMissing {
		group.MissingLeases++
	}
	if view.LeaseExpired {
		group.ExpiredLeases++
	}
	if view.LeaseRenewalRecommended {
		group.LeaseRenewalRecommendedCheckpoints++
	}
	if !view.HasPending {
		return
	}
	group.PendingCheckpoints++
	group.TotalPendingEvents += view.PendingEvents
	if view.PendingEvents > group.MaxPendingEvents {
		group.MaxPendingEvents = view.PendingEvents
	}
	if view.LagSeconds > group.MaxLagSeconds {
		group.MaxLagSeconds = view.LagSeconds
	}
}

func gatewayPolicyIncidentHistoryCheckpointFleetGroupSummaryLess(a, b gatewayPolicyIncidentHistoryCheckpointFleetGroupSummary) bool {
	if a.AttentionCheckpoints != b.AttentionCheckpoints {
		return a.AttentionCheckpoints > b.AttentionCheckpoints
	}
	if a.MissingLeases != b.MissingLeases {
		return a.MissingLeases > b.MissingLeases
	}
	if a.ExpiredLeases != b.ExpiredLeases {
		return a.ExpiredLeases > b.ExpiredLeases
	}
	if a.LeaseRenewalRecommendedCheckpoints != b.LeaseRenewalRecommendedCheckpoints {
		return a.LeaseRenewalRecommendedCheckpoints > b.LeaseRenewalRecommendedCheckpoints
	}
	if a.TotalPendingEvents != b.TotalPendingEvents {
		return a.TotalPendingEvents > b.TotalPendingEvents
	}
	if a.HeartbeatAttentionCheckpoints != b.HeartbeatAttentionCheckpoints {
		return a.HeartbeatAttentionCheckpoints > b.HeartbeatAttentionCheckpoints
	}
	if a.MaxLagSeconds != b.MaxLagSeconds {
		return a.MaxLagSeconds > b.MaxLagSeconds
	}
	if a.Checkpoints != b.Checkpoints {
		return a.Checkpoints > b.Checkpoints
	}
	if a.Missing != b.Missing {
		return !a.Missing
	}
	return strings.TrimSpace(a.Value) < strings.TrimSpace(b.Value)
}

func gatewayPolicyIncidentHistoryCheckpointTopAttentionRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.AttentionRequired
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if gatewayPolicyIncidentHistoryCheckpointAttentionRank(a) != gatewayPolicyIncidentHistoryCheckpointAttentionRank(b) {
			return gatewayPolicyIncidentHistoryCheckpointAttentionRank(a) > gatewayPolicyIncidentHistoryCheckpointAttentionRank(b)
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopAlertPolicyRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return len(view.AlertPolicyMatches) > 0
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(a.AlertSeverity) != gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(b.AlertSeverity) {
			return gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(a.AlertSeverity) > gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(b.AlertSeverity)
		}
		if len(a.AlertPolicyMatches) != len(b.AlertPolicyMatches) {
			return len(a.AlertPolicyMatches) > len(b.AlertPolicyMatches)
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopPendingRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.PendingEvents > 0
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if a.PendingEvents != b.PendingEvents {
			return a.PendingEvents > b.PendingEvents
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopLaggingRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.LagSeconds > 0
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if a.LagSeconds != b.LagSeconds {
			return a.LagSeconds > b.LagSeconds
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopHeartbeatRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.HeartbeatMissing || view.HeartbeatStale
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if a.HeartbeatMissing != b.HeartbeatMissing {
			return a.HeartbeatMissing
		}
		if a.LastSeenAgeSeconds != b.LastSeenAgeSeconds {
			return a.LastSeenAgeSeconds > b.LastSeenAgeSeconds
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopLeaseRenewalRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.LeaseRenewalRecommended
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if a.LeaseExpiresInSeconds != b.LeaseExpiresInSeconds {
			return a.LeaseExpiresInSeconds < b.LeaseExpiresInSeconds
		}
		if !a.LeaseUntil.Equal(b.LeaseUntil) {
			if a.LeaseUntil.IsZero() {
				return false
			}
			if b.LeaseUntil.IsZero() {
				return true
			}
			return a.LeaseUntil.Before(b.LeaseUntil)
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopLeaseMissingRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointTopRows(views, limit, func(view gatewayPolicyIncidentHistoryCheckpointView) bool {
		return view.LeaseMissing
	}, func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
		if gatewayPolicyIncidentHistoryCheckpointAttentionRank(a) != gatewayPolicyIncidentHistoryCheckpointAttentionRank(b) {
			return gatewayPolicyIncidentHistoryCheckpointAttentionRank(a) > gatewayPolicyIncidentHistoryCheckpointAttentionRank(b)
		}
		if a.LastSeenAgeSeconds != b.LastSeenAgeSeconds {
			return a.LastSeenAgeSeconds > b.LastSeenAgeSeconds
		}
		return gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b)
	})
}

func gatewayPolicyIncidentHistoryCheckpointTopRows(views []gatewayPolicyIncidentHistoryCheckpointView, limit int, keep func(gatewayPolicyIncidentHistoryCheckpointView) bool, less func(a, b gatewayPolicyIncidentHistoryCheckpointView) bool) []gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	if limit <= 0 {
		limit = 5
	}
	candidates := make([]gatewayPolicyIncidentHistoryCheckpointView, 0, len(views))
	for _, view := range views {
		if keep(view) {
			candidates = append(candidates, view)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return less(candidates[i], candidates[j])
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	rows := make([]gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow, 0, len(candidates))
	for _, view := range candidates {
		rows = append(rows, gatewayPolicyIncidentHistoryCheckpointFleetSummaryRowFromView(view))
	}
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointFleetSummaryRowFromView(view gatewayPolicyIncidentHistoryCheckpointView) gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow {
	return gatewayPolicyIncidentHistoryCheckpointFleetSummaryRow{
		Consumer:                view.Consumer,
		ConsumerHash:            view.ConsumerHash,
		Owner:                   view.Owner,
		Purpose:                 view.Purpose,
		EventID:                 view.EventID,
		Status:                  view.Status,
		PendingEvents:           view.PendingEvents,
		LagSeconds:              view.LagSeconds,
		LastSeenAt:              view.LastSeenAt,
		LastSeenAgeSeconds:      view.LastSeenAgeSeconds,
		HeartbeatMissing:        view.HeartbeatMissing,
		HeartbeatStale:          view.HeartbeatStale,
		LeaseOwner:              view.LeaseOwner,
		LeaseTokenHash:          view.LeaseTokenHash,
		LeaseUntil:              view.LeaseUntil,
		LeaseActive:             view.LeaseActive,
		LeaseMissing:            view.LeaseMissing,
		LeaseExpired:            view.LeaseExpired,
		LeaseExpiresInSeconds:   view.LeaseExpiresInSeconds,
		LeaseRenewalRecommended: view.LeaseRenewalRecommended,
		AttentionRequired:       view.AttentionRequired,
		AttentionReasons:        view.AttentionReasons,
		AlertSeverity:           view.AlertSeverity,
		AlertPolicyMatches:      view.AlertPolicyMatches,
		NextEventID:             view.NextEventID,
		LastEventID:             view.LastEventID,
	}
}

func gatewayPolicyIncidentHistoryCheckpointAttentionRank(view gatewayPolicyIncidentHistoryCheckpointView) int {
	rank := 0
	switch strings.TrimSpace(view.Status) {
	case "cursor_missing":
		rank = 5
	case "stale":
		rank = 4
	case "pending":
		rank = 3
	}
	if view.HeartbeatMissing && rank < 2 {
		rank = 2
	}
	if view.HeartbeatStale && rank < 1 {
		rank = 1
	}
	return rank
}

func gatewayPolicyIncidentHistoryCheckpointOffenderLess(a, b gatewayPolicyIncidentHistoryCheckpointView) bool {
	if a.PendingEvents != b.PendingEvents {
		return a.PendingEvents > b.PendingEvents
	}
	if a.LagSeconds != b.LagSeconds {
		return a.LagSeconds > b.LagSeconds
	}
	if a.LastSeenAgeSeconds != b.LastSeenAgeSeconds {
		return a.LastSeenAgeSeconds > b.LastSeenAgeSeconds
	}
	return strings.TrimSpace(a.Consumer) < strings.TrimSpace(b.Consumer)
}

func gatewayPolicyIncidentHistoryCheckpointStatus(view gatewayPolicyIncidentHistoryCheckpointView, totalHistoryEvents int, lagAfter time.Duration) string {
	if strings.TrimSpace(view.EventID) != "" && !view.CursorFound && totalHistoryEvents > 0 {
		return "cursor_missing"
	}
	if view.HasPending {
		if lagAfter > 0 && view.LagSeconds >= int64(lagAfter.Seconds()) {
			return "stale"
		}
		return "pending"
	}
	return "caught_up"
}

func gatewayPolicyIncidentHistoryCheckpointStatusValid(status string) bool {
	switch strings.TrimSpace(status) {
	case "caught_up", "pending", "stale", "cursor_missing":
		return true
	default:
		return false
	}
}

func gatewayPolicyIncidentHistoryCheckpointViewMatches(view gatewayPolicyIncidentHistoryCheckpointView, options gatewayPolicyIncidentHistoryCheckpointListOptions) bool {
	if options.Owner != "" && strings.TrimSpace(view.Owner) != options.Owner {
		return false
	}
	if options.Purpose != "" && strings.TrimSpace(view.Purpose) != options.Purpose {
		return false
	}
	if !gatewayPolicyIncidentHistoryCheckpointAlertPolicyMetadataMatches(view, options.EscalationTeam, options.ServiceTier) {
		return false
	}
	if options.LeaseOwner != "" && strings.TrimSpace(view.LeaseOwner) != options.LeaseOwner {
		return false
	}
	if options.Status != "" && view.Status != options.Status {
		return false
	}
	if options.LeasedOnly && strings.TrimSpace(view.LeaseTokenHash) == "" {
		return false
	}
	if options.ActiveLeaseOnly && !view.LeaseActive {
		return false
	}
	if options.MissingLeaseOnly && !view.LeaseMissing {
		return false
	}
	if options.ExpiredLeaseOnly && !view.LeaseExpired {
		return false
	}
	if options.LeaseRenewalRecommendedOnly && !view.LeaseRenewalRecommended {
		return false
	}
	if options.MinAlertSeverity != "" && gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(view.AlertSeverity) < gatewayPolicyIncidentHistoryCheckpointAlertSeverityRank(options.MinAlertSeverity) {
		return false
	}
	if options.AlertPolicy != "" && !gatewayPolicyIncidentHistoryCheckpointAlertPolicyNameMatches(view, options.AlertPolicy) {
		return false
	}
	if options.AlertPolicyReason != "" && !gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonMatches(view, options.AlertPolicyReason) {
		return false
	}
	if options.AttentionReason != "" && !gatewayPolicyIncidentHistoryCheckpointAttentionReasonMatches(view, options.AttentionReason) {
		return false
	}
	if options.PendingOnly && !view.HasPending {
		return false
	}
	if options.AttentionOnly && !gatewayPolicyIncidentHistoryCheckpointNeedsAttention(view) {
		return false
	}
	if options.MinPending > 0 && view.PendingEvents < options.MinPending {
		return false
	}
	return true
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyMetadataMatches(view gatewayPolicyIncidentHistoryCheckpointView, escalationTeam, serviceTier string) bool {
	escalationTeam = strings.TrimSpace(escalationTeam)
	serviceTier = strings.TrimSpace(serviceTier)
	if escalationTeam == "" && serviceTier == "" {
		return true
	}
	for _, match := range view.AlertPolicyMatches {
		if escalationTeam != "" && !strings.EqualFold(strings.TrimSpace(match.EscalationTeam), escalationTeam) {
			continue
		}
		if serviceTier != "" && !strings.EqualFold(strings.TrimSpace(match.ServiceTier), serviceTier) {
			continue
		}
		return true
	}
	return false
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyNameMatches(view gatewayPolicyIncidentHistoryCheckpointView, policyName string) bool {
	policyName = strings.TrimSpace(policyName)
	if policyName == "" {
		return true
	}
	for _, match := range view.AlertPolicyMatches {
		if strings.TrimSpace(match.Name) == policyName {
			return true
		}
	}
	return false
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonValid(reason string) bool {
	reason = strings.TrimSpace(reason)
	switch reason {
	case "min_pending", "lag_after", "heartbeat_missing", "heartbeat_after", "lease_missing", "lease_expired", "lease_renew_within", "lease_renewal_recommended", "attention_required":
		return true
	default:
		if strings.HasPrefix(reason, "status:") {
			return gatewayPolicyIncidentHistoryCheckpointStatusValid(strings.TrimPrefix(reason, "status:"))
		}
		return false
	}
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyReasonMatches(view gatewayPolicyIncidentHistoryCheckpointView, reason string) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return true
	}
	for _, match := range view.AlertPolicyMatches {
		for _, candidate := range match.Reasons {
			if strings.TrimSpace(candidate) == reason {
				return true
			}
		}
	}
	return false
}

func gatewayPolicyIncidentHistoryCheckpointAttentionReasonValid(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "pending_events", "stale_pending_events", "cursor_missing", "heartbeat_missing", "heartbeat_stale", "lease_expired", "lease_renewal_recommended", "alert_policy":
		return true
	default:
		return false
	}
}

func gatewayPolicyIncidentHistoryCheckpointAttentionReasonMatches(view gatewayPolicyIncidentHistoryCheckpointView, reason string) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return true
	}
	for _, candidate := range view.AttentionReasons {
		if strings.TrimSpace(candidate) == reason {
			return true
		}
	}
	return false
}

func gatewayPolicyIncidentHistoryCheckpointNeedsAttention(view gatewayPolicyIncidentHistoryCheckpointView) bool {
	return view.AttentionRequired || len(view.AlertPolicyMatches) > 0 || len(gatewayPolicyIncidentHistoryCheckpointAttentionReasons(view)) > 0
}

func gatewayPolicyIncidentHistoryCheckpointAttentionReasons(view gatewayPolicyIncidentHistoryCheckpointView) []string {
	reasons := make([]string, 0, 3)
	switch strings.TrimSpace(view.Status) {
	case "pending":
		reasons = append(reasons, "pending_events")
	case "stale":
		reasons = append(reasons, "stale_pending_events")
	case "cursor_missing":
		reasons = append(reasons, "cursor_missing")
		if view.HasPending {
			reasons = append(reasons, "pending_events")
		}
	}
	if view.HeartbeatMissing {
		reasons = append(reasons, "heartbeat_missing")
	}
	if view.HeartbeatStale {
		reasons = append(reasons, "heartbeat_stale")
	}
	if view.LeaseExpired {
		reasons = append(reasons, "lease_expired")
	}
	return reasons
}

func (api *ManagementAPI) listGatewayPolicyIncidentHistoryRecordsForCheckpointStatus() ([]gatewayPolicyIncidentHistoryRecord, error) {
	if !api.policyIncidentHistoryConfigured() {
		return nil, nil
	}
	records, err := listAdminJSONRecordValues[gatewayPolicyIncidentHistoryRecord](api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistory)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(records, func(i, j int) bool {
		if !records[i].OccurredAt.Equal(records[j].OccurredAt) {
			return records[i].OccurredAt.Before(records[j].OccurredAt)
		}
		return records[i].EventID < records[j].EventID
	})
	return records, nil
}

func (api *ManagementAPI) advanceGatewayPolicyIncidentHistoryCheckpoint(query gatewayPolicyIncidentHistoryQuery, record gatewayPolicyIncidentHistoryCheckpointRecord, checkpointLoaded bool, nextCursor string, now time.Time) (gatewayPolicyIncidentHistoryCheckpointRecord, bool, bool, bool, bool, error) {
	consumer := strings.TrimSpace(query.Checkpoint)
	nextCursor = strings.TrimSpace(nextCursor)
	shouldAdvance := query.AdvanceCheckpoint && consumer != "" && nextCursor != "" && nextCursor != strings.TrimSpace(record.EventID)
	shouldRenewLease := query.RenewLease && consumer != ""
	if !shouldAdvance && !shouldRenewLease {
		return record, checkpointLoaded, false, false, false, nil
	}
	if !api.policyIncidentHistoryCheckpointConfigured() {
		if shouldRenewLease {
			return record, checkpointLoaded, false, false, false, managedError(coreerrors.CodeConflict, "Policy incident history checkpoint lease renewal requires checkpoint storage", nil)
		}
		return record, checkpointLoaded, false, false, false, nil
	}
	originalEventID := strings.TrimSpace(record.EventID)
	checkpointFound := checkpointLoaded
	checkpointAdvanced := false
	checkpointPersisted := false
	checkpointLeaseRenewed := false
	err := api.withGatewayPolicyIncidentHistoryCheckpointRecordLock(consumer, func() error {
		current, found := api.loadGatewayPolicyIncidentHistoryCheckpoint(consumer)
		if found {
			checkpointFound = true
			if shouldAdvance && strings.TrimSpace(current.EventID) == nextCursor {
				shouldAdvance = false
				record = current
			} else if shouldAdvance && strings.TrimSpace(current.EventID) != originalEventID {
				return managedError(coreerrors.CodeConflict, "Policy incident history checkpoint changed while the request was running", nil)
			}
			record = current
		}
		leaseActive := gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
		leaseTokenMatches := gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record, consumer, query.LeaseToken)
		if leaseActive && !leaseTokenMatches {
			return gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record)
		}
		if shouldAdvance && query.RequireLease && (!leaseActive || !leaseTokenMatches) {
			return gatewayPolicyIncidentHistoryCheckpointLeaseRequiredError(record, now)
		}
		if shouldRenewLease {
			if !leaseActive || !leaseTokenMatches {
				return gatewayPolicyIncidentHistoryCheckpointLeaseRequiredError(record, now)
			}
			record.LeaseUntil = now.Add(query.RenewLeaseTTL)
			record.LeaseUpdatedAt = now
			record.LastSeenAt = now
			if record.UpdatedAt.IsZero() {
				record.UpdatedAt = now
			}
		}
		if shouldAdvance {
			record = gatewayPolicyIncidentHistoryCheckpointRecord{
				Version:        1,
				Consumer:       consumer,
				ConsumerHash:   gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer),
				EventID:        nextCursor,
				UpdatedAt:      now,
				Owner:          strings.TrimSpace(record.Owner),
				Purpose:        strings.TrimSpace(record.Purpose),
				LastSeenAt:     now,
				LeaseOwner:     strings.TrimSpace(record.LeaseOwner),
				LeaseTokenHash: strings.TrimSpace(record.LeaseTokenHash),
				LeaseUntil:     record.LeaseUntil,
				LeaseUpdatedAt: record.LeaseUpdatedAt,
			}
		}
		if record.Consumer == "" {
			record.Consumer = consumer
		}
		if record.ConsumerHash == "" {
			record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		}
		record.Version = 1
		record.Consumer = consumer
		record.ConsumerHash = gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
		if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, gatewayPolicyIncidentHistoryCheckpointRecordID(consumer), record); err != nil {
			if shouldRenewLease {
				return err
			}
			if api != nil && api.logger != nil {
				api.logger.Warn("Failed to persist policy incident history checkpoint", logging.Error(err))
			}
			return nil
		}
		checkpointAdvanced = shouldAdvance
		checkpointPersisted = shouldAdvance
		checkpointLeaseRenewed = shouldRenewLease
		checkpointFound = true
		api.recordGatewayPolicyIncidentHistoryCheckpointHeartbeatMetrics(record, now, false, false)
		return nil
	})
	if err != nil {
		return record, checkpointFound, false, false, false, err
	}
	return record, checkpointFound, checkpointAdvanced, checkpointPersisted, checkpointLeaseRenewed, nil
}

func buildGatewayPolicyIncidentHistoryCheckpointLeaseStatus(consumer string, configured, found bool, record gatewayPolicyIncidentHistoryCheckpointRecord, leaseToken string, renewWithin time.Duration, renewWithinSource string, requireLease bool, now time.Time) map[string]interface{} {
	consumer = strings.TrimSpace(consumer)
	leaseToken = strings.TrimSpace(leaseToken)
	active := found && gatewayPolicyIncidentHistoryCheckpointLeaseActive(record, now)
	expired := found && gatewayPolicyIncidentHistoryCheckpointLeaseExpired(record, now)
	tokenMatches := found && gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record, consumer, leaseToken)
	leaseRequirementSatisfied := !requireLease || (active && tokenMatches)
	advanceAllowed := configured && leaseRequirementSatisfied && (!active || tokenMatches)
	renewalRecommended := active && tokenMatches && renewWithin > 0 && record.LeaseUntil.Sub(now) <= renewWithin

	blockedReason := ""
	if !configured {
		blockedReason = "checkpoint_store_not_configured"
	} else if active && !tokenMatches {
		blockedReason = "active_lease_held_by_another_worker"
	} else if requireLease && expired {
		blockedReason = "checkpoint_lease_expired"
	} else if requireLease && !active {
		blockedReason = "checkpoint_lease_required"
	}

	payload := map[string]interface{}{
		"checkpoint":                  consumer,
		"checkpoint_store_configured": configured,
		"found":                       found,
		"advance_allowed":             advanceAllowed,
		"lease_required":              requireLease,
		"lease_requirement_satisfied": leaseRequirementSatisfied,
		"lease_token_provided":        leaseToken != "",
		"lease_token_matches":         tokenMatches,
		"lease_active":                active,
		"lease_expired":               expired,
		"lease_renewal_recommended":   renewalRecommended,
		"lease_renew_within":          renewWithinSource,
		"lease_renew_within_seconds":  int64(renewWithin.Seconds()),
		"generated_at":                now,
	}
	if blockedReason != "" {
		payload["blocked_reason"] = blockedReason
	}
	if owner := strings.TrimSpace(record.Owner); owner != "" {
		payload["owner"] = owner
	}
	if purpose := strings.TrimSpace(record.Purpose); purpose != "" {
		payload["purpose"] = purpose
	}
	if eventID := strings.TrimSpace(record.EventID); eventID != "" {
		payload["event_id"] = eventID
	}
	if !record.UpdatedAt.IsZero() {
		payload["updated_at"] = record.UpdatedAt
	}
	if !record.LastSeenAt.IsZero() {
		payload["last_seen_at"] = record.LastSeenAt
	}
	if leaseOwner := strings.TrimSpace(record.LeaseOwner); leaseOwner != "" {
		payload["lease_owner"] = leaseOwner
	}
	if leaseTokenHash := strings.TrimSpace(record.LeaseTokenHash); leaseTokenHash != "" {
		payload["lease_token_hash"] = leaseTokenHash
	}
	if !record.LeaseUntil.IsZero() {
		payload["lease_until"] = record.LeaseUntil
	}
	if !record.LeaseUpdatedAt.IsZero() {
		payload["lease_updated_at"] = record.LeaseUpdatedAt
	}
	if active {
		payload["lease_expires_in_seconds"] = int64(record.LeaseUntil.Sub(now).Seconds())
	}
	if !record.LeaseUpdatedAt.IsZero() {
		age := now.Sub(record.LeaseUpdatedAt)
		if age > 0 {
			payload["lease_age_seconds"] = int64(age.Seconds())
		}
	}
	return payload
}

func addGatewayPolicyIncidentHistoryCheckpointLeaseRenewalStatus(payload map[string]interface{}, query gatewayPolicyIncidentHistoryQuery, leaseRenewed bool) {
	if payload == nil || !query.RenewLease {
		return
	}
	payload["lease_renew_requested"] = true
	payload["lease_renewed"] = leaseRenewed
	payload["lease_renew_ttl"] = query.RenewLeaseTTLText
	payload["lease_renew_ttl_seconds"] = int64(query.RenewLeaseTTL.Seconds())
}

func gatewayPolicyIncidentHistoryCheckpointRecordID(consumer string) string {
	return "policy-incident-history-checkpoint-" + gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer)
}

func gatewayPolicyIncidentHistoryCheckpointConsumerHash(consumer string) string {
	return policyAlertIncidentKeyHash("policy-incident-history-checkpoint|" + strings.TrimSpace(consumer))
}

func gatewayPolicyIncidentHistoryCheckpointConsumerFromRequest(r *http.Request) string {
	return strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("checkpoint"), r.URL.Query().Get("consumer")))
}

func gatewayPolicyIncidentHistoryCheckpointLeaseOwnerFromRequest(r *http.Request) string {
	return strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lease_owner"), r.URL.Query().Get("worker")))
}

func gatewayPolicyIncidentHistoryCheckpointLeaseTokenFromRequest(r *http.Request) string {
	return strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lease_token"), r.URL.Query().Get("token")))
}

func gatewayPolicyIncidentHistoryCheckpointLeaseTTLFromRequest(r *http.Request) (time.Duration, string, error) {
	raw := strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("lease_ttl"), r.URL.Query().Get("ttl")))
	if raw == "" {
		return gatewayPolicyIncidentHistoryCheckpointLeaseDefaultTTL, "5m", nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return 0, "", fmt.Errorf("lease_ttl must be a positive duration")
	}
	if parsed > gatewayPolicyIncidentHistoryCheckpointLeaseMaxTTL {
		return 0, "", fmt.Errorf("lease_ttl must not exceed %s", gatewayPolicyIncidentHistoryCheckpointLeaseMaxTTL)
	}
	return parsed, raw, nil
}

func gatewayPolicyIncidentHistoryCheckpointRenewLeaseTTLFromRequest(r *http.Request) (time.Duration, string, error) {
	raw := strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("renew_lease_ttl"), r.URL.Query().Get("renew_ttl"), r.URL.Query().Get("lease_ttl")))
	if raw == "" {
		return gatewayPolicyIncidentHistoryCheckpointLeaseDefaultTTL, "5m", nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return 0, "", fmt.Errorf("renew_lease_ttl must be a positive duration")
	}
	if parsed > gatewayPolicyIncidentHistoryCheckpointLeaseMaxTTL {
		return 0, "", fmt.Errorf("renew_lease_ttl must not exceed %s", gatewayPolicyIncidentHistoryCheckpointLeaseMaxTTL)
	}
	return parsed, raw, nil
}

func gatewayPolicyIncidentHistoryCheckpointGenerateLeaseToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func gatewayPolicyIncidentHistoryCheckpointLeaseTokenHash(consumer, token string) string {
	return policyIncidentAttentionNotificationKeyHash(strings.Join([]string{
		"policy-incident-history-checkpoint-lease",
		strings.TrimSpace(consumer),
		strings.TrimSpace(token),
	}, "|"))
}

func gatewayPolicyIncidentHistoryCheckpointLeaseTokenMatches(record gatewayPolicyIncidentHistoryCheckpointRecord, consumer, token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || strings.TrimSpace(record.LeaseTokenHash) == "" {
		return false
	}
	return strings.TrimSpace(record.LeaseTokenHash) == gatewayPolicyIncidentHistoryCheckpointLeaseTokenHash(consumer, token)
}

func gatewayPolicyIncidentHistoryCheckpointLeaseActive(record gatewayPolicyIncidentHistoryCheckpointRecord, now time.Time) bool {
	return strings.TrimSpace(record.LeaseTokenHash) != "" && !record.LeaseUntil.IsZero() && record.LeaseUntil.After(now)
}

func gatewayPolicyIncidentHistoryCheckpointLeaseExpired(record gatewayPolicyIncidentHistoryCheckpointRecord, now time.Time) bool {
	return strings.TrimSpace(record.LeaseTokenHash) != "" && !record.LeaseUntil.IsZero() && !record.LeaseUntil.After(now)
}

func gatewayPolicyIncidentHistoryCheckpointLeaseConflictError(record gatewayPolicyIncidentHistoryCheckpointRecord) error {
	owner := strings.TrimSpace(record.LeaseOwner)
	if owner == "" {
		owner = "another worker"
	}
	return managedError(coreerrors.CodeConflict, fmt.Sprintf("Policy incident history checkpoint lease is held by %s", owner), nil)
}

func gatewayPolicyIncidentHistoryCheckpointLeaseRequiredError(record gatewayPolicyIncidentHistoryCheckpointRecord, now time.Time) error {
	if gatewayPolicyIncidentHistoryCheckpointLeaseExpired(record, now) {
		return managedError(coreerrors.CodeConflict, "Policy incident history checkpoint requires an active lease, but the stored lease is expired", nil)
	}
	return managedError(coreerrors.CodeConflict, "Policy incident history checkpoint requires an active matching lease", nil)
}

func buildGatewayPolicyIncidentHistorySummary(query gatewayPolicyIncidentHistoryQuery, records []gatewayPolicyIncidentHistoryRecord, matchedEvents int, cursorFound bool, checkpointRecord gatewayPolicyIncidentHistoryCheckpointRecord, checkpointLoaded, checkpointAdvanced, checkpointPersisted bool, configured bool, checkpointConfigured bool, generatedAt time.Time) gatewayPolicyIncidentHistorySummaryResponse {
	response := gatewayPolicyIncidentHistorySummaryResponse{
		IncidentID:                query.IncidentID,
		Action:                    query.Action,
		Event:                     query.Event,
		Actor:                     query.Actor,
		ServiceName:               query.ServiceName,
		RoutePath:                 query.RoutePath,
		Reason:                    query.Reason,
		Assignee:                  query.Assignee,
		AfterEventID:              query.AfterEventID,
		CursorFound:               cursorFound,
		NextCursor:                gatewayPolicyIncidentHistoryNextCursor(query.AfterEventID, records),
		Checkpoint:                query.Checkpoint,
		CheckpointLoaded:          checkpointLoaded,
		CheckpointCursor:          checkpointRecord.EventID,
		CheckpointStoreConfigured: checkpointConfigured,
		CheckpointAdvanced:        checkpointAdvanced,
		CheckpointPersisted:       checkpointPersisted,
		RequireCheckpointLease:    query.RequireLease,
		RenewCheckpointLease:      query.RenewLease,
		Since:                     query.Since,
		Until:                     query.Until,
		Limit:                     query.Limit,
		GeneratedAt:               generatedAt,
		HistoryStoreConfigured:    configured,
		TotalEvents:               len(records),
		MatchedEvents:             matchedEvents,
	}

	byAction := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	byEvent := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	byService := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	byRoute := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	byReason := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	byAssignee := make(map[string]*gatewayPolicyIncidentHistorySummaryBucket)
	incidents := make(map[string]*gatewayPolicyIncidentHistoryIncidentSummary)

	for _, record := range records {
		occurredAt := record.OccurredAt.UTC()
		if response.FirstOccurredAt.IsZero() || occurredAt.Before(response.FirstOccurredAt) {
			response.FirstOccurredAt = occurredAt
		}
		if response.LastOccurredAt.IsZero() || occurredAt.After(response.LastOccurredAt) {
			response.LastOccurredAt = occurredAt
		}
		updateGatewayPolicyIncidentHistorySummaryBucket(byAction, record.Action, occurredAt)
		updateGatewayPolicyIncidentHistorySummaryBucket(byEvent, record.Event, occurredAt)
		updateGatewayPolicyIncidentHistorySummaryBucket(byService, record.ServiceName, occurredAt)
		updateGatewayPolicyIncidentHistorySummaryBucket(byRoute, record.RoutePath, occurredAt)
		updateGatewayPolicyIncidentHistorySummaryBucket(byReason, record.Reason, occurredAt)
		updateGatewayPolicyIncidentHistorySummaryBucket(byAssignee, record.Assignee, occurredAt)

		incidentID := strings.TrimSpace(record.IncidentID)
		incident, ok := incidents[incidentID]
		if !ok {
			incident = &gatewayPolicyIncidentHistoryIncidentSummary{
				IncidentID:      incidentID,
				ServiceName:     strings.TrimSpace(record.ServiceName),
				RoutePath:       strings.TrimSpace(record.RoutePath),
				Reason:          strings.TrimSpace(record.Reason),
				Severity:        strings.TrimSpace(record.Severity),
				FirstAction:     strings.TrimSpace(record.Action),
				FirstOccurredAt: occurredAt,
			}
			incidents[incidentID] = incident
		}
		incident.EventCount++
		if incident.ServiceName == "" {
			incident.ServiceName = strings.TrimSpace(record.ServiceName)
		}
		if incident.RoutePath == "" {
			incident.RoutePath = strings.TrimSpace(record.RoutePath)
		}
		if incident.Reason == "" {
			incident.Reason = strings.TrimSpace(record.Reason)
		}
		if incident.Severity == "" {
			incident.Severity = strings.TrimSpace(record.Severity)
		}
		if occurredAt.Before(incident.FirstOccurredAt) {
			incident.FirstOccurredAt = occurredAt
			incident.FirstAction = strings.TrimSpace(record.Action)
		}
		if incident.LastOccurredAt.IsZero() || occurredAt.After(incident.LastOccurredAt) || occurredAt.Equal(incident.LastOccurredAt) && strings.TrimSpace(record.EventID) > incident.lastEventID {
			incident.LastOccurredAt = occurredAt
			incident.LastAction = strings.TrimSpace(record.Action)
			incident.LastEvent = strings.TrimSpace(record.Event)
			incident.LastActor = strings.TrimSpace(record.Actor)
			incident.LastAssignee = strings.TrimSpace(record.Assignee)
			incident.LastNote = strings.TrimSpace(record.Note)
			incident.lastEventID = strings.TrimSpace(record.EventID)
		}
	}

	response.ByAction = gatewayPolicyIncidentHistorySummaryBuckets(byAction)
	response.ByEvent = gatewayPolicyIncidentHistorySummaryBuckets(byEvent)
	response.ByService = gatewayPolicyIncidentHistorySummaryBuckets(byService)
	response.ByRoute = gatewayPolicyIncidentHistorySummaryBuckets(byRoute)
	response.ByReason = gatewayPolicyIncidentHistorySummaryBuckets(byReason)
	response.ByAssignee = gatewayPolicyIncidentHistorySummaryBuckets(byAssignee)
	response.DistinctIncidents = len(incidents)
	response.Incidents = gatewayPolicyIncidentHistoryIncidentSummaries(incidents, query.Limit)
	return response
}

func updateGatewayPolicyIncidentHistorySummaryBucket(buckets map[string]*gatewayPolicyIncidentHistorySummaryBucket, value string, occurredAt time.Time) {
	value = strings.TrimSpace(value)
	bucket, ok := buckets[value]
	if !ok {
		buckets[value] = &gatewayPolicyIncidentHistorySummaryBucket{
			Value:           value,
			Count:           1,
			FirstOccurredAt: occurredAt,
			LastOccurredAt:  occurredAt,
		}
		return
	}
	bucket.Count++
	if occurredAt.Before(bucket.FirstOccurredAt) {
		bucket.FirstOccurredAt = occurredAt
	}
	if occurredAt.After(bucket.LastOccurredAt) {
		bucket.LastOccurredAt = occurredAt
	}
}

func gatewayPolicyIncidentHistorySummaryBuckets(buckets map[string]*gatewayPolicyIncidentHistorySummaryBucket) []gatewayPolicyIncidentHistorySummaryBucket {
	values := make([]gatewayPolicyIncidentHistorySummaryBucket, 0, len(buckets))
	for _, bucket := range buckets {
		values = append(values, *bucket)
	}
	sort.SliceStable(values, func(i, j int) bool {
		if values[i].Count != values[j].Count {
			return values[i].Count > values[j].Count
		}
		return values[i].Value < values[j].Value
	})
	return values
}

func gatewayPolicyIncidentHistoryIncidentSummaries(incidents map[string]*gatewayPolicyIncidentHistoryIncidentSummary, limit int) []gatewayPolicyIncidentHistoryIncidentSummary {
	values := make([]gatewayPolicyIncidentHistoryIncidentSummary, 0, len(incidents))
	for _, incident := range incidents {
		values = append(values, *incident)
	}
	sort.SliceStable(values, func(i, j int) bool {
		if !values[i].LastOccurredAt.Equal(values[j].LastOccurredAt) {
			return values[i].LastOccurredAt.After(values[j].LastOccurredAt)
		}
		return values[i].IncidentID < values[j].IncidentID
	})
	if limit > 0 && len(values) > limit {
		return values[:limit]
	}
	return values
}

func gatewayPolicyIncidentHistoryRecordMatches(query gatewayPolicyIncidentHistoryQuery, record gatewayPolicyIncidentHistoryRecord) bool {
	if query.IncidentID != "" && strings.TrimSpace(record.IncidentID) != strings.TrimSpace(query.IncidentID) {
		return false
	}
	if query.Action != "" && strings.TrimSpace(record.Action) != query.Action {
		return false
	}
	if query.Event != "" && strings.TrimSpace(record.Event) != query.Event {
		return false
	}
	if query.Actor != "" && strings.TrimSpace(record.Actor) != query.Actor {
		return false
	}
	if query.ServiceName != "" && strings.TrimSpace(record.ServiceName) != query.ServiceName {
		return false
	}
	if query.RoutePath != "" && strings.TrimSpace(record.RoutePath) != query.RoutePath {
		return false
	}
	if query.Reason != "" && strings.TrimSpace(record.Reason) != query.Reason {
		return false
	}
	if query.Assignee != "" && strings.TrimSpace(record.Assignee) != query.Assignee {
		return false
	}
	if !query.Since.IsZero() && record.OccurredAt.Before(query.Since) {
		return false
	}
	if !query.Until.IsZero() && record.OccurredAt.After(query.Until) {
		return false
	}
	return true
}

func (api *ManagementAPI) recordGatewayPolicyIncidentHistoryFromEvent(event managementWebhookEvent, action string) bool {
	record := gatewayPolicyIncidentHistoryRecordFromEvent(event, action, time.Now().UTC())
	return api.saveGatewayPolicyIncidentHistoryRecord(record)
}

func (api *ManagementAPI) recordGatewayPolicyIncidentHistoryEvents(events []managementWebhookEvent, action string) (int, int) {
	if len(events) == 0 || !api.policyIncidentHistoryConfigured() {
		return 0, 0
	}
	recorded := 0
	failed := 0
	for _, event := range events {
		if api.recordGatewayPolicyIncidentHistoryFromEvent(event, action) {
			recorded++
		} else {
			failed++
		}
	}
	return recorded, failed
}

func (api *ManagementAPI) saveGatewayPolicyIncidentHistoryRecord(record gatewayPolicyIncidentHistoryRecord) bool {
	if api == nil || !api.policyIncidentHistoryConfigured() {
		return false
	}
	record.IncidentID = strings.TrimSpace(record.IncidentID)
	record.Action = strings.TrimSpace(record.Action)
	if record.IncidentID == "" || record.Action == "" {
		return false
	}
	if record.RecordedAt.IsZero() {
		record.RecordedAt = time.Now().UTC()
	}
	if record.OccurredAt.IsZero() {
		record.OccurredAt = record.RecordedAt
	}
	if record.EventID == "" {
		record.EventID = gatewayPolicyIncidentHistoryEventID(record)
	}
	if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidentHistory, gatewayPolicyIncidentHistoryRecordID(record), record); err != nil {
		if api.logger != nil {
			api.logger.Warn("Failed to persist policy incident history", logging.Error(err))
		}
		return false
	}
	return true
}

func gatewayPolicyIncidentHistoryRecordFromEvent(event managementWebhookEvent, action string, recordedAt time.Time) gatewayPolicyIncidentHistoryRecord {
	data := event.Data
	if data == nil {
		data = map[string]interface{}{}
	}
	serviceName := stringValue(data["service_name"])
	routePath := stringValue(data["route_path"])
	reason := stringValue(data["reason"])
	incidentKey := gatewayPolicyAlertIncidentKeyFromParts(serviceName, routePath, reason)
	record := gatewayPolicyIncidentHistoryRecord{
		Version:          1,
		IncidentID:       stringValue(data["incident_id"]),
		IncidentKey:      incidentKey,
		IncidentKeyHash:  policyAlertIncidentKeyHash(incidentKey),
		Action:           strings.TrimSpace(action),
		Event:            strings.TrimSpace(event.Event),
		OccurredAt:       event.OccurredAt,
		Severity:         stringValue(data["severity"]),
		ServiceName:      serviceName,
		RoutePath:        routePath,
		Reason:           reason,
		Count:            intValue(data["count"]),
		Actor:            firstNonEmpty(stringValue(data["reviewer"]), stringValue(data["acknowledged_by"]), stringValue(data["assigned_by"]), stringValue(data["snoozed_by"])),
		Assignee:         firstNonEmpty(stringValue(data["assignee"]), stringValue(data["assigned_to"])),
		Note:             firstNonEmpty(stringValue(data["note"]), stringValue(data["assignment_note"]), stringValue(data["acknowledge_note"]), stringValue(data["snooze_note"])),
		PreviousSeverity: stringValue(data["previous_severity"]),
		SnoozedUntil:     timeValue(data["snoozed_until"]),
		StatePersisted:   boolValue(data["incident_state_persisted"]),
		RecordedAt:       recordedAt,
	}
	record.EventID = gatewayPolicyIncidentHistoryEventID(record)
	return record
}

func gatewayPolicyIncidentHistoryEventID(record gatewayPolicyIncidentHistoryRecord) string {
	key := strings.Join([]string{
		record.IncidentID,
		record.Action,
		record.Event,
		record.OccurredAt.UTC().Format(time.RFC3339Nano),
		record.Actor,
		record.Assignee,
		record.Note,
		record.Severity,
		fmt.Sprintf("%d", record.Count),
	}, "|")
	hash := policyAlertIncidentKeyHash(key)
	if len(hash) > 12 {
		hash = hash[:12]
	}
	return "pih-" + record.OccurredAt.UTC().Format("20060102-150405.000000000") + "-" + hash
}

func gatewayPolicyIncidentHistoryRecordID(record gatewayPolicyIncidentHistoryRecord) string {
	eventID := strings.TrimSpace(record.EventID)
	if eventID == "" {
		eventID = gatewayPolicyIncidentHistoryEventID(record)
	}
	return "policy-incident-history-" + eventID
}

func timeValue(value interface{}) time.Time {
	switch typed := value.(type) {
	case time.Time:
		return typed
	case string:
		parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(typed))
		if err == nil {
			return parsed
		}
	}
	return time.Time{}
}
