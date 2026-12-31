package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var gatewayPolicyHitsWindow string
var gatewayPolicyHitsMode string
var gatewayPolicyHitsServiceName string
var gatewayPolicyHitsRoutePath string
var gatewayPolicyHitsReason string
var gatewayPolicyHitsMinCount int
var gatewayLimitHitsWindow string
var gatewayLimitBucketsWindow string
var gatewayLimitBucketsMinCount int
var gatewayLimitClassesWindow string
var gatewayLimitClassesMinCount int
var gatewayLimitClassAlertsWindow string
var gatewayLimitClassAlertsMinCount int
var gatewayLimitClassSnoozesExpiringWithin string
var gatewayLimitClassIncidentsSeverity string
var gatewayLimitClassIncidentsBucketClass string
var gatewayLimitClassIncidentsServiceName string
var gatewayLimitClassIncidentsRoutePath string
var gatewayLimitClassIncidentsLimitType string
var gatewayLimitClassIncidentsKeyType string
var gatewayLimitClassIncidentID string
var gatewayLimitClassIncidentReviewer string
var gatewayLimitClassIncidentNote string
var gatewayLimitClassIncidentSnoozeDuration string
var gatewayLimitAlertsWindow string
var gatewayLimitAlertsMinCount int
var gatewayPolicyAlertsWindow string
var gatewayPolicyAlertsMinCount int
var gatewayPolicyAlertsIncludeAudit bool
var gatewayPolicyIncidentsSeverity string
var gatewayPolicyIncidentsServiceName string
var gatewayPolicyIncidentsRoutePath string
var gatewayPolicyIncidentsReason string
var gatewayPolicyIncidentsAudit string
var gatewayPolicyIncidentsAssignedTo string
var gatewayPolicyIncidentsUnassigned bool
var gatewayPolicyIncidentsAttentionOnly bool
var gatewayPolicyIncidentsAttentionAfter string
var gatewayPolicyIncidentsOnlyOnChange bool
var gatewayPolicyIncidentsMinInterval string
var gatewayPolicyIncidentsForce bool
var gatewayPolicyIncidentsMaxIncidents int
var gatewayPolicyIncidentsRefresh bool
var gatewayPolicyIncidentsWindow string
var gatewayPolicyIncidentsMinCount int
var gatewayPolicyIncidentsIncludeAudit bool
var gatewayPolicyIncidentsMinSeverity string
var gatewayPolicyIncidentsEmitEvents bool
var gatewayPolicyIncidentID string
var gatewayPolicyIncidentAssignee string
var gatewayPolicyIncidentReviewer string
var gatewayPolicyIncidentNote string
var gatewayPolicyIncidentSnoozeDuration string
var gatewayPolicyIncidentHistoryAction string
var gatewayPolicyIncidentHistoryEvent string
var gatewayPolicyIncidentHistoryActor string
var gatewayPolicyIncidentHistoryServiceName string
var gatewayPolicyIncidentHistoryRoutePath string
var gatewayPolicyIncidentHistoryReason string
var gatewayPolicyIncidentHistoryAssignee string
var gatewayPolicyIncidentHistoryAfterEventID string
var gatewayPolicyIncidentHistoryCheckpoint string
var gatewayPolicyIncidentHistoryAdvanceCheckpoint bool
var gatewayPolicyIncidentHistoryRequireCheckpointLease bool
var gatewayPolicyIncidentHistoryRenewCheckpointLease bool
var gatewayPolicyIncidentHistoryCheckpointStatus string
var gatewayPolicyIncidentHistoryCheckpointPendingOnly bool
var gatewayPolicyIncidentHistoryCheckpointAttentionOnly bool
var gatewayPolicyIncidentHistoryCheckpointLeasedOnly bool
var gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly bool
var gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly bool
var gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly bool
var gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly bool
var gatewayPolicyIncidentHistoryCheckpointMinPending int
var gatewayPolicyIncidentHistoryCheckpointLagAfter string
var gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter string
var gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin string
var gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicy string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason string
var gatewayPolicyIncidentHistoryCheckpointActionableOnly bool
var gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly bool
var gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly bool
var gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly bool
var gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly bool
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint bool
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit int
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields []string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons []string
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint bool
var gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity string
var gatewayPolicyIncidentHistoryCheckpointAttentionReason string
var gatewayPolicyIncidentHistoryCheckpointOnlyOnChange bool
var gatewayPolicyIncidentHistoryCheckpointMinInterval string
var gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints int
var gatewayPolicyIncidentHistoryCheckpointForce bool
var gatewayPolicyIncidentHistoryCheckpointTop int
var gatewayPolicyIncidentHistoryCheckpointOwner string
var gatewayPolicyIncidentHistoryCheckpointPurpose string
var gatewayPolicyIncidentHistoryCheckpointEscalationTeam string
var gatewayPolicyIncidentHistoryCheckpointServiceTier string
var gatewayPolicyIncidentHistoryCheckpointLeaseOwner string
var gatewayPolicyIncidentHistoryCheckpointLeaseToken string
var gatewayPolicyIncidentHistoryCheckpointLeaseTTL string
var gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL string
var gatewayPolicyIncidentHistorySince string
var gatewayPolicyIncidentHistoryUntil string
var gatewayPolicyIncidentHistoryLimit int
var gatewayRoutePolicyPath string
var gatewayRoutePolicyMethod string
var gatewayRoutePolicyHeaders []string
var gatewayRoutePolicyBucketKey string
var gatewayRoutePolicyGraphQLOperation string
var gatewayRoutePolicyRequireGraphQLOperationMatch bool
var gatewayRoutePolicyDiffFromPath string
var gatewayRoutePolicyDiffFromMethod string
var gatewayRoutePolicyDiffFromHeaders []string
var gatewayRoutePolicyDiffFromBucketKey string
var gatewayRoutePolicyDiffFromGraphQLOperation string
var gatewayRoutePolicyDiffToPath string
var gatewayRoutePolicyDiffToMethod string
var gatewayRoutePolicyDiffToHeaders []string
var gatewayRoutePolicyDiffToBucketKey string
var gatewayRoutePolicyDiffToGraphQLOperation string
var gatewayRoutePolicyDiffFailOnChange bool
var gatewayRoutePolicyDiffFailOnGuardrailChange bool
var gatewayRoutePolicyDiffFailOnIdentityProjectionChange bool
var gatewayRoutePolicyDiffFailOnGraphQLOperationChange bool
var gatewayRoutePolicyDiffFailOnUnmatchedGraphQLOperation bool
var gatewayRoutePolicyDiffFailOnGraphQLOperationCatalogChange bool
var gatewayRoutePolicyDiffFailOnPresetCatalogChange bool
var gatewayRoutePolicyDiffGateProfiles []string
var gatewayLimitClassDigestProfileWebhook string
var gatewayLimitClassDigestProfileName string
var gatewayLimitClassDigestProfileDiffFromWebhook string
var gatewayLimitClassDigestProfileDiffFromProfile string
var gatewayLimitClassDigestProfileDiffToWebhook string
var gatewayLimitClassDigestProfileDiffToProfile string
var gatewayLimitClassDigestProfileExplainWebhook string
var gatewayLimitClassDigestProfileExplainProfile string
var gatewayLimitClassDigestProfileExplainField string
var gatewayLimitClassDigestProfileExplainDiffFromWebhook string
var gatewayLimitClassDigestProfileExplainDiffFromProfile string
var gatewayLimitClassDigestProfileExplainDiffToWebhook string
var gatewayLimitClassDigestProfileExplainDiffToProfile string
var gatewayLimitClassDigestProfileExplainDiffField string
var gatewayLimitClassDigestProfileExplainBundleWebhook string
var gatewayLimitClassDigestProfileExplainBundleProfile string
var gatewayLimitClassDigestProfileExplainBundleBundles []string
var gatewayLimitClassDigestProfileExplainBundleFields []string
var gatewayLimitClassDigestProfileExplainBundleDiffFromWebhook string
var gatewayLimitClassDigestProfileExplainBundleDiffFromProfile string
var gatewayLimitClassDigestProfileExplainBundleDiffToWebhook string
var gatewayLimitClassDigestProfileExplainBundleDiffToProfile string
var gatewayLimitClassDigestProfileExplainBundleDiffBundles []string
var gatewayLimitClassDigestProfileExplainBundleDiffFields []string
var gatewayLimitClassDigestProfileExplainBundleDiffProfiles []string
var gatewayLimitClassDigestProfileExplainBundleDiffFromRole string
var gatewayLimitClassDigestProfileExplainBundleDiffToRole string
var gatewayLimitClassDigestAssertionPresetName string
var gatewayLimitClassDigestAssertionPresetDiffFromName string
var gatewayLimitClassDigestAssertionPresetDiffToName string
var gatewayLimitClassDigestAssertionPresetExplainName string
var gatewayLimitClassDigestAssertionPresetExplainKind string
var gatewayLimitClassDigestAssertionPresetExplainBundleName string
var gatewayLimitClassDigestAssertionPresetExplainBundleBundles []string
var gatewayLimitClassDigestAssertionPresetExplainBundleKinds []string
var gatewayLimitClassDigestAssertionPresetExplainBundleDiffFromName string
var gatewayLimitClassDigestAssertionPresetExplainBundleDiffToName string
var gatewayLimitClassDigestAssertionPresetExplainBundleDiffProfiles []string
var gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles []string
var gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds []string
var gatewayLimitClassDigestAssertionPresetExplainDiffFromName string
var gatewayLimitClassDigestAssertionPresetExplainDiffToName string
var gatewayLimitClassDigestAssertionPresetExplainDiffKind string
var gatewayLimitClassDigestAssertionGroupPresetName string
var gatewayLimitClassDigestAssertionGroupPresetDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfiles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFields []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffField string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainKind string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleKinds []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffKinds []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffProfiles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffToName string
var gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffKind string
var gatewayLimitClassDigestAssertionGroupPresetExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffProfiles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainDiffFromName string
var gatewayLimitClassDigestAssertionGroupPresetExplainDiffToName string

func initAdminCoverageCmds(rootCmd *cobra.Command) {
	initGatewayAdminCmds(rootCmd)
	initPluginAdminCmds(rootCmd)
	initRouteAdminCmds(rootCmd)
	initCertRemoteCmds(rootCmd)
	initBackupCmd(rootCmd)
	initRevisionCmd(rootCmd)
	initProposalCmd(rootCmd)
	initNotificationCmd(rootCmd)
}

func adminSubcommand(parent *cobra.Command, use string) *cobra.Command {
	name := strings.TrimSpace(strings.Split(use, " ")[0])
	for _, cmd := range parent.Commands() {
		if cmd.Name() == name {
			return cmd
		}
	}
	panic("admin subcommand not found: " + use)
}

func gatewayPolicyIncidentHistoryQueryValues(includeIncidentID bool) url.Values {
	values := url.Values{}
	if includeIncidentID && strings.TrimSpace(gatewayPolicyIncidentID) != "" {
		values.Set("incident_id", strings.TrimSpace(gatewayPolicyIncidentID))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryAction) != "" {
		values.Set("action", strings.TrimSpace(gatewayPolicyIncidentHistoryAction))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryEvent) != "" {
		values.Set("event", strings.TrimSpace(gatewayPolicyIncidentHistoryEvent))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryActor) != "" {
		values.Set("actor", strings.TrimSpace(gatewayPolicyIncidentHistoryActor))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryServiceName) != "" {
		values.Set("service_name", strings.TrimSpace(gatewayPolicyIncidentHistoryServiceName))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryRoutePath) != "" {
		values.Set("route_path", strings.TrimSpace(gatewayPolicyIncidentHistoryRoutePath))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryReason) != "" {
		values.Set("reason", strings.TrimSpace(gatewayPolicyIncidentHistoryReason))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryAssignee) != "" {
		values.Set("assignee", strings.TrimSpace(gatewayPolicyIncidentHistoryAssignee))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryAfterEventID) != "" {
		values.Set("after_event_id", strings.TrimSpace(gatewayPolicyIncidentHistoryAfterEventID))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) != "" {
		values.Set("checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
	}
	if gatewayPolicyIncidentHistoryAdvanceCheckpoint {
		values.Set("advance_checkpoint", "true")
	}
	if gatewayPolicyIncidentHistoryRequireCheckpointLease {
		values.Set("require_checkpoint_lease", "true")
	}
	if gatewayPolicyIncidentHistoryRenewCheckpointLease {
		values.Set("renew_checkpoint_lease", "true")
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
		values.Set("lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL) != "" {
		values.Set("renew_lease_ttl", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
		values.Set("renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistorySince) != "" {
		values.Set("since", strings.TrimSpace(gatewayPolicyIncidentHistorySince))
	}
	if strings.TrimSpace(gatewayPolicyIncidentHistoryUntil) != "" {
		values.Set("until", strings.TrimSpace(gatewayPolicyIncidentHistoryUntil))
	}
	if gatewayPolicyIncidentHistoryLimit > 0 {
		values.Set("limit", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryLimit))
	}
	return values
}

func addGatewayPolicyIncidentHistoryQueryFlags(cmd *cobra.Command, limitHelp string) {
	cmd.Flags().StringVar(&gatewayPolicyIncidentID, "incident-id", "", "Optional policy incident ID to inspect")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryAction, "action", "", "Only show history records for this action, such as assigned or resolved")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryEvent, "event", "", "Only show history records for this management event name")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryActor, "actor", "", "Only show history records performed by this actor")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryServiceName, "service", "", "Only show history records for this service name")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryRoutePath, "route", "", "Only show history records for this matched route path")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryReason, "reason", "", "Only show history records for this policy reason")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryAssignee, "assignee", "", "Only show history records assigned to this owner or team")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryAfterEventID, "after-event-id", "", "Only show history records after this durable history event ID")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Load and return a named durable checkpoint cursor for this consumer")
	cmd.Flags().BoolVar(&gatewayPolicyIncidentHistoryAdvanceCheckpoint, "advance-checkpoint", false, "Persist the response next_cursor to the named checkpoint")
	cmd.Flags().BoolVar(&gatewayPolicyIncidentHistoryRequireCheckpointLease, "require-checkpoint-lease", false, "Require an active matching checkpoint lease before checkpoint advancement")
	cmd.Flags().BoolVar(&gatewayPolicyIncidentHistoryRenewCheckpointLease, "renew-checkpoint-lease", false, "Renew the matching active checkpoint lease while reading history")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Lease token required to advance a checkpoint while an active checkpoint lease is held")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL, "renew-lease-ttl", "", "Lease duration to apply when --renew-checkpoint-lease is set, such as 10m")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "renew-within", "", "Recommend checkpoint lease renewal when the active matching lease expires within this duration, such as 1m")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistorySince, "since", "", "Only show history at or after this RFC3339 timestamp")
	cmd.Flags().StringVar(&gatewayPolicyIncidentHistoryUntil, "until", "", "Only show history at or before this RFC3339 timestamp")
	cmd.Flags().IntVar(&gatewayPolicyIncidentHistoryLimit, "limit", 0, limitHelp)
}

const routePolicyGateExitCode = 2

type routePolicyInspectionGateOptions struct {
	RequireGraphQLOperationMatch bool
}

type routePolicyInspectionGatePayload struct {
	Inspection *routePolicyGateInspection `json:"inspection"`
}

type routePolicyGateInspection struct {
	GraphQLOperation        string `json:"graphql_operation"`
	GraphQLOperationMatched *bool  `json:"graphql_operation_matched"`
}

func evaluateRoutePolicyInspectionGate(resp []byte, opts routePolicyInspectionGateOptions) (bool, string, error) {
	if !opts.RequireGraphQLOperationMatch {
		return false, "", nil
	}

	var payload routePolicyInspectionGatePayload
	if err := json.Unmarshal(resp, &payload); err != nil {
		return false, "", fmt.Errorf("failed to parse route-policy response for failure gates: %w", err)
	}
	if payload.Inspection == nil {
		return false, "", fmt.Errorf("route-policy response is missing inspection")
	}
	if routePolicyInspectionGraphQLOperationMatched(*payload.Inspection) {
		return false, "", nil
	}

	reason := fmt.Sprintf("route-policy gate failed: blocked=unmatched_graphql_operation operation=%q", strings.TrimSpace(payload.Inspection.GraphQLOperation))
	return true, reason, nil
}

func routePolicyInspectionGraphQLOperationMatched(inspection routePolicyGateInspection) bool {
	return inspection.GraphQLOperationMatched != nil && *inspection.GraphQLOperationMatched
}

type routePolicyDiffGateOptions struct {
	FailOnChange                        bool
	FailOnGuardrailChange               bool
	FailOnIdentityProjectionChange      bool
	FailOnGraphQLOperationChange        bool
	FailOnUnmatchedGraphQLOperation     bool
	FailOnGraphQLOperationCatalogChange bool
	FailOnPresetCatalogChange           bool
}

type routePolicyDiffGatePayload struct {
	Diff *routePolicyDiffGateDiff `json:"diff"`
}

type routePolicyDiffGateDiff struct {
	From                                       routePolicyGateInspection `json:"from"`
	To                                         routePolicyGateInspection `json:"to"`
	ChangedGraphQLOperationFieldCount          int                       `json:"changed_graphql_operation_field_count"`
	ChangedFieldCount                          int                       `json:"changed_field_count"`
	ChangedIdentityProjectionFieldCount        int                       `json:"changed_identity_projection_field_count"`
	AvailableOnlyOnFrom                        []string                  `json:"available_only_on_from"`
	AvailableOnlyOnTo                          []string                  `json:"available_only_on_to"`
	AvailableGraphQLOperationsOnlyOnFrom       []string                  `json:"available_graphql_operations_only_on_from"`
	AvailableGraphQLOperationsOnlyOnTo         []string                  `json:"available_graphql_operations_only_on_to"`
	AvailableGraphQLOperationPresetsOnlyOnFrom []string                  `json:"available_graphql_operation_presets_only_on_from"`
	AvailableGraphQLOperationPresetsOnlyOnTo   []string                  `json:"available_graphql_operation_presets_only_on_to"`
	AvailableIdentityProjectionOnlyOnFrom      []string                  `json:"available_identity_projection_only_on_from"`
	AvailableIdentityProjectionOnlyOnTo        []string                  `json:"available_identity_projection_only_on_to"`
}

type routePolicyDiffGateConflictPayload struct {
	Error struct {
		Message string `json:"message"`
		Details struct {
			Gate *routePolicyDiffServerGate `json:"gate"`
		} `json:"details"`
	} `json:"error"`
}

type routePolicyDiffServerGate struct {
	Blocked        bool                             `json:"blocked"`
	BlockedReasons []string                         `json:"blocked_reasons"`
	ChangeSummary  routePolicyDiffGateChangeSummary `json:"change_summary"`
}

type routePolicyDiffGateChangeSummary struct {
	GraphQLOperation          int `json:"graphql_operation"`
	UnmatchedGraphQLOperation int `json:"unmatched_graphql_operation"`
	GraphQLOperationCatalog   int `json:"graphql_operation_catalog"`
	Guardrail                 int `json:"guardrail"`
	IdentityProjection        int `json:"identity_projection"`
	PresetCatalog             int `json:"preset_catalog"`
}

func doRoutePolicyDiffRequest(path string) ([]byte, error) {
	resp, err := apiClient.DoRaw(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		if resp.StatusCode == http.StatusConflict {
			if reason, ok := routePolicyDiffGateConflictReason(respBody); ok {
				printResponse(respBody)
				fmt.Fprintln(os.Stderr, reason)
				return nil, cliExitError{Code: routePolicyGateExitCode}
			}
		}
		return nil, fmt.Errorf("API error (%d): %s", resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func routePolicyDiffGateConflictReason(resp []byte) (string, bool) {
	var payload routePolicyDiffGateConflictPayload
	if err := json.Unmarshal(resp, &payload); err != nil {
		return "", false
	}
	if !strings.Contains(payload.Error.Message, "route-policy-diff gate failed") || payload.Error.Details.Gate == nil || !payload.Error.Details.Gate.Blocked {
		return "", false
	}
	reasons := payload.Error.Details.Gate.BlockedReasons
	if len(reasons) == 0 {
		reasons = []string{"gate"}
	}
	reason := fmt.Sprintf("route-policy-diff gate failed: blocked=%s changes=%s", strings.Join(reasons, ","), payload.Error.Details.Gate.ChangeSummary.String())
	return reason, true
}

func evaluateRoutePolicyDiffGate(resp []byte, opts routePolicyDiffGateOptions) (bool, string, error) {
	if !opts.FailOnChange && !opts.FailOnGuardrailChange && !opts.FailOnIdentityProjectionChange && !opts.FailOnGraphQLOperationChange && !opts.FailOnUnmatchedGraphQLOperation && !opts.FailOnGraphQLOperationCatalogChange && !opts.FailOnPresetCatalogChange {
		return false, "", nil
	}

	var payload routePolicyDiffGatePayload
	if err := json.Unmarshal(resp, &payload); err != nil {
		return false, "", fmt.Errorf("failed to parse route-policy-diff response for failure gates: %w", err)
	}
	if payload.Diff == nil {
		return false, "", fmt.Errorf("route-policy-diff response is missing diff")
	}

	blocked := make([]string, 0, 4)
	if opts.FailOnChange && payload.Diff.hasAnyChange() {
		blocked = append(blocked, "any")
	}
	if opts.FailOnGraphQLOperationChange && payload.Diff.ChangedGraphQLOperationFieldCount > 0 {
		blocked = append(blocked, "graphql_operation")
	}
	if opts.FailOnUnmatchedGraphQLOperation && payload.Diff.unmatchedGraphQLOperationCount() > 0 {
		blocked = append(blocked, "unmatched_graphql_operation")
	}
	if opts.FailOnGraphQLOperationCatalogChange && payload.Diff.graphQLOperationCatalogChangeCount() > 0 {
		blocked = append(blocked, "graphql_operation_catalog")
	}
	if opts.FailOnGuardrailChange && payload.Diff.ChangedFieldCount > 0 {
		blocked = append(blocked, "guardrail")
	}
	if opts.FailOnIdentityProjectionChange && payload.Diff.ChangedIdentityProjectionFieldCount > 0 {
		blocked = append(blocked, "identity_projection")
	}
	if opts.FailOnPresetCatalogChange && payload.Diff.presetCatalogChangeCount() > 0 {
		blocked = append(blocked, "preset_catalog")
	}
	if len(blocked) == 0 {
		return false, "", nil
	}

	reason := fmt.Sprintf("route-policy-diff gate failed: blocked=%s changes=%s", strings.Join(blocked, ","), payload.Diff.changeSummary())
	return true, reason, nil
}

func (diff routePolicyDiffGateDiff) hasAnyChange() bool {
	return diff.ChangedGraphQLOperationFieldCount > 0 ||
		diff.unmatchedGraphQLOperationCount() > 0 ||
		diff.graphQLOperationCatalogChangeCount() > 0 ||
		diff.ChangedFieldCount > 0 ||
		diff.ChangedIdentityProjectionFieldCount > 0 ||
		diff.presetCatalogChangeCount() > 0
}

func (diff routePolicyDiffGateDiff) graphQLOperationCatalogChangeCount() int {
	return len(diff.AvailableGraphQLOperationsOnlyOnFrom) +
		len(diff.AvailableGraphQLOperationsOnlyOnTo) +
		len(diff.AvailableGraphQLOperationPresetsOnlyOnFrom) +
		len(diff.AvailableGraphQLOperationPresetsOnlyOnTo)
}

func (diff routePolicyDiffGateDiff) presetCatalogChangeCount() int {
	return len(diff.AvailableOnlyOnFrom) +
		len(diff.AvailableOnlyOnTo) +
		len(diff.AvailableIdentityProjectionOnlyOnFrom) +
		len(diff.AvailableIdentityProjectionOnlyOnTo)
}

func (diff routePolicyDiffGateDiff) unmatchedGraphQLOperationCount() int {
	count := 0
	if strings.TrimSpace(diff.From.GraphQLOperation) != "" && !routePolicyInspectionGraphQLOperationMatched(diff.From) {
		count++
	}
	if strings.TrimSpace(diff.To.GraphQLOperation) != "" && !routePolicyInspectionGraphQLOperationMatched(diff.To) {
		count++
	}
	return count
}

func (diff routePolicyDiffGateDiff) changeSummary() string {
	return diff.summary().String()
}

func (diff routePolicyDiffGateDiff) summary() routePolicyDiffGateChangeSummary {
	return routePolicyDiffGateChangeSummary{
		GraphQLOperation:          diff.ChangedGraphQLOperationFieldCount,
		UnmatchedGraphQLOperation: diff.unmatchedGraphQLOperationCount(),
		GraphQLOperationCatalog:   diff.graphQLOperationCatalogChangeCount(),
		Guardrail:                 diff.ChangedFieldCount,
		IdentityProjection:        diff.ChangedIdentityProjectionFieldCount,
		PresetCatalog:             diff.presetCatalogChangeCount(),
	}
}

func (summary routePolicyDiffGateChangeSummary) String() string {
	parts := []string{
		fmt.Sprintf("graphql_operation=%d", summary.GraphQLOperation),
		fmt.Sprintf("unmatched_graphql_operation=%d", summary.UnmatchedGraphQLOperation),
		fmt.Sprintf("graphql_operation_catalog=%d", summary.GraphQLOperationCatalog),
		fmt.Sprintf("guardrail=%d", summary.Guardrail),
		fmt.Sprintf("identity_projection=%d", summary.IdentityProjection),
		fmt.Sprintf("preset_catalog=%d", summary.PresetCatalog),
	}
	return strings.Join(parts, ",")
}

func initGatewayAdminCmds(rootCmd *cobra.Command) {
	gatewayCmd, _, err := rootCmd.Find([]string{"gateway"})
	if err != nil || gatewayCmd == nil {
		return
	}

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "metrics",
		Short: "Get gateway metrics snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/metrics", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "system",
		Short: "Get system metrics snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/metrics/system", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "backends",
		Short: "Get backend health and failover state",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/backends", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	routePolicyCmd := &cobra.Command{
		Use:   "route-policy",
		Short: "Inspect the resolved AI guardrails and preset stack for a matched route",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayRoutePolicyPath) == "" {
				return fmt.Errorf("--path is required")
			}
			if gatewayRoutePolicyRequireGraphQLOperationMatch && strings.TrimSpace(gatewayRoutePolicyGraphQLOperation) == "" {
				return fmt.Errorf("--require-graphql-operation-match requires --graphql-operation")
			}
			values := url.Values{}
			values.Set("path", strings.TrimSpace(gatewayRoutePolicyPath))
			if strings.TrimSpace(gatewayRoutePolicyMethod) != "" {
				values.Set("method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyMethod)))
			}
			if strings.TrimSpace(gatewayRoutePolicyBucketKey) != "" {
				values.Set("bucket_key", strings.TrimSpace(gatewayRoutePolicyBucketKey))
			}
			if strings.TrimSpace(gatewayRoutePolicyGraphQLOperation) != "" {
				values.Set("operation_name", strings.TrimSpace(gatewayRoutePolicyGraphQLOperation))
			}
			for _, header := range gatewayRoutePolicyHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("header", strings.TrimSpace(header))
				}
			}
			path := "/api/v1/gateway/route-policy?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			failed, reason, err := evaluateRoutePolicyInspectionGate(resp, routePolicyInspectionGateOptions{RequireGraphQLOperationMatch: gatewayRoutePolicyRequireGraphQLOperationMatch})
			if err != nil {
				return err
			}
			if failed {
				fmt.Fprintln(os.Stderr, reason)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			return nil
		},
	}
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyPath, "path", "", "Route path to inspect")
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyMethod, "method", "GET", "HTTP method to match")
	routePolicyCmd.Flags().StringSliceVar(&gatewayRoutePolicyHeaders, "header", nil, "Optional route-match header in Name:Value format; repeat as needed")
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyBucketKey, "bucket-key", "inspect", "Optional rollout bucket key for percent-gated routes")
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyGraphQLOperation, "graphql-operation", "", "Optional GraphQL operation name for operation-level policy resolution")
	routePolicyCmd.Flags().BoolVar(&gatewayRoutePolicyRequireGraphQLOperationMatch, "require-graphql-operation-match", false, "Exit with code 2 when the supplied GraphQL operation does not match a configured operation policy")
	gatewayCmd.AddCommand(routePolicyCmd)

	routePolicyDiffCmd := &cobra.Command{
		Use:   "route-policy-diff",
		Short: "Compare resolved AI guardrails and identity projection for two matched routes",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayRoutePolicyDiffFromPath) == "" || strings.TrimSpace(gatewayRoutePolicyDiffToPath) == "" {
				return fmt.Errorf("--from-path and --to-path are required")
			}
			values := url.Values{}
			values.Set("from_path", strings.TrimSpace(gatewayRoutePolicyDiffFromPath))
			values.Set("to_path", strings.TrimSpace(gatewayRoutePolicyDiffToPath))
			values.Set("from_method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyDiffFromMethod)))
			values.Set("to_method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyDiffToMethod)))
			if strings.TrimSpace(gatewayRoutePolicyDiffFromBucketKey) != "" {
				values.Set("from_bucket_key", strings.TrimSpace(gatewayRoutePolicyDiffFromBucketKey))
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffFromGraphQLOperation) != "" {
				values.Set("from_operation_name", strings.TrimSpace(gatewayRoutePolicyDiffFromGraphQLOperation))
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffToBucketKey) != "" {
				values.Set("to_bucket_key", strings.TrimSpace(gatewayRoutePolicyDiffToBucketKey))
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffToGraphQLOperation) != "" {
				values.Set("to_operation_name", strings.TrimSpace(gatewayRoutePolicyDiffToGraphQLOperation))
			}
			for _, header := range gatewayRoutePolicyDiffFromHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("from_header", strings.TrimSpace(header))
				}
			}
			for _, header := range gatewayRoutePolicyDiffToHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("to_header", strings.TrimSpace(header))
				}
			}
			for _, profile := range gatewayRoutePolicyDiffGateProfiles {
				if strings.TrimSpace(profile) != "" {
					values.Add("gate_profile", strings.TrimSpace(profile))
				}
			}
			path := "/api/v1/gateway/route-policy/diff?" + values.Encode()
			resp, err := doRoutePolicyDiffRequest(path)
			if err != nil {
				return err
			}
			printResponse(resp)
			failed, reason, err := evaluateRoutePolicyDiffGate(resp, routePolicyDiffGateOptions{
				FailOnChange:                        gatewayRoutePolicyDiffFailOnChange,
				FailOnGuardrailChange:               gatewayRoutePolicyDiffFailOnGuardrailChange,
				FailOnIdentityProjectionChange:      gatewayRoutePolicyDiffFailOnIdentityProjectionChange,
				FailOnGraphQLOperationChange:        gatewayRoutePolicyDiffFailOnGraphQLOperationChange,
				FailOnUnmatchedGraphQLOperation:     gatewayRoutePolicyDiffFailOnUnmatchedGraphQLOperation,
				FailOnGraphQLOperationCatalogChange: gatewayRoutePolicyDiffFailOnGraphQLOperationCatalogChange,
				FailOnPresetCatalogChange:           gatewayRoutePolicyDiffFailOnPresetCatalogChange,
			})
			if err != nil {
				return err
			}
			if failed {
				fmt.Fprintln(os.Stderr, reason)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			return nil
		},
	}
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromPath, "from-path", "", "First route path to inspect")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromMethod, "from-method", "GET", "First route HTTP method")
	routePolicyDiffCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffFromHeaders, "from-header", nil, "Optional first route-match header in Name:Value format; repeat as needed")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromBucketKey, "from-bucket-key", "inspect", "Optional first rollout bucket key for percent-gated routes")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromGraphQLOperation, "from-graphql-operation", "", "Optional first GraphQL operation name for operation-level policy resolution")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToPath, "to-path", "", "Second route path to inspect")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToMethod, "to-method", "GET", "Second route HTTP method")
	routePolicyDiffCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffToHeaders, "to-header", nil, "Optional second route-match header in Name:Value format; repeat as needed")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToBucketKey, "to-bucket-key", "inspect", "Optional second rollout bucket key for percent-gated routes")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToGraphQLOperation, "to-graphql-operation", "", "Optional second GraphQL operation name for operation-level policy resolution")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnChange, "fail-on-change", false, "Exit with code 2 when any policy, identity projection, GraphQL operation, unmatched operation, or preset catalog diff is present")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnGuardrailChange, "fail-on-guardrail-change", false, "Exit with code 2 when effective guardrail fields differ")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnIdentityProjectionChange, "fail-on-identity-projection-change", false, "Exit with code 2 when effective identity projection fields differ")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnGraphQLOperationChange, "fail-on-graphql-operation-change", false, "Exit with code 2 when compared GraphQL operation context differs")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnUnmatchedGraphQLOperation, "fail-on-unmatched-graphql-operation", false, "Exit with code 2 when either supplied GraphQL operation does not match a configured operation policy")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnGraphQLOperationCatalogChange, "fail-on-graphql-operation-catalog-change", false, "Exit with code 2 when available GraphQL operation policies or operation presets differ")
	routePolicyDiffCmd.Flags().BoolVar(&gatewayRoutePolicyDiffFailOnPresetCatalogChange, "fail-on-preset-catalog-change", false, "Exit with code 2 when available AI or identity projection preset catalogs differ")
	routePolicyDiffCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffGateProfiles, "gate-profile", nil, "Named server-side route-policy-diff gate profile to apply; repeat as needed")
	gatewayCmd.AddCommand(routePolicyDiffCmd)
	initRoutePolicyDiffSuiteCmd(gatewayCmd)

	limitClassDigestProfileCmd := &cobra.Command{
		Use:   "limit-class-digest-profile",
		Short: "Inspect the resolved limiter digest receiver view for one notification webhook",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileName)
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			path := "/api/v1/gateway/limit-class-digest-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileCmd.Flags().StringVar(&gatewayLimitClassDigestProfileWebhook, "webhook", "", "Notification webhook name to inspect")
	limitClassDigestProfileCmd.Flags().StringVar(&gatewayLimitClassDigestProfileName, "profile", "", "Named digest profile to inspect")
	gatewayCmd.AddCommand(limitClassDigestProfileCmd)

	limitClassDigestProfileDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-diff",
		Short: "Compare two resolved limiter digest receiver views",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileDiffToProfile)
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffFromWebhook, "from-webhook", "", "First notification webhook name to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffFromProfile, "from-profile", "", "First named digest profile to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffToWebhook, "to-webhook", "", "Second notification webhook name to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffToProfile, "to-profile", "", "Second named digest profile to compare")
	gatewayCmd.AddCommand(limitClassDigestProfileDiffCmd)

	limitClassDigestProfileExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain",
		Short: "Explain how one resolved limiter digest field got its final value",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainProfile)
			field := strings.TrimSpace(gatewayLimitClassDigestProfileExplainField)
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-profile/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainWebhook, "webhook", "", "Notification webhook name to explain")
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainProfile, "profile", "", "Named digest profile to explain")
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainField, "field", "", "Resolved digest receiver field to explain")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainCmd)

	limitClassDigestProfileExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-diff",
		Short: "Compare the precedence trace for one limiter digest receiver field",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffToProfile)
			field := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffField)
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-profile/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffFromWebhook, "from-webhook", "", "First notification webhook name to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffFromProfile, "from-profile", "", "First named digest profile to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffToWebhook, "to-webhook", "", "Second notification webhook name to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffToProfile, "to-profile", "", "Second named digest profile to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffField, "field", "", "Resolved digest receiver field to compare")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainDiffCmd)

	limitClassDigestProfileExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-bundle",
		Short: "Explain multiple resolved limiter digest fields in one inspection call",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleProfile)
			fields := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleFields))
			for _, field := range gatewayLimitClassDigestProfileExplainBundleFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			bundles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestProfileExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			if len(fields) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --field or --bundle is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleWebhook, "webhook", "", "Notification webhook name to explain")
	limitClassDigestProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleProfile, "profile", "", "Named digest profile to explain")
	limitClassDigestProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleBundles, "bundle", nil, "Named explain bundle to apply; repeat as needed")
	limitClassDigestProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleFields, "field", nil, "Resolved digest receiver field to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainBundleCmd)

	limitClassDigestProfileExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-bundle-diff",
		Short: "Compare a multi-field explain bundle across two limiter digest receiver targets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToProfile)
			bundles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestProfileExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffFields))
			for _, field := range gatewayLimitClassDigestProfileExplainBundleDiffFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			diffProfiles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffProfiles))
			for _, profile := range gatewayLimitClassDigestProfileExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					diffProfiles = append(diffProfiles, profile)
				}
			}
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			if len(diffProfiles) == 0 && len(bundles) == 0 && len(fields) == 0 {
				return fmt.Errorf("at least one --diff-profile, --bundle, or --field is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			if strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromRole) != "" {
				values.Set("from_role", strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromRole))
			}
			if strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToRole) != "" {
				values.Set("to_role", strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToRole))
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, profile := range diffProfiles {
				values.Add("diff_profile", profile)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromWebhook, "from-webhook", "", "First notification webhook name to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromProfile, "from-profile", "", "First named digest profile to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromRole, "from-role", "", "Expected role label for the first target when using role-aware diff profiles")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToWebhook, "to-webhook", "", "Second notification webhook name to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToProfile, "to-profile", "", "Second named digest profile to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToRole, "to-role", "", "Expected role label for the second target when using role-aware diff profiles")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffProfiles, "diff-profile", nil, "Named explain diff profile to apply; repeat as needed")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffBundles, "bundle", nil, "Named explain bundle to apply; repeat as needed")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffFields, "field", nil, "Resolved digest receiver field to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainBundleDiffCmd)

	limitClassDigestAssertionPresetCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset",
		Short: "Inspect one resolved limiter digest assertion preset chain",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetName, "preset", "", "Assertion preset name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetCmd)

	limitClassDigestAssertionPresetDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-diff",
		Short: "Compare two resolved limiter digest assertion preset chains",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetDiffFromName, "from-preset", "", "First assertion preset name to compare")
	limitClassDigestAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetDiffToName, "to-preset", "", "Second assertion preset name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetDiffCmd)

	limitClassDigestAssertionGroupPresetCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset",
		Short: "Inspect one resolved limiter digest assertion group preset chain",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetName, "preset", "", "Assertion group preset name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetCmd)

	limitClassDigestAssertionGroupPresetDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-diff",
		Short: "Compare two resolved limiter digest assertion group preset chains",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetDiffFromName, "from-preset", "", "First assertion group preset name to compare")
	limitClassDigestAssertionGroupPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetDiffToName, "to-preset", "", "Second assertion group preset name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset",
		Short: "Inspect one resolved limiter digest group-preset explain assertion preset chain",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetName, "preset", "", "Assertion preset name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile",
		Short: "Inspect one resolved limiter digest assertion-preset explain diff profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileName)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileName, "profile", "", "Assertion-preset explain diff profile name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-diff",
		Short: "Compare two resolved limiter digest assertion-preset explain diff profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffToName)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffFromName, "from-profile", "", "First assertion-preset explain diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffToName, "to-profile", "", "Second assertion-preset explain diff profile name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile",
		Short: "Inspect one resolved assertion-preset explain-bundle diff profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileName)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileName, "profile", "", "Assertion-preset explain-bundle diff profile name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-diff",
		Short: "Compare two resolved assertion-preset explain-bundle diff profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffToName)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff profile name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile"},
		Short:   "Inspect one resolved assertion-preset explain-bundle diff-profile bundle-diff profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileName)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileName, "profile", "", "Assertion-preset explain-bundle diff-profile bundle-diff profile name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-diff",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile-diff"},
		Short:   "Compare two resolved assertion-preset explain-bundle diff-profile bundle-diff profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffToName)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff-profile",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-comparison-profile"},
		Short:   "Inspect one resolved assertion-preset explain-bundle diff-profile bundle-diff comparison profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileName)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileName, "profile", "", "Assertion-preset explain-bundle diff-profile bundle-diff comparison profile name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff-profile-diff",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-comparison-profile-diff"},
		Short:   "Compare two resolved assertion-preset explain-bundle diff-profile bundle-diff comparison profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffToName)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff-profile bundle-diff comparison profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff-profile bundle-diff comparison profile name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffProfileDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile-explain"},
		Short:   "Explain how one resolved assertion-preset explain-bundle diff-profile bundle-diff profile field got its final value",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainField)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainName, "profile", "", "Assertion-preset explain-bundle diff-profile bundle-diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainField, "field", "", "Resolved assertion-preset explain-bundle diff-profile bundle-diff profile field to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile-explain-diff"},
		Short:   "Compare the stage trace for one resolved assertion-preset explain-bundle diff-profile bundle-diff profile field",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffToName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffField)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffField, "field", "", "Resolved assertion-preset explain-bundle diff-profile bundle-diff profile field to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile-explain-bundle"},
		Short:   "Explain multiple resolved assertion-preset explain-bundle diff-profile bundle-diff profile fields in one inspection call",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if len(fields) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --field or --bundle is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleName, "profile", "", "Assertion-preset explain-bundle diff-profile bundle-diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleBundles, "bundle", nil, "Named assertion-preset explain-bundle diff-profile bundle-diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleFields, "field", nil, "Resolved assertion-preset explain-bundle diff-profile bundle-diff profile field to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle-diff",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-profile-explain-bundle-diff"},
		Short:   "Compare multiple resolved assertion-preset explain-bundle diff-profile bundle-diff profile fields in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffToName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			diffProfiles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles))
			for _, diffProfile := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles {
				diffProfile = strings.TrimSpace(diffProfile)
				if diffProfile != "" {
					diffProfiles = append(diffProfiles, diffProfile)
				}
			}
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if len(fields) == 0 && len(bundles) == 0 && len(diffProfiles) == 0 {
				return fmt.Errorf("at least one --field, --bundle, or --diff-profile is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			for _, diffProfile := range diffProfiles {
				values.Add("diff_profile", diffProfile)
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff-profile bundle-diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles, "diff-profile", nil, "Named assertion-preset explain-bundle diff-profile bundle-diff profile explain-bundle diff profile to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles, "bundle", nil, "Named assertion-preset explain-bundle diff-profile bundle-diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffFields, "field", nil, "Resolved assertion-preset explain-bundle diff-profile bundle-diff profile field to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd)
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain",
		Short: "Explain how one resolved assertion-preset explain-bundle diff profile field got its final value",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainField)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainName, "profile", "", "Assertion-preset explain-bundle diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainField, "field", "", "Resolved assertion-preset explain-bundle diff profile field to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle",
		Short: "Explain multiple resolved assertion-preset explain-bundle diff profile fields in one inspection call",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if len(fields) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --field or --bundle is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleName, "profile", "", "Assertion-preset explain-bundle diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleBundles, "bundle", nil, "Named assertion-preset explain diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleFields, "field", nil, "Resolved assertion-preset explain-bundle diff profile field to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff",
		Short: "Compare multiple resolved assertion-preset explain-bundle diff profile fields in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffToName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			diffProfiles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles))
			for _, diffProfile := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles {
				diffProfile = strings.TrimSpace(diffProfile)
				if diffProfile != "" {
					diffProfiles = append(diffProfiles, diffProfile)
				}
			}
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if len(fields) == 0 && len(bundles) == 0 && len(diffProfiles) == 0 {
				return fmt.Errorf("at least one --field, --bundle, or --diff-profile is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			for _, diffProfile := range diffProfiles {
				values.Add("diff_profile", diffProfile)
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffDiffProfiles, "diff-profile", nil, "Named assertion-preset explain-bundle diff profile explain-bundle diff profile to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffBundles, "bundle", nil, "Named assertion-preset explain-bundle diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffFields, "field", nil, "Resolved assertion-preset explain-bundle diff profile field to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainBundleDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-diff",
		Short: "Compare the stage trace for one resolved assertion-preset explain-bundle diff profile field",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffToName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffField)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffFromName, "from-profile", "", "First assertion-preset explain-bundle diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffToName, "to-profile", "", "Second assertion-preset explain-bundle diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffField, "field", "", "Resolved assertion-preset explain-bundle diff profile field to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfileExplainDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain",
		Short: "Explain how one resolved assertion-preset explain diff profile field got its final value",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainField)
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainName, "profile", "", "Assertion-preset explain diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainField, "field", "", "Resolved assertion-preset explain diff profile field to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle",
		Short: "Explain multiple resolved assertion-preset explain diff profile fields in one inspection call",
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			if profile == "" {
				return fmt.Errorf("--profile is required")
			}
			if len(fields) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --field or --bundle is required")
			}
			values := url.Values{}
			values.Set("profile", profile)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleName, "profile", "", "Assertion-preset explain diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleBundles, "bundle", nil, "Named assertion-preset explain diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleFields, "field", nil, "Resolved assertion-preset explain diff profile field to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff",
		Short: "Compare a multi-field explain bundle across two assertion-preset explain diff profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffToName)
			diffProfiles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfiles))
			for _, diffProfile := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfiles {
				diffProfile = strings.TrimSpace(diffProfile)
				if diffProfile != "" {
					diffProfiles = append(diffProfiles, diffProfile)
				}
			}
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFields))
			for _, field := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if len(fields) == 0 && len(bundles) == 0 && len(diffProfiles) == 0 {
				return fmt.Errorf("at least one --field, --bundle, or --diff-profile is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			for _, diffProfile := range diffProfiles {
				values.Add("diff_profile", diffProfile)
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFromName, "from-profile", "", "First assertion-preset explain diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffToName, "to-profile", "", "Second assertion-preset explain diff profile name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffProfiles, "diff-profile", nil, "Named assertion-preset explain diff profile explain-bundle diff profile to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffBundles, "bundle", nil, "Named assertion-preset explain diff profile explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffFields, "field", nil, "Resolved assertion-preset explain diff profile field to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainBundleDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-diff",
		Short: "Compare the stage trace for one resolved assertion-preset explain diff profile field",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffFromName)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffToName)
			field := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffField)
			if fromProfile == "" || toProfile == "" {
				return fmt.Errorf("--from-profile and --to-profile are required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			values.Set("from_profile", fromProfile)
			values.Set("to_profile", toProfile)
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffFromName, "from-profile", "", "First assertion-preset explain diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffToName, "to-profile", "", "Second assertion-preset explain diff profile name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffField, "field", "", "Resolved assertion-preset explain diff profile field to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionDiffProfileExplainDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset-diff",
		Short: "Compare two resolved limiter digest group-preset explain assertion preset chains",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffFromName, "from-preset", "", "First assertion preset name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetDiffToName, "to-preset", "", "Second assertion preset name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset-explain",
		Short: "Explain one resolved limiter digest group-preset explain assertion preset section",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainKind)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainKind, "kind", "", "Preset section to explain: expected_value, rules, or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-bundle",
		Short: "Explain multiple resolved sections of one limiter digest group-preset explain assertion preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleKinds))
			for _, kind := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if len(kinds) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --kind or --bundle is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleKinds, "kind", nil, "Preset sections to explain; repeat as needed with expected_value, rules, or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-bundle-diff",
		Short: "Compare multiple resolved sections across two limiter digest group-preset explain assertion presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffKinds))
			for _, kind := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if len(kinds) == 0 && len(bundles) == 0 && len(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffProfiles) == 0 {
				return fmt.Errorf("at least one --kind, --bundle, or --diff-profile is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			for _, profile := range gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					values.Add("diff_profile", profile)
				}
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffFromName, "from-preset", "", "First assertion preset name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffToName, "to-preset", "", "Second assertion preset name to compare")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffProfiles, "diff-profile", nil, "Named assertion preset explain diff profile to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffKinds, "kind", nil, "Preset sections to compare; repeat as needed with expected_value, rules, or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainBundleDiffCmd)

	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-diff",
		Short: "Compare one resolved limiter digest group-preset explain assertion preset section stage by stage",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffToName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffKind)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-preset/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffFromName, "from-preset", "", "First assertion preset name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffToName, "to-preset", "", "Second assertion preset name to explain")
	limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffKind, "kind", "", "Preset section to compare: expected_value, rules, or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainAssertionPresetExplainDiffCmd)

	limitClassDigestAssertionGroupPresetExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain",
		Short: "Explain the resolved groups for one limiter digest assertion group preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainName, "preset", "", "Assertion group preset name to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainCmd)

	limitClassDigestAssertionGroupPresetExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-bundle",
		Short: "Explain multiple limiter digest assertion group presets in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			presets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					presets = append(presets, preset)
				}
			}
			if len(bundles) == 0 && len(presets) == 0 {
				return fmt.Errorf("at least one --bundle or --preset is required")
			}
			values := url.Values{}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, preset := range presets {
				values.Add("preset", preset)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles, "bundle", nil, "Named assertion group preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets, "preset", nil, "Assertion group preset name to include; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-bundle-diff",
		Short: "Compare multiple limiter digest assertion group preset bundles in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromBundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					fromBundles = append(fromBundles, bundle)
				}
			}
			fromPresets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					fromPresets = append(fromPresets, preset)
				}
			}
			toBundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					toBundles = append(toBundles, bundle)
				}
			}
			toPresets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					toPresets = append(toPresets, preset)
				}
			}
			if len(fromBundles) == 0 && len(fromPresets) == 0 && len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffProfiles) == 0 {
				return fmt.Errorf("at least one --from-bundle or --from-preset is required")
			}
			if len(toBundles) == 0 && len(toPresets) == 0 && len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffProfiles) == 0 {
				return fmt.Errorf("at least one --to-bundle or --to-preset is required")
			}
			values := url.Values{}
			for _, profile := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					values.Add("diff_profile", profile)
				}
			}
			for _, bundle := range fromBundles {
				values.Add("from_bundle", bundle)
			}
			for _, preset := range fromPresets {
				values.Add("from_preset", preset)
			}
			for _, bundle := range toBundles {
				values.Add("to_bundle", bundle)
			}
			for _, preset := range toPresets {
				values.Add("to_preset", preset)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles, "from-bundle", nil, "Named assertion group preset explain bundle for the first side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets, "from-preset", nil, "Assertion group preset name for the first side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles, "to-bundle", nil, "Named assertion group preset explain bundle for the second side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets, "to-preset", nil, "Assertion group preset name for the second side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffProfiles, "diff-profile", nil, "Named assertion group preset explain diff profile to apply; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainBundleDiffCmd)

	limitClassDigestAssertionGroupPresetExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-diff",
		Short: "Compare the stage-by-stage resolved groups for two limiter digest assertion group presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainDiffFromName, "from-preset", "", "First assertion group preset name to explain")
	limitClassDigestAssertionGroupPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainDiffToName, "to-preset", "", "Second assertion group preset name to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainDiffCmd)

	limitClassDigestAssertionPresetExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain",
		Short: "Explain the resolved rules or groups for one limiter digest assertion preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainKind)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainKind, "kind", "", "Assertion preset section to explain: rules or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainCmd)

	limitClassDigestAssertionPresetExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-bundle",
		Short: "Explain multiple resolved sections of one limiter digest assertion preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionPresetExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleKinds))
			for _, kind := range gatewayLimitClassDigestAssertionPresetExplainBundleKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			if len(kinds) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --kind or --bundle is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleKinds, "kind", nil, "Assertion preset section to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainBundleCmd)

	limitClassDigestAssertionPresetExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-bundle-diff",
		Short: "Compare multiple resolved sections across two limiter digest assertion presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleDiffToName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds))
			for _, kind := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			if len(kinds) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --kind or --bundle is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			for _, profile := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					values.Add("diff_profile", profile)
				}
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffFromName, "from-preset", "", "First assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffToName, "to-preset", "", "Second assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffProfiles, "diff-profile", nil, "Named assertion preset explain diff profile to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds, "kind", nil, "Assertion preset section to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainBundleDiffCmd)

	limitClassDigestAssertionPresetExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-diff",
		Short: "Compare the stage-by-stage resolved rules or groups for two limiter digest assertion presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffToName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffKind)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffFromName, "from-preset", "", "First assertion preset name to explain")
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffToName, "to-preset", "", "Second assertion preset name to explain")
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffKind, "kind", "", "Assertion preset section to compare: rules or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainDiffCmd)

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-hits",
		Short: "Get route rate/concurrency limiter hit counters by type and route",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/limit-hits"
			if strings.TrimSpace(gatewayLimitHitsWindow) != "" {
				path += "?window=" + url.QueryEscape(strings.TrimSpace(gatewayLimitHitsWindow))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-hits").Flags().StringVar(&gatewayLimitHitsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-buckets",
		Short: "Show recent limiter pressure grouped by anonymized bucket",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitBucketsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitBucketsWindow))
			}
			if gatewayLimitBucketsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitBucketsMinCount))
			}
			path := "/api/v1/gateway/limit-buckets"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-buckets").Flags().StringVar(&gatewayLimitBucketsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-buckets").Flags().IntVar(&gatewayLimitBucketsMinCount, "min-count", 1, "Minimum limiter hits in the window before a bucket appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-classes",
		Short: "Show recent limiter pressure grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassesWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassesWindow))
			}
			if gatewayLimitClassesMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassesMinCount))
			}
			path := "/api/v1/gateway/limit-classes"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-classes").Flags().StringVar(&gatewayLimitClassesWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-classes").Flags().IntVar(&gatewayLimitClassesMinCount, "min-count", 1, "Minimum limiter hits in the window before a class appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-alerts",
		Short: "Detect recent limiter saturation spikes grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassAlertsWindow))
			}
			if gatewayLimitClassAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-class-alerts"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-class-alerts").Flags().StringVar(&gatewayLimitClassAlertsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-class-alerts").Flags().IntVar(&gatewayLimitClassAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a class alert appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-snoozes",
		Short: "Show currently snoozed limiter class incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			if strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin) != "" {
				values.Set("expiring_within", strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin))
			}
			path := "/api/v1/gateway/limit-class-snoozes"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only show snoozes for the named bucket class")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only show snoozes for the service name")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only show snoozes for the matched route path")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only show snoozes for the limiter type")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only show snoozes for the limiter key type")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassSnoozesExpiringWithin, "expiring-within", "", "Only show snoozes expiring within a duration such as 15m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-class-snoozes",
		Short: "Emit notifications for limiter class snoozes that are nearing expiry",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			if strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin) != "" {
				values.Set("expiring_within", strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin))
			}
			path := "/api/v1/gateway/limit-class-snoozes/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only notify for snoozes in the named bucket class")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only notify for snoozes in the service name")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only notify for snoozes in the matched route path")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only notify for snoozes in the limiter type")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only notify for snoozes in the limiter key type")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassSnoozesExpiringWithin, "expiring-within", "15m", "Only notify for snoozes expiring within a duration such as 15m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-incidents",
		Short: "Show currently open limiter incidents grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsSeverity) != "" {
				values.Set("severity", strings.TrimSpace(gatewayLimitClassIncidentsSeverity))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			path := "/api/v1/gateway/limit-class-incidents"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsSeverity, "severity", "", "Only show incidents at the exact severity: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only show incidents for the named bucket class")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only show incidents for the service name")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only show incidents for the matched route path")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only show incidents for the limiter type")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only show incidents for the limiter key type")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "acknowledge-limit-class-incident",
		Short: "Acknowledge an open limiter class incident",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayLimitClassIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayLimitClassIncidentReviewer),
			}
			if strings.TrimSpace(gatewayLimitClassIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayLimitClassIncidentNote)
			}
			path := "/api/v1/gateway/limit-class-incidents/" + url.PathEscape(strings.TrimSpace(gatewayLimitClassIncidentID)) + "/acknowledge"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentID, "incident-id", "", "Limit class incident ID to acknowledge")
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentReviewer, "reviewer", "", "Reviewer acknowledging the incident")
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentNote, "note", "", "Optional acknowledgement note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "snooze-limit-class-incident",
		Short: "Snooze an open limiter class incident for a bounded duration",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayLimitClassIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentSnoozeDuration) == "" {
				return fmt.Errorf("--duration is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayLimitClassIncidentReviewer),
				"duration": strings.TrimSpace(gatewayLimitClassIncidentSnoozeDuration),
			}
			if strings.TrimSpace(gatewayLimitClassIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayLimitClassIncidentNote)
			}
			path := "/api/v1/gateway/limit-class-incidents/" + url.PathEscape(strings.TrimSpace(gatewayLimitClassIncidentID)) + "/snooze"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentID, "incident-id", "", "Limit class incident ID to snooze")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentReviewer, "reviewer", "", "Reviewer snoozing the incident")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentSnoozeDuration, "duration", "", "How long to snooze the incident, such as 15m or 1h")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentNote, "note", "", "Optional snooze note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-class-alerts",
		Short: "Emit gateway limiter class alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassAlertsWindow))
			}
			if gatewayLimitClassAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-class-alerts/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-alerts",
		Short: "Detect recent limiter saturation spikes by route and limiter type",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitAlertsWindow))
			}
			if gatewayLimitAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-alerts"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-alerts").Flags().StringVar(&gatewayLimitAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-alerts").Flags().IntVar(&gatewayLimitAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a route/type becomes an alert")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-alerts",
		Short: "Emit gateway limiter alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitAlertsWindow))
			}
			if gatewayLimitAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-alerts/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-limit-alerts").Flags().StringVar(&gatewayLimitAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "notify-limit-alerts").Flags().IntVar(&gatewayLimitAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a route/type becomes an alert")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-hits",
		Short: "Get gateway policy-hit counters by reason and route",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyHitsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayPolicyHitsWindow))
			}
			if strings.TrimSpace(gatewayPolicyHitsMode) != "" {
				values.Set("mode", strings.TrimSpace(gatewayPolicyHitsMode))
			}
			if strings.TrimSpace(gatewayPolicyHitsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayPolicyHitsServiceName))
			}
			if strings.TrimSpace(gatewayPolicyHitsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayPolicyHitsRoutePath))
			}
			if strings.TrimSpace(gatewayPolicyHitsReason) != "" {
				values.Set("reason", strings.TrimSpace(gatewayPolicyHitsReason))
			}
			if gatewayPolicyHitsMinCount > 1 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyHitsMinCount))
			}
			path := "/api/v1/gateway/policy-hits"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsMode, "mode", "all", "Policy hit mode to summarize: all, enforced, or audit")
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsServiceName, "service-name", "", "Filter policy hits by service name")
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsRoutePath, "route-path", "", "Filter policy hits by route path")
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsReason, "reason", "", "Filter policy hits by reason")
	adminSubcommand(gatewayCmd, "policy-hits").Flags().IntVar(&gatewayPolicyHitsMinCount, "min-count", 1, "Minimum count before a reason or route is included in the summary")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-alerts",
		Short: "Detect recent policy-hit spikes by route and reason",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayPolicyAlertsWindow))
			}
			if gatewayPolicyAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyAlertsMinCount))
			}
			if gatewayPolicyAlertsIncludeAudit {
				values.Set("include_audit", "true")
			}
			path := "/api/v1/gateway/policy-alerts"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-alerts").Flags().StringVar(&gatewayPolicyAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "policy-alerts").Flags().IntVar(&gatewayPolicyAlertsMinCount, "min-count", 3, "Minimum hits in the window before a route/reason becomes an alert")
	adminSubcommand(gatewayCmd, "policy-alerts").Flags().BoolVar(&gatewayPolicyAlertsIncludeAudit, "include-audit", false, "Include audit-mode policy hits in alert evaluation")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incidents",
		Short: "Show currently open policy-hit incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyIncidentsSeverity) != "" {
				values.Set("severity", strings.TrimSpace(gatewayPolicyIncidentsSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayPolicyIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayPolicyIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsReason) != "" {
				values.Set("reason", strings.TrimSpace(gatewayPolicyIncidentsReason))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAudit) != "" {
				values.Set("audit", strings.TrimSpace(gatewayPolicyIncidentsAudit))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAssignedTo) != "" {
				values.Set("assigned_to", strings.TrimSpace(gatewayPolicyIncidentsAssignedTo))
			}
			if gatewayPolicyIncidentsUnassigned {
				values.Set("unassigned", "true")
			}
			if gatewayPolicyIncidentsAttentionOnly {
				values.Set("attention_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAttentionAfter) != "" {
				values.Set("attention_after", strings.TrimSpace(gatewayPolicyIncidentsAttentionAfter))
			}
			if gatewayPolicyIncidentsOnlyOnChange {
				values.Set("only_on_change", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentsMinInterval) != "" {
				values.Set("min_interval", strings.TrimSpace(gatewayPolicyIncidentsMinInterval))
			}
			if gatewayPolicyIncidentsMaxIncidents > 0 {
				values.Set("max_incidents", fmt.Sprintf("%d", gatewayPolicyIncidentsMaxIncidents))
			}
			if gatewayPolicyIncidentsForce {
				values.Set("force", "true")
			}
			if gatewayPolicyIncidentsRefresh {
				if dryRun {
					values.Set("dry_run", "true")
				}
				if strings.TrimSpace(gatewayPolicyIncidentsWindow) != "" {
					values.Set("window", strings.TrimSpace(gatewayPolicyIncidentsWindow))
				}
				if gatewayPolicyIncidentsMinCount > 0 {
					values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyIncidentsMinCount))
				}
				if gatewayPolicyIncidentsIncludeAudit {
					values.Set("include_audit", "true")
				}
				if strings.TrimSpace(gatewayPolicyIncidentsMinSeverity) != "" {
					values.Set("min_severity", strings.TrimSpace(gatewayPolicyIncidentsMinSeverity))
				}
				if gatewayPolicyIncidentsEmitEvents {
					values.Set("emit_events", "true")
				}
			}
			path := "/api/v1/gateway/policy-incidents"
			method := "GET"
			if gatewayPolicyIncidentsRefresh {
				path = "/api/v1/gateway/policy-incidents/refresh"
				method = "POST"
			}
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do(method, path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsSeverity, "severity", "", "Only show incidents at the exact severity: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsServiceName, "service", "", "Only show incidents for the service name")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsRoutePath, "route", "", "Only show incidents for the matched route path")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsReason, "reason", "", "Only show incidents for the policy reason")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsAudit, "audit", "", "Filter audit-mode incidents with true or false")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsAssignedTo, "assigned-to", "", "Only show incidents assigned to this owner or team")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().BoolVar(&gatewayPolicyIncidentsUnassigned, "unassigned", false, "Only show unassigned incidents")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().BoolVar(&gatewayPolicyIncidentsAttentionOnly, "attention-only", false, "Only show incidents that need operator attention")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsAttentionAfter, "attention-after", "15m", "Age threshold for stale unassigned or unacknowledged incidents")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().BoolVar(&gatewayPolicyIncidentsRefresh, "refresh", false, "Refresh incident state from current policy alerts before listing")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsWindow, "window", "5m", "Refresh window to evaluate when --refresh is set")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().IntVar(&gatewayPolicyIncidentsMinCount, "min-count", 3, "Minimum hits before refresh opens or keeps a policy incident")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().BoolVar(&gatewayPolicyIncidentsIncludeAudit, "include-audit", false, "Include audit-mode policy hits during refresh evaluation")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().StringVar(&gatewayPolicyIncidentsMinSeverity, "min-severity", "", "Minimum severity to refresh into incidents: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "policy-incidents").Flags().BoolVar(&gatewayPolicyIncidentsEmitEvents, "emit-events", false, "Emit lifecycle events for opened, changed, or resolved incidents during refresh")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-policy-incident-attention",
		Short: "Emit attention notifications for stale or critical policy incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyIncidentsSeverity) != "" {
				values.Set("severity", strings.TrimSpace(gatewayPolicyIncidentsSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayPolicyIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayPolicyIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsReason) != "" {
				values.Set("reason", strings.TrimSpace(gatewayPolicyIncidentsReason))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAudit) != "" {
				values.Set("audit", strings.TrimSpace(gatewayPolicyIncidentsAudit))
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAssignedTo) != "" {
				values.Set("assigned_to", strings.TrimSpace(gatewayPolicyIncidentsAssignedTo))
			}
			if gatewayPolicyIncidentsUnassigned {
				values.Set("unassigned", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentsAttentionAfter) != "" {
				values.Set("attention_after", strings.TrimSpace(gatewayPolicyIncidentsAttentionAfter))
			}
			if gatewayPolicyIncidentsOnlyOnChange {
				values.Set("only_on_change", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentsMinInterval) != "" {
				values.Set("min_interval", strings.TrimSpace(gatewayPolicyIncidentsMinInterval))
			}
			if gatewayPolicyIncidentsMaxIncidents > 0 {
				values.Set("max_incidents", fmt.Sprintf("%d", gatewayPolicyIncidentsMaxIncidents))
			}
			if gatewayPolicyIncidentsForce {
				values.Set("force", "true")
			}
			if dryRun {
				values.Set("dry_run", "true")
			}
			if gatewayPolicyIncidentsRefresh {
				values.Set("refresh", "true")
				if strings.TrimSpace(gatewayPolicyIncidentsWindow) != "" {
					values.Set("window", strings.TrimSpace(gatewayPolicyIncidentsWindow))
				}
				if gatewayPolicyIncidentsMinCount > 0 {
					values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyIncidentsMinCount))
				}
				if gatewayPolicyIncidentsIncludeAudit {
					values.Set("include_audit", "true")
				}
				if strings.TrimSpace(gatewayPolicyIncidentsMinSeverity) != "" {
					values.Set("min_severity", strings.TrimSpace(gatewayPolicyIncidentsMinSeverity))
				}
				if gatewayPolicyIncidentsEmitEvents {
					values.Set("emit_events", "true")
				}
			}
			path := "/api/v1/gateway/policy-incidents/attention/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsSeverity, "severity", "", "Only notify incidents at the exact severity: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsServiceName, "service", "", "Only notify incidents for the service name")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsRoutePath, "route", "", "Only notify incidents for the matched route path")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsReason, "reason", "", "Only notify incidents for the policy reason")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsAudit, "audit", "", "Filter audit-mode incidents with true or false")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsAssignedTo, "assigned-to", "", "Only notify incidents assigned to this owner or team")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsUnassigned, "unassigned", false, "Only notify unassigned incidents")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsAttentionAfter, "attention-after", "15m", "Age threshold for stale unassigned or unacknowledged incidents")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsOnlyOnChange, "only-on-change", false, "Suppress attention notifications when the attention set has not changed")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsMinInterval, "min-interval", "", "Minimum interval between attention notification sends for the same filtered queue")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().IntVar(&gatewayPolicyIncidentsMaxIncidents, "max-incidents", 0, "Maximum detailed incident events to emit; zero means no cap")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsForce, "force", false, "Bypass only-on-change and min-interval suppression for this send")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsRefresh, "refresh", false, "Refresh incident state from current policy alerts before notifying")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsWindow, "window", "5m", "Refresh window to evaluate when --refresh is set")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().IntVar(&gatewayPolicyIncidentsMinCount, "min-count", 3, "Minimum hits before refresh opens or keeps a policy incident")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsIncludeAudit, "include-audit", false, "Include audit-mode policy hits during refresh evaluation")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().StringVar(&gatewayPolicyIncidentsMinSeverity, "min-severity", "", "Minimum severity to refresh into incidents: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "notify-policy-incident-attention").Flags().BoolVar(&gatewayPolicyIncidentsEmitEvents, "emit-events", false, "Emit lifecycle events for opened, changed, or resolved incidents during refresh")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history",
		Short: "Show durable history for policy-hit incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := gatewayPolicyIncidentHistoryQueryValues(false)
			path := "/api/v1/gateway/policy-incidents/history"
			if strings.TrimSpace(gatewayPolicyIncidentID) != "" {
				path = "/api/v1/gateway/policy-incidents/" + url.PathEscape(strings.TrimSpace(gatewayPolicyIncidentID)) + "/history"
			}
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	addGatewayPolicyIncidentHistoryQueryFlags(adminSubcommand(gatewayCmd, "policy-incident-history"), "Maximum number of most recent history events to return")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history-summary",
		Short: "Summarize durable history for policy-hit incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := gatewayPolicyIncidentHistoryQueryValues(true)
			path := "/api/v1/gateway/policy-incidents/history/summary"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	addGatewayPolicyIncidentHistoryQueryFlags(adminSubcommand(gatewayCmd, "policy-incident-history-summary"), "Maximum number of recent incident summaries to return")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history-checkpoint-alert-policies",
		Short: "List configured checkpoint alert policies for policy incident history consumers",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/alert-policies"
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam) != "" {
				path = appendQueryParam(path, "escalation_team", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier) != "" {
				path = appendQueryParam(path, "service_tier", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy) != "" {
				path = appendQueryParam(path, "alert_policy", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity) != "" {
				path = appendQueryParam(path, "min_alert_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason) != "" {
				path = appendQueryParam(path, "alert_policy_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason))
			}
			if gatewayPolicyIncidentHistoryCheckpointActionableOnly {
				path = appendQueryParam(path, "actionable_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly {
				path = appendQueryParam(path, "missing_actionability_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly {
				path = appendQueryParam(path, "missing_runbook_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly {
				path = appendQueryParam(path, "missing_business_impact_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly {
				path = appendQueryParam(path, "missing_remediation_hint_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint {
				path = appendQueryParam(path, "lint", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile) != "" {
				path = appendQueryParam(path, "lint_profile", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity) != "" {
				path = appendQueryParam(path, "lint_min_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity))
			}
			if gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit > 0 {
				path = appendQueryParam(path, "lint_limit", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit))
			}
			for _, field := range gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields {
				if strings.TrimSpace(field) != "" {
					path = appendQueryParam(path, "lint_field", strings.TrimSpace(field))
				}
			}
			for _, reason := range gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons {
				if strings.TrimSpace(reason) != "" {
					path = appendQueryParam(path, "lint_reason", strings.TrimSpace(reason))
				}
			}
			if gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint {
				path = appendQueryParam(path, "fail_on_lint", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity) != "" {
				path = appendQueryParam(path, "fail_on_lint_min_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Only show checkpoint alert policies scoped to this owner")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Only show checkpoint alert policies scoped to this purpose")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointEscalationTeam, "escalation-team", "", "Only show checkpoint alert policies for this escalation team")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointServiceTier, "service-tier", "", "Only show checkpoint alert policies for this service tier")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicy, "alert-policy", "", "Only show this configured checkpoint alert policy name")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity, "min-alert-severity", "", "Only show checkpoint alert policies at or above info, warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason, "alert-policy-reason", "", "Only show checkpoint alert policies with this configured match reason, such as min_pending or heartbeat_after")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointActionableOnly, "actionable-only", false, "Only show checkpoint alert policies with runbook, business impact, and remediation hint metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingActionabilityOnly, "missing-actionability-only", false, "Only show checkpoint alert policies missing runbook, business impact, or remediation hint metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingRunbookOnly, "missing-runbook-only", false, "Only show checkpoint alert policies missing runbook metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingBusinessImpactOnly, "missing-business-impact-only", false, "Only show checkpoint alert policies missing business impact metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingRemediationHintOnly, "missing-remediation-hint-only", false, "Only show checkpoint alert policies missing remediation hint metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLint, "lint", false, "Include checkpoint alert policy catalog lint findings")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintProfile, "lint-profile", "", "Checkpoint alert policy lint profile: all, ownership, routing, actionability, or trigger")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintMinSeverity, "lint-min-severity", "", "Only include checkpoint alert policy lint findings at or above warning or error")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintLimit, "lint-limit", 0, "Maximum checkpoint alert policy lint findings to return; zero returns all findings")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringSliceVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintFields, "lint-field", nil, "Only include checkpoint alert policy lint findings for this field; repeat or comma-separate values")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringSliceVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyLintReasons, "lint-reason", nil, "Only include checkpoint alert policy lint findings for this reason; repeat or comma-separate values")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLint, "fail-on-lint", false, "Return a failed response when checkpoint alert policy catalog lint findings exist")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-alert-policies").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyFailOnLintMinSeverity, "fail-on-lint-min-severity", "", "Only fail checkpoint alert policy lint at or above warning or error")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-policy-incident-history-checkpoints",
		Short: "Emit attention notifications for lagging policy incident history checkpoints",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/notify"
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) != "" {
				path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam) != "" {
				path = appendQueryParam(path, "escalation_team", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier) != "" {
				path = appendQueryParam(path, "service_tier", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner) != "" {
				path = appendQueryParam(path, "lease_owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus) != "" {
				path = appendQueryParam(path, "status", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus))
			}
			if gatewayPolicyIncidentHistoryCheckpointPendingOnly {
				path = appendQueryParam(path, "pending_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointLeasedOnly {
				path = appendQueryParam(path, "leased_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly {
				path = appendQueryParam(path, "active_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly {
				path = appendQueryParam(path, "missing_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly {
				path = appendQueryParam(path, "expired_lease_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
				path = appendQueryParam(path, "lease_renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
			}
			if gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly {
				path = appendQueryParam(path, "lease_renewal_recommended_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity) != "" {
				path = appendQueryParam(path, "min_alert_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy) != "" {
				path = appendQueryParam(path, "alert_policy", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason) != "" {
				path = appendQueryParam(path, "alert_policy_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason) != "" {
				path = appendQueryParam(path, "attention_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason))
			}
			if gatewayPolicyIncidentHistoryCheckpointMinPending > 0 {
				path = appendQueryParam(path, "min_pending", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointMinPending))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter) != "" {
				path = appendQueryParam(path, "lag_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter) != "" {
				path = appendQueryParam(path, "heartbeat_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter))
			}
			if gatewayPolicyIncidentHistoryCheckpointTop > 0 {
				path = appendQueryParam(path, "top", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointTop))
			}
			if gatewayPolicyIncidentHistoryCheckpointOnlyOnChange {
				path = appendQueryParam(path, "only_on_change", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinInterval) != "" {
				path = appendQueryParam(path, "min_interval", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinInterval))
			}
			if gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints > 0 {
				path = appendQueryParam(path, "max_checkpoints", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints))
			}
			if gatewayPolicyIncidentHistoryCheckpointForce {
				path = appendQueryParam(path, "force", "true")
			}
			if dryRun {
				path = appendQueryParam(path, "dry_run", "true")
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Optional checkpoint consumer to notify")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Only notify checkpoints owned by this team or owner")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Only notify checkpoints for this purpose or workload")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointEscalationTeam, "escalation-team", "", "Only notify checkpoints whose configured alert policy targets this escalation team")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointServiceTier, "service-tier", "", "Only notify checkpoints whose configured alert policy targets this service tier")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseOwner, "lease-owner", "", "Only notify checkpoints leased by this worker or lease owner")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointStatus, "status", "", "Only notify checkpoints with status: caught_up, pending, stale, or cursor_missing")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointPendingOnly, "pending-only", false, "Only notify checkpoints with pending history events")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeasedOnly, "leased-only", false, "Only notify checkpoints that currently have lease metadata")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly, "active-lease-only", false, "Only notify checkpoints with an active lease")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly, "missing-lease-only", false, "Only notify checkpoints without active or expired lease metadata")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly, "expired-lease-only", false, "Only notify checkpoints with an expired lease")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "lease-renew-within", "", "Mark active checkpoint leases expiring within this duration as needing renewal, such as 2m")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly, "lease-renewal-recommended-only", false, "Only notify checkpoints whose active lease should be renewed within --lease-renew-within")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity, "min-alert-severity", "", "Only notify checkpoints with configured alert severity at or above info, warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicy, "alert-policy", "", "Only notify checkpoints matching this configured checkpoint alert policy name")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason, "alert-policy-reason", "", "Only notify checkpoints whose configured alert policy matched for this reason, such as min_pending or heartbeat_after")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAttentionReason, "attention-reason", "", "Only notify checkpoints with this attention reason, such as heartbeat_stale or lease_expired")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointMinPending, "min-pending", 0, "Only notify checkpoints with at least this many pending events")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLagAfter, "lag-after", "", "Classify pending checkpoints older than this duration as stale, such as 15m")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter, "heartbeat-after", "", "Notify checkpoints whose last heartbeat is older than this duration, such as 15m")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointTop, "top", 5, "Maximum top offender rows per digest section")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointOnlyOnChange, "only-on-change", false, "Suppress notifications when the checkpoint attention set has not changed")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointMinInterval, "min-interval", "", "Minimum interval between checkpoint attention notification sends for the same filtered queue")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointMaxCheckpoints, "max-checkpoints", 0, "Maximum detailed checkpoint events to emit; zero means no cap")
	adminSubcommand(gatewayCmd, "notify-policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointForce, "force", false, "Bypass only-on-change and min-interval suppression for this send")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "heartbeat-policy-incident-history-checkpoint",
		Short: "Refresh ownership metadata for a durable policy incident history checkpoint",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) == "" {
				return fmt.Errorf("--checkpoint is required")
			}
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/heartbeat"
			path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if gatewayPolicyIncidentHistoryRequireCheckpointLease {
				path = appendQueryParam(path, "require_checkpoint_lease", "true")
			}
			if gatewayPolicyIncidentHistoryRenewCheckpointLease {
				path = appendQueryParam(path, "renew_checkpoint_lease", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
				path = appendQueryParam(path, "lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL) != "" {
				path = appendQueryParam(path, "renew_lease_ttl", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
				path = appendQueryParam(path, "renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Checkpoint consumer to mark alive")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Optional checkpoint owner or team")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Optional checkpoint purpose or workload")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().BoolVar(&gatewayPolicyIncidentHistoryRequireCheckpointLease, "require-checkpoint-lease", false, "Require an active matching checkpoint lease before heartbeating")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().BoolVar(&gatewayPolicyIncidentHistoryRenewCheckpointLease, "renew-checkpoint-lease", false, "Renew the matching active checkpoint lease while heartbeating")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Lease token required to renew a checkpoint lease while heartbeating")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewTTL, "renew-lease-ttl", "", "Lease duration to apply when --renew-checkpoint-lease is set, such as 10m")
	adminSubcommand(gatewayCmd, "heartbeat-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "renew-within", "", "Recommend checkpoint lease renewal when the active matching lease expires within this duration, such as 1m")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history-checkpoint-lease",
		Short: "Check a durable policy incident history checkpoint lease",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) == "" {
				return fmt.Errorf("--checkpoint is required")
			}
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/lease"
			path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
				path = appendQueryParam(path, "lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
				path = appendQueryParam(path, "renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-lease").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Checkpoint consumer whose lease should be checked")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-lease").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Lease token to validate before advancing the checkpoint")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoint-lease").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "renew-within", "", "Recommend renewal when the active matching lease expires within this duration, such as 1m")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "lease-policy-incident-history-checkpoint",
		Short: "Claim or renew a durable policy incident history checkpoint lease",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) == "" {
				return fmt.Errorf("--checkpoint is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner) == "" {
				return fmt.Errorf("--lease-owner is required")
			}
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/lease"
			path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			path = appendQueryParam(path, "lease_owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner))
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
				path = appendQueryParam(path, "lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseTTL) != "" {
				path = appendQueryParam(path, "lease_ttl", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseTTL))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if gatewayPolicyIncidentHistoryCheckpointForce {
				path = appendQueryParam(path, "force", "true")
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Checkpoint consumer to lease")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseOwner, "lease-owner", "", "Worker, replica, or agent claiming the checkpoint lease")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Existing lease token for renewal; omitted to generate a new token")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseTTL, "lease-ttl", "", "Lease duration, such as 5m; defaults to 5m and cannot exceed 24h")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Optional checkpoint owner or team metadata")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Optional checkpoint purpose or workload metadata")
	adminSubcommand(gatewayCmd, "lease-policy-incident-history-checkpoint").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointForce, "force", false, "Steal an active checkpoint lease from another worker")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "release-policy-incident-history-checkpoint-lease",
		Short: "Release a durable policy incident history checkpoint lease",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) == "" {
				return fmt.Errorf("--checkpoint is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) == "" && !gatewayPolicyIncidentHistoryCheckpointForce {
				return fmt.Errorf("--lease-token is required unless --force is set")
			}
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/lease"
			path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
				path = appendQueryParam(path, "lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
			}
			if gatewayPolicyIncidentHistoryCheckpointForce {
				path = appendQueryParam(path, "force", "true")
			}
			resp, err := apiClient.Do("DELETE", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "release-policy-incident-history-checkpoint-lease").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Checkpoint consumer whose lease should be released")
	adminSubcommand(gatewayCmd, "release-policy-incident-history-checkpoint-lease").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Lease token returned by the claim command")
	adminSubcommand(gatewayCmd, "release-policy-incident-history-checkpoint-lease").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointForce, "force", false, "Release the lease without a matching token")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history-checkpoints-summary",
		Short: "Summarize durable policy incident history checkpoint fleet health",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/policy-incidents/history/checkpoints/summary"
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) != "" {
				path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam) != "" {
				path = appendQueryParam(path, "escalation_team", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier) != "" {
				path = appendQueryParam(path, "service_tier", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner) != "" {
				path = appendQueryParam(path, "lease_owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus) != "" {
				path = appendQueryParam(path, "status", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus))
			}
			if gatewayPolicyIncidentHistoryCheckpointPendingOnly {
				path = appendQueryParam(path, "pending_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointAttentionOnly {
				path = appendQueryParam(path, "attention_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointLeasedOnly {
				path = appendQueryParam(path, "leased_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly {
				path = appendQueryParam(path, "active_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly {
				path = appendQueryParam(path, "missing_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly {
				path = appendQueryParam(path, "expired_lease_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
				path = appendQueryParam(path, "lease_renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
			}
			if gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly {
				path = appendQueryParam(path, "lease_renewal_recommended_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity) != "" {
				path = appendQueryParam(path, "min_alert_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy) != "" {
				path = appendQueryParam(path, "alert_policy", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason) != "" {
				path = appendQueryParam(path, "alert_policy_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason) != "" {
				path = appendQueryParam(path, "attention_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason))
			}
			if gatewayPolicyIncidentHistoryCheckpointMinPending > 0 {
				path = appendQueryParam(path, "min_pending", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointMinPending))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter) != "" {
				path = appendQueryParam(path, "lag_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter) != "" {
				path = appendQueryParam(path, "heartbeat_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter))
			}
			if gatewayPolicyIncidentHistoryCheckpointTop > 0 {
				path = appendQueryParam(path, "top", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointTop))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Optional checkpoint consumer to inspect")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Only summarize checkpoints owned by this team or owner")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Only summarize checkpoints for this purpose or workload")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointEscalationTeam, "escalation-team", "", "Only summarize checkpoints whose configured alert policy targets this escalation team")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointServiceTier, "service-tier", "", "Only summarize checkpoints whose configured alert policy targets this service tier")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseOwner, "lease-owner", "", "Only summarize checkpoints leased by this worker or lease owner")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointStatus, "status", "", "Only summarize checkpoints with status: caught_up, pending, stale, or cursor_missing")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointPendingOnly, "pending-only", false, "Only summarize checkpoints with pending history events")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointAttentionOnly, "attention-only", false, "Only summarize checkpoints that need attention")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeasedOnly, "leased-only", false, "Only summarize checkpoints that currently have lease metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly, "active-lease-only", false, "Only summarize checkpoints with an active lease")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly, "missing-lease-only", false, "Only summarize checkpoints without active or expired lease metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly, "expired-lease-only", false, "Only summarize checkpoints with an expired lease")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "lease-renew-within", "", "Mark active checkpoint leases expiring within this duration as needing renewal, such as 2m")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly, "lease-renewal-recommended-only", false, "Only summarize checkpoints whose active lease should be renewed within --lease-renew-within")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity, "min-alert-severity", "", "Only summarize checkpoints with configured alert severity at or above info, warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicy, "alert-policy", "", "Only summarize checkpoints matching this configured checkpoint alert policy name")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason, "alert-policy-reason", "", "Only summarize checkpoints whose configured alert policy matched for this reason, such as min_pending or heartbeat_after")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAttentionReason, "attention-reason", "", "Only summarize checkpoints with this attention reason, such as heartbeat_stale or lease_expired")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointMinPending, "min-pending", 0, "Only summarize checkpoints with at least this many pending events")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLagAfter, "lag-after", "", "Classify pending checkpoints older than this duration as stale, such as 15m")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter, "heartbeat-after", "", "Summarize checkpoints whose last heartbeat is older than this duration as needing attention")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints-summary").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointTop, "top", 5, "Maximum top offender rows per summary section")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-incident-history-checkpoints",
		Short: "List durable policy incident history checkpoints",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/policy-incidents/history/checkpoints"
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) != "" {
				path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner) != "" {
				path = appendQueryParam(path, "owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose) != "" {
				path = appendQueryParam(path, "purpose", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointPurpose))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam) != "" {
				path = appendQueryParam(path, "escalation_team", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointEscalationTeam))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier) != "" {
				path = appendQueryParam(path, "service_tier", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointServiceTier))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner) != "" {
				path = appendQueryParam(path, "lease_owner", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseOwner))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus) != "" {
				path = appendQueryParam(path, "status", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointStatus))
			}
			if gatewayPolicyIncidentHistoryCheckpointPendingOnly {
				path = appendQueryParam(path, "pending_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointAttentionOnly {
				path = appendQueryParam(path, "attention_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointLeasedOnly {
				path = appendQueryParam(path, "leased_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly {
				path = appendQueryParam(path, "active_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly {
				path = appendQueryParam(path, "missing_lease_only", "true")
			}
			if gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly {
				path = appendQueryParam(path, "expired_lease_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin) != "" {
				path = appendQueryParam(path, "lease_renew_within", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin))
			}
			if gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly {
				path = appendQueryParam(path, "lease_renewal_recommended_only", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity) != "" {
				path = appendQueryParam(path, "min_alert_severity", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy) != "" {
				path = appendQueryParam(path, "alert_policy", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicy))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason) != "" {
				path = appendQueryParam(path, "alert_policy_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason) != "" {
				path = appendQueryParam(path, "attention_reason", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointAttentionReason))
			}
			if gatewayPolicyIncidentHistoryCheckpointMinPending > 0 {
				path = appendQueryParam(path, "min_pending", fmt.Sprintf("%d", gatewayPolicyIncidentHistoryCheckpointMinPending))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter) != "" {
				path = appendQueryParam(path, "lag_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLagAfter))
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter) != "" {
				path = appendQueryParam(path, "heartbeat_after", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Optional checkpoint consumer to inspect")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointOwner, "owner", "", "Only show checkpoints owned by this team or owner")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointPurpose, "purpose", "", "Only show checkpoints for this purpose or workload")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointEscalationTeam, "escalation-team", "", "Only show checkpoints whose configured alert policy targets this escalation team")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointServiceTier, "service-tier", "", "Only show checkpoints whose configured alert policy targets this service tier")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseOwner, "lease-owner", "", "Only show checkpoints leased by this worker or lease owner")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointStatus, "status", "", "Only show checkpoints with status: caught_up, pending, stale, or cursor_missing")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointPendingOnly, "pending-only", false, "Only show checkpoints with pending history events")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointAttentionOnly, "attention-only", false, "Only show checkpoints that need attention")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeasedOnly, "leased-only", false, "Only show checkpoints that currently have lease metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointActiveLeaseOnly, "active-lease-only", false, "Only show checkpoints with an active lease")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointMissingLeaseOnly, "missing-lease-only", false, "Only show checkpoints without active or expired lease metadata")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointExpiredLeaseOnly, "expired-lease-only", false, "Only show checkpoints with an expired lease")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewWithin, "lease-renew-within", "", "Mark active checkpoint leases expiring within this duration as needing renewal, such as 2m")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointLeaseRenewalRecommendedOnly, "lease-renewal-recommended-only", false, "Only show checkpoints whose active lease should be renewed within --lease-renew-within")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointMinAlertSeverity, "min-alert-severity", "", "Only show checkpoints with configured alert severity at or above info, warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicy, "alert-policy", "", "Only show checkpoints matching this configured checkpoint alert policy name")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAlertPolicyReason, "alert-policy-reason", "", "Only show checkpoints whose configured alert policy matched for this reason, such as min_pending or heartbeat_after")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointAttentionReason, "attention-reason", "", "Only show checkpoints with this attention reason, such as heartbeat_stale or lease_expired")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().IntVar(&gatewayPolicyIncidentHistoryCheckpointMinPending, "min-pending", 0, "Only show checkpoints with at least this many pending events")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLagAfter, "lag-after", "", "Classify pending checkpoints older than this duration as stale, such as 15m")
	adminSubcommand(gatewayCmd, "policy-incident-history-checkpoints").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointHeartbeatAfter, "heartbeat-after", "", "Show checkpoints whose last heartbeat is older than this duration as needing attention")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "reset-policy-incident-history-checkpoint",
		Short: "Reset a durable policy incident history checkpoint",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint) == "" {
				return fmt.Errorf("--checkpoint is required")
			}
			path := "/api/v1/gateway/policy-incidents/history/checkpoints"
			path = appendQueryParam(path, "checkpoint", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpoint))
			if gatewayPolicyIncidentHistoryRequireCheckpointLease {
				path = appendQueryParam(path, "require_checkpoint_lease", "true")
			}
			if strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken) != "" {
				path = appendQueryParam(path, "lease_token", strings.TrimSpace(gatewayPolicyIncidentHistoryCheckpointLeaseToken))
			}
			if gatewayPolicyIncidentHistoryCheckpointForce {
				path = appendQueryParam(path, "force", "true")
			}
			resp, err := apiClient.Do("DELETE", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "reset-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpoint, "checkpoint", "", "Checkpoint consumer to reset")
	adminSubcommand(gatewayCmd, "reset-policy-incident-history-checkpoint").Flags().BoolVar(&gatewayPolicyIncidentHistoryRequireCheckpointLease, "require-checkpoint-lease", false, "Require an active matching checkpoint lease before reset")
	adminSubcommand(gatewayCmd, "reset-policy-incident-history-checkpoint").Flags().StringVar(&gatewayPolicyIncidentHistoryCheckpointLeaseToken, "lease-token", "", "Lease token required when --require-checkpoint-lease is set")
	adminSubcommand(gatewayCmd, "reset-policy-incident-history-checkpoint").Flags().BoolVar(&gatewayPolicyIncidentHistoryCheckpointForce, "force", false, "Bypass checkpoint lease ownership checks for operator cleanup")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "acknowledge-policy-incident",
		Short: "Acknowledge an open policy-hit incident",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayPolicyIncidentReviewer),
			}
			if strings.TrimSpace(gatewayPolicyIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayPolicyIncidentNote)
			}
			path := "/api/v1/gateway/policy-incidents/" + url.PathEscape(strings.TrimSpace(gatewayPolicyIncidentID)) + "/acknowledge"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "acknowledge-policy-incident").Flags().StringVar(&gatewayPolicyIncidentID, "incident-id", "", "Policy incident ID to acknowledge")
	adminSubcommand(gatewayCmd, "acknowledge-policy-incident").Flags().StringVar(&gatewayPolicyIncidentReviewer, "reviewer", "", "Reviewer acknowledging the incident")
	adminSubcommand(gatewayCmd, "acknowledge-policy-incident").Flags().StringVar(&gatewayPolicyIncidentNote, "note", "", "Optional acknowledgement note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "assign-policy-incident",
		Short: "Assign an open policy-hit incident to an owner",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentAssignee) == "" {
				return fmt.Errorf("--assignee is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			payload := map[string]string{
				"assignee": strings.TrimSpace(gatewayPolicyIncidentAssignee),
				"reviewer": strings.TrimSpace(gatewayPolicyIncidentReviewer),
			}
			if strings.TrimSpace(gatewayPolicyIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayPolicyIncidentNote)
			}
			path := "/api/v1/gateway/policy-incidents/" + url.PathEscape(strings.TrimSpace(gatewayPolicyIncidentID)) + "/assign"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "assign-policy-incident").Flags().StringVar(&gatewayPolicyIncidentID, "incident-id", "", "Policy incident ID to assign")
	adminSubcommand(gatewayCmd, "assign-policy-incident").Flags().StringVar(&gatewayPolicyIncidentAssignee, "assignee", "", "Owner or team assigned to the incident")
	adminSubcommand(gatewayCmd, "assign-policy-incident").Flags().StringVar(&gatewayPolicyIncidentReviewer, "reviewer", "", "Reviewer assigning the incident")
	adminSubcommand(gatewayCmd, "assign-policy-incident").Flags().StringVar(&gatewayPolicyIncidentNote, "note", "", "Optional assignment note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "snooze-policy-incident",
		Short: "Snooze an open policy-hit incident for a bounded duration",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayPolicyIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			if strings.TrimSpace(gatewayPolicyIncidentSnoozeDuration) == "" {
				return fmt.Errorf("--duration is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayPolicyIncidentReviewer),
				"duration": strings.TrimSpace(gatewayPolicyIncidentSnoozeDuration),
			}
			if strings.TrimSpace(gatewayPolicyIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayPolicyIncidentNote)
			}
			path := "/api/v1/gateway/policy-incidents/" + url.PathEscape(strings.TrimSpace(gatewayPolicyIncidentID)) + "/snooze"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "snooze-policy-incident").Flags().StringVar(&gatewayPolicyIncidentID, "incident-id", "", "Policy incident ID to snooze")
	adminSubcommand(gatewayCmd, "snooze-policy-incident").Flags().StringVar(&gatewayPolicyIncidentReviewer, "reviewer", "", "Reviewer snoozing the incident")
	adminSubcommand(gatewayCmd, "snooze-policy-incident").Flags().StringVar(&gatewayPolicyIncidentSnoozeDuration, "duration", "", "How long to snooze the incident, such as 15m or 1h")
	adminSubcommand(gatewayCmd, "snooze-policy-incident").Flags().StringVar(&gatewayPolicyIncidentNote, "note", "", "Optional snooze note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-policy-alerts",
		Short: "Emit gateway policy alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayPolicyAlertsWindow))
			}
			if gatewayPolicyAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyAlertsMinCount))
			}
			if gatewayPolicyAlertsIncludeAudit {
				values.Set("include_audit", "true")
			}
			path := "/api/v1/gateway/policy-alerts/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-policy-alerts").Flags().StringVar(&gatewayPolicyAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "notify-policy-alerts").Flags().IntVar(&gatewayPolicyAlertsMinCount, "min-count", 3, "Minimum hits in the window before a route/reason becomes an alert")
	adminSubcommand(gatewayCmd, "notify-policy-alerts").Flags().BoolVar(&gatewayPolicyAlertsIncludeAudit, "include-audit", false, "Include audit-mode policy hits in alert notifications")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "shadow-report",
		Short: "Get aggregated live-vs-shadow route comparison data",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/shadow-report", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "shadow-evaluate",
		Short: "Evaluate shadow route health against configured thresholds",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/shadow-evaluate", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}

func initPluginAdminCmds(rootCmd *cobra.Command) {
	pluginCmd, _, err := rootCmd.Find([]string{"plugin"})
	if err != nil || pluginCmd == nil {
		return
	}

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "get [name]",
		Short: "Get plugin details",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/plugins/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "status [name]",
		Short: "Get plugin status",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/plugins/"+url.PathEscape(args[0])+"/status", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "health [name]",
		Short: "Get plugin health",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/plugins/"+url.PathEscape(args[0])+"/health", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	configSetCmd := &cobra.Command{
		Use:   "set-config [name] [file]",
		Short: "Update plugin config from a file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[1])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("PUT", appendMutationOptions("/api/v1/plugins/"+url.PathEscape(args[0])+"/config", dryRun), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	pluginCmd.AddCommand(configSetCmd)

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "diff-config [name] [file]",
		Short: "Preview plugin config changes from a file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[1])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("PUT", appendMutationOptions("/api/v1/plugins/"+url.PathEscape(args[0])+"/config", true), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}

func initRouteAdminCmds(rootCmd *cobra.Command) {
	routeCmd, _, err := rootCmd.Find([]string{"route"})
	if err != nil || routeCmd == nil {
		return
	}

	routeCmd.AddCommand(&cobra.Command{
		Use:   "get [id]",
		Short: "Get route details",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/routes/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	createCmd := &cobra.Command{
		Use:   "create [file]",
		Short: "Create a route from a file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[0])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/routes", dryRun), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	routeCmd.AddCommand(createCmd)

	routeCmd.AddCommand(&cobra.Command{
		Use:   "diff-create [file]",
		Short: "Preview creating a route from a file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[0])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/routes", true), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	updateCmd := &cobra.Command{
		Use:   "update [id] [file]",
		Short: "Update a route from a file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[1])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("PUT", appendMutationOptions("/api/v1/routes/"+url.PathEscape(args[0]), dryRun), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	routeCmd.AddCommand(updateCmd)

	routeCmd.AddCommand(&cobra.Command{
		Use:   "diff-update [id] [file]",
		Short: "Preview updating a route from a file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[1])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("PUT", appendMutationOptions("/api/v1/routes/"+url.PathEscape(args[0]), true), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	routeCmd.AddCommand(&cobra.Command{
		Use:   "delete [id]",
		Short: "Delete a route",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", "/api/v1/routes/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}

func initCertRemoteCmds(rootCmd *cobra.Command) {
	certCmd, _, err := rootCmd.Find([]string{"cert"})
	if err != nil || certCmd == nil {
		return
	}

	certCmd.AddCommand(&cobra.Command{
		Use:   "list-remote",
		Short: "List certificates on the remote gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/certificates", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	uploadCmd := &cobra.Command{
		Use:   "upload [file]",
		Short: "Upload certificate metadata or payload to the remote gateway",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[0])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", "/api/v1/certificates", payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	certCmd.AddCommand(uploadCmd)

	certCmd.AddCommand(&cobra.Command{
		Use:   "delete-remote [id]",
		Short: "Delete a remote certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", "/api/v1/certificates/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}

func initBackupCmd(rootCmd *cobra.Command) {
	backupCmd := &cobra.Command{
		Use:   "backup",
		Short: "Backup and restore gateway state",
	}

	backupCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List remote backups",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/backup", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	backupCmd.AddCommand(&cobra.Command{
		Use:   "create",
		Short: "Create a remote backup",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/backup", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	backupCmd.AddCommand(&cobra.Command{
		Use:   "restore [id]",
		Short: "Restore a remote backup",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/backup/"+url.PathEscape(args[0])+"/restore", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(backupCmd)
}

func initRevisionCmd(rootCmd *cobra.Command) {
	revisionCmd := &cobra.Command{
		Use:   "revision",
		Short: "Configuration revision history and rollback",
	}

	revisionCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List recorded remote configuration revisions",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/revisions", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	revisionCmd.AddCommand(&cobra.Command{
		Use:   "show [id]",
		Short: "Show a recorded remote configuration revision",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/revisions/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	revisionCmd.AddCommand(&cobra.Command{
		Use:   "diff [from] [to]",
		Short: "Compare two revisions or a revision against current",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/revisions/diff?from=" + url.QueryEscape(args[0]) + "&to=" + url.QueryEscape(args[1])
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	revisionCmd.AddCommand(&cobra.Command{
		Use:   "restore [id]",
		Short: "Restore a recorded remote configuration revision",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/revisions/"+url.PathEscape(args[0])+"/restore", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(revisionCmd)
}

func initProposalCmd(rootCmd *cobra.Command) {
	var (
		proposalReviewer            string
		proposalReviewNote          string
		proposalProposer            string
		proposalEnv                 string
		proposalQueueStatus         string
		proposalQueueNextAction     string
		proposalQueueUrgency        string
		proposalBatchAction         string
		proposalBatchView           string
		proposalBatchOutput         string
		proposalQueueReadyOnly      bool
		proposalQueueBlockedOnly    bool
		proposalQueueLimit          int
		proposalNotBefore           string
		proposalCanaryServices      []string
		proposalCanaryRoutes        []string
		proposalCanaryHeaders       []string
		proposalCanaryPercent       int
		proposalCanarySteps         []int
		proposalCanaryMinRequests   int
		proposalCanaryMaxErrorRate  float64
		proposalCanaryMaxP95Latency string
		proposalCanaryAuto          bool
		proposalCanaryAutoInterval  string
		proposalCanaryAutoReviewer  string
	)

	proposalCmd := &cobra.Command{
		Use:   "proposal",
		Short: "Pending configuration proposals and approvals",
	}

	proposalCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List pending and reviewed proposals",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	queueCmd := &cobra.Command{
		Use:   "queue",
		Short: "Show proposals with readiness summaries and current blockers",
	}
	queueCmd.Flags().StringVar(&proposalEnv, "env", "", "Filter queue entries to one environment")
	queueCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Filter queue entries to one proposal status")
	queueCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Filter queue entries to one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	queueCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Filter queue entries to one urgency level: fresh, aging, or overdue")
	queueCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	queueCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	queueCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of queue entries returned")
	queueCmd.RunE = func(cmd *cobra.Command, args []string) error {
		if proposalQueueReadyOnly && proposalQueueBlockedOnly {
			return fmt.Errorf("--ready-only and --blocked-only cannot be used together")
		}
		path := "/api/v1/proposals/queue"
		path = appendQueryParam(path, "environment", proposalEnv)
		path = appendQueryParam(path, "status", proposalQueueStatus)
		path = appendQueryParam(path, "next_action", proposalQueueNextAction)
		path = appendQueryParam(path, "urgency", proposalQueueUrgency)
		if proposalQueueReadyOnly {
			path = appendQueryParam(path, "ready", "true")
		}
		if proposalQueueBlockedOnly {
			path = appendQueryParam(path, "ready", "false")
		}
		if proposalQueueLimit > 0 {
			path = appendQueryParam(path, "limit", fmt.Sprintf("%d", proposalQueueLimit))
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return err
		}
		printResponse(resp)
		return nil
	}
	proposalCmd.AddCommand(queueCmd)

	digestCmd := &cobra.Command{
		Use:   "digest",
		Short: "Show a compact rollout digest from the proposal queue and blocked report",
		RunE: func(cmd *cobra.Command, args []string) error {
			digest, err := loadProposalQueueDigest(proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			printResponse(digest)
			return nil
		},
	}
	digestCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	digestCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one status")
	digestCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	digestCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	digestCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	digestCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	digestCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of queue entries used for the digest")
	proposalCmd.AddCommand(digestCmd)

	exportDigestCmd := &cobra.Command{
		Use:   "export-digest [file]",
		Short: "Export the compact rollout digest to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			digest, err := loadProposalQueueDigest(proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			if err := writeStructuredOutputFile(args[0], digest, "proposal digest"); err != nil {
				return err
			}
			fmt.Printf("Exported proposal digest to %s\n", args[0])
			return nil
		},
	}
	exportDigestCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	exportDigestCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one status")
	exportDigestCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	exportDigestCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	exportDigestCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	exportDigestCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	exportDigestCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of queue entries used for the digest")
	proposalCmd.AddCommand(exportDigestCmd)

	notifyDigestCmd := &cobra.Command{
		Use:   "notify-digest",
		Short: "Emit proposal queue digest notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := buildProposalQueuePath(proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			path = strings.Replace(path, "/api/v1/proposals/queue", "/api/v1/proposals/queue/notify-digest", 1)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	notifyDigestCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	notifyDigestCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one status")
	notifyDigestCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	notifyDigestCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	notifyDigestCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	notifyDigestCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	notifyDigestCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of queue entries used for the digest notification")
	proposalCmd.AddCommand(notifyDigestCmd)

	blockedReportCmd := &cobra.Command{
		Use:   "blocked-report",
		Short: "Summarize blocked proposals by blocker reason",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/proposals/queue/blocked-report"
			path = appendQueryParam(path, "environment", proposalEnv)
			path = appendQueryParam(path, "status", proposalQueueStatus)
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	blockedReportCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include blocked proposals in one environment")
	blockedReportCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include blocked proposals in one status")
	proposalCmd.AddCommand(blockedReportCmd)

	exportQueueCmd := &cobra.Command{
		Use:   "export-queue [file]",
		Short: "Export the proposal queue to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if proposalQueueReadyOnly && proposalQueueBlockedOnly {
				return fmt.Errorf("--ready-only and --blocked-only cannot be used together")
			}
			path := "/api/v1/proposals/queue"
			path = appendQueryParam(path, "environment", proposalEnv)
			path = appendQueryParam(path, "status", proposalQueueStatus)
			path = appendQueryParam(path, "next_action", proposalQueueNextAction)
			path = appendQueryParam(path, "urgency", proposalQueueUrgency)
			if proposalQueueReadyOnly {
				path = appendQueryParam(path, "ready", "true")
			}
			if proposalQueueBlockedOnly {
				path = appendQueryParam(path, "ready", "false")
			}
			if proposalQueueLimit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", proposalQueueLimit))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			if err := writeStructuredOutputFile(args[0], resp, "proposal queue"); err != nil {
				return err
			}
			fmt.Printf("Exported proposal queue to %s\n", args[0])
			return nil
		},
	}
	exportQueueCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include queue entries in one environment")
	exportQueueCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include queue entries in one status")
	exportQueueCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include queue entries with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	exportQueueCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include queue entries with one urgency level: fresh, aging, or overdue")
	exportQueueCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only export proposals ready to apply")
	exportQueueCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only export proposals that still have blockers")
	exportQueueCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of queue entries exported")
	proposalCmd.AddCommand(exportQueueCmd)

	exportBlockedCmd := &cobra.Command{
		Use:   "export-blocked [file]",
		Short: "Export the blocked proposal report to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/proposals/queue/blocked-report"
			path = appendQueryParam(path, "environment", proposalEnv)
			path = appendQueryParam(path, "status", proposalQueueStatus)
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			if err := writeStructuredOutputFile(args[0], resp, "blocked report"); err != nil {
				return err
			}
			fmt.Printf("Exported blocked proposal report to %s\n", args[0])
			return nil
		},
	}
	exportBlockedCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include blocked proposals in one environment")
	exportBlockedCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include blocked proposals in one status")
	proposalCmd.AddCommand(exportBlockedCmd)

	approveReadyCmd := &cobra.Command{
		Use:   "approve-ready",
		Short: "Record approvals for approval-blocked proposals oldest-first",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/queue/approve-ready", dryRun)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			path = appendQueryParam(path, "environment", proposalEnv)
			path = appendQueryParam(path, "status", proposalQueueStatus)
			path = appendQueryParam(path, "next_action", proposalQueueNextAction)
			path = appendQueryParam(path, "urgency", proposalQueueUrgency)
			if proposalQueueLimit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", proposalQueueLimit))
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	approveReadyCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when batch-approving proposals")
	approveReadyCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when batch-approving proposals")
	approveReadyCmd.Flags().StringVar(&proposalEnv, "env", "", "Only batch-approve proposals in one environment")
	approveReadyCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only batch-approve proposals in one proposal status")
	approveReadyCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Optional guard for the expected queue slice; only needs_approval is allowed here")
	approveReadyCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only batch-approve proposals in one urgency level: fresh, aging, or overdue")
	approveReadyCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals to approve")
	proposalCmd.AddCommand(approveReadyCmd)

	applyReadyCmd := &cobra.Command{
		Use:   "apply-ready",
		Short: "Apply ready proposals from the queue oldest-ready-first",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/queue/apply-ready", dryRun)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			path = appendQueryParam(path, "environment", proposalEnv)
			path = appendQueryParam(path, "status", proposalQueueStatus)
			path = appendQueryParam(path, "next_action", proposalQueueNextAction)
			path = appendQueryParam(path, "urgency", proposalQueueUrgency)
			if proposalQueueLimit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", proposalQueueLimit))
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	applyReadyCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when batch-applying ready proposals")
	applyReadyCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when batch-applying ready proposals")
	applyReadyCmd.Flags().StringVar(&proposalEnv, "env", "", "Only batch-apply ready proposals in one environment")
	applyReadyCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only batch-apply proposals in one proposal status")
	applyReadyCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Optional guard for the expected queue slice; only apply is allowed here")
	applyReadyCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only batch-apply proposals in one urgency level: fresh, aging, or overdue")
	applyReadyCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of ready proposals to apply")
	proposalCmd.AddCommand(applyReadyCmd)

	batchCmd := &cobra.Command{
		Use:   "batch",
		Short: "Preview and execute filtered proposal queue batches",
	}

	batchPreviewCmd := &cobra.Command{
		Use:   "preview",
		Short: "Preview a filtered batch action against the proposal queue",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := buildProposalBatchMutationPath(true, proposalBatchAction, proposalReviewer, proposalReviewNote, proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueLimit)
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	batchPreviewCmd.Flags().StringVar(&proposalBatchAction, "action", "", "Batch action to preview: approve or apply")
	batchPreviewCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Optional reviewer identity to include in the preview request")
	batchPreviewCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Optional reviewer note to include in the preview request")
	batchPreviewCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	batchPreviewCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one proposal status")
	batchPreviewCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Optional guard for the expected queue slice")
	batchPreviewCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals in one urgency level: fresh, aging, or overdue")
	batchPreviewCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals in the batch preview")
	batchCmd.AddCommand(batchPreviewCmd)

	batchBlockedCmd := &cobra.Command{
		Use:   "blocked",
		Short: "Summarize blockers for the current filtered batch slice",
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, label, err := loadProposalBatchView("blocked", proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			_ = label
			printResponse(payload)
			return nil
		},
	}
	batchBlockedCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	batchBlockedCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one proposal status")
	batchBlockedCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals in one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	batchBlockedCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals in one urgency level: fresh, aging, or overdue")
	batchBlockedCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	batchBlockedCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	batchBlockedCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals included in the blocked summary")
	batchCmd.AddCommand(batchBlockedCmd)

	batchExplainCmd := &cobra.Command{
		Use:   "explain",
		Short: "Explain the dominant blocker and next step for the current filtered batch slice",
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, _, err := loadProposalBatchView("explain", proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			printResponse(payload)
			return nil
		},
	}
	batchExplainCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	batchExplainCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one proposal status")
	batchExplainCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals in one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	batchExplainCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals in one urgency level: fresh, aging, or overdue")
	batchExplainCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	batchExplainCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	batchExplainCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals included in the explanation")
	batchCmd.AddCommand(batchExplainCmd)

	batchExportCmd := &cobra.Command{
		Use:   "export [file]",
		Short: "Export a filtered batch queue or digest view to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, label, err := loadProposalBatchView(proposalBatchView, proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueReadyOnly, proposalQueueBlockedOnly, proposalQueueLimit)
			if err != nil {
				return err
			}
			if err := writeStructuredOutputFile(args[0], payload, label); err != nil {
				return err
			}
			fmt.Printf("Exported %s to %s\n", label, args[0])
			return nil
		},
	}
	batchExportCmd.Flags().StringVar(&proposalBatchView, "view", "queue", "Batch view to export: queue, digest, blocked, or explain")
	batchExportCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	batchExportCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one proposal status")
	batchExportCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals in one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	batchExportCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals in one urgency level: fresh, aging, or overdue")
	batchExportCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	batchExportCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	batchExportCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals included in the export")
	batchCmd.AddCommand(batchExportCmd)

	batchApproveCmd := &cobra.Command{
		Use:   "approve",
		Short: "Approve a filtered batch of approval-blocked proposals",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := buildProposalBatchMutationPath(dryRun, "approve", proposalReviewer, proposalReviewNote, proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueLimit)
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	batchApproveCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when batch-approving proposals")
	batchApproveCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when batch-approving proposals")
	batchApproveCmd.Flags().StringVar(&proposalEnv, "env", "", "Only batch-approve proposals in one environment")
	batchApproveCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only batch-approve proposals in one proposal status")
	batchApproveCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Optional guard for the expected queue slice; only needs_approval is allowed here")
	batchApproveCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only batch-approve proposals in one urgency level: fresh, aging, or overdue")
	batchApproveCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals to approve")
	batchCmd.AddCommand(batchApproveCmd)

	batchApplyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a filtered batch of ready proposals",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := buildProposalBatchMutationPath(dryRun, "apply", proposalReviewer, proposalReviewNote, proposalEnv, proposalQueueStatus, proposalQueueNextAction, proposalQueueUrgency, proposalQueueLimit)
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	batchApplyCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when batch-applying ready proposals")
	batchApplyCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when batch-applying ready proposals")
	batchApplyCmd.Flags().StringVar(&proposalEnv, "env", "", "Only batch-apply ready proposals in one environment")
	batchApplyCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only batch-apply proposals in one proposal status")
	batchApplyCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Optional guard for the expected queue slice; only apply is allowed here")
	batchApplyCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only batch-apply proposals in one urgency level: fresh, aging, or overdue")
	batchApplyCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of ready proposals to apply")
	batchCmd.AddCommand(batchApplyCmd)

	batchActCmd := &cobra.Command{
		Use:   "act",
		Short: "Run one batch action through a single shared selector-driven entrypoint",
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeProposalBatchAction(
				proposalBatchAction,
				proposalBatchView,
				proposalBatchOutput,
				proposalReviewer,
				proposalReviewNote,
				proposalEnv,
				proposalQueueStatus,
				proposalQueueNextAction,
				proposalQueueUrgency,
				proposalQueueReadyOnly,
				proposalQueueBlockedOnly,
				proposalQueueLimit,
				dryRun,
			)
		},
	}
	batchActCmd.Flags().StringVar(&proposalBatchAction, "action", "", "Batch action to run: approve, apply, blocked, explain, or export")
	batchActCmd.Flags().StringVar(&proposalBatchView, "view", "queue", "Batch view used by export actions: queue, digest, blocked, or explain")
	batchActCmd.Flags().StringVar(&proposalBatchOutput, "output", "", "Output file path used by --action export")
	batchActCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to include for approve/apply actions")
	batchActCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to include for approve/apply actions")
	batchActCmd.Flags().StringVar(&proposalEnv, "env", "", "Only include proposals in one environment")
	batchActCmd.Flags().StringVar(&proposalQueueStatus, "status", "", "Only include proposals in one proposal status")
	batchActCmd.Flags().StringVar(&proposalQueueNextAction, "next-action", "", "Only include proposals in one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	batchActCmd.Flags().StringVar(&proposalQueueUrgency, "urgency", "", "Only include proposals in one urgency level: fresh, aging, or overdue")
	batchActCmd.Flags().BoolVar(&proposalQueueReadyOnly, "ready-only", false, "Only include proposals ready to apply")
	batchActCmd.Flags().BoolVar(&proposalQueueBlockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	batchActCmd.Flags().IntVar(&proposalQueueLimit, "limit", 0, "Limit the number of proposals included in the batch action")
	batchCmd.AddCommand(batchActCmd)

	proposalCmd.AddCommand(batchCmd)

	proposalCmd.AddCommand(&cobra.Command{
		Use:   "show [id]",
		Short: "Show a stored proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	proposalCmd.AddCommand(&cobra.Command{
		Use:   "verify [id]",
		Short: "Verify proposal integrity, source lineage, and live drift",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0])+"/verify", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	proposalCmd.AddCommand(&cobra.Command{
		Use:   "readiness [id]",
		Short: "Explain whether a proposal is ready to apply and what blocks it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0])+"/readiness", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	proposalCmd.AddCommand(&cobra.Command{
		Use:   "explain-blocked [id]",
		Short: "Show a concise blocked diagnosis and next step for one proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0])+"/explain-blocked", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	canaryCmd := &cobra.Command{
		Use:   "canary",
		Short: "Inspect and progress canary proposal rollouts",
	}

	canaryCmd.AddCommand(&cobra.Command{
		Use:   "status [id]",
		Short: "Show current canary rollout status for a proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0])+"/canary", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	advanceCmd := &cobra.Command{
		Use:   "advance [id]",
		Short: "Advance an active percentage canary rollout to its next planned step",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/canary/advance", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	reconcileCmd := &cobra.Command{
		Use:   "reconcile [id]",
		Short: "Evaluate an active canary rollout and automatically advance, complete, or roll it back",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/canary/reconcile", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	canaryCmd.AddCommand(&cobra.Command{
		Use:   "evaluate [id]",
		Short: "Evaluate current canary rollout health against configured thresholds",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/proposals/"+url.PathEscape(args[0])+"/canary/evaluate", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	applyCmd := &cobra.Command{
		Use:   "apply [id]",
		Short: "Approve and apply a stored proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/apply", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	expandCmd := &cobra.Command{
		Use:   "expand [id]",
		Short: "Expand a proposal canary plan or active canary rollout",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/canary/expand", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			path = appendCanaryOptions(path, proposalCanaryServices, proposalCanaryRoutes)
			path = appendCanaryHeaderOptions(path, proposalCanaryHeaders)
			path = appendCanaryPercentOption(path, proposalCanaryPercent)
			path = appendCanaryStepOptions(path, proposalCanarySteps)
			path = appendCanaryGuardOptions(path, proposalCanaryMinRequests, proposalCanaryMaxErrorRate, proposalCanaryMaxP95Latency)
			path = appendCanaryAutoOptions(path, proposalCanaryAuto, proposalCanaryAutoInterval, proposalCanaryAutoReviewer)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	completeCmd := &cobra.Command{
		Use:   "complete [id]",
		Short: "Complete an active proposal canary rollout and apply the full proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/canary/complete", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	approveCmd := &cobra.Command{
		Use:   "approve [id]",
		Short: "Record an approval for a stored proposal without applying it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/approve", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	promoteCmd := &cobra.Command{
		Use:   "promote [id]",
		Short: "Clone a stored proposal into the next environment with fresh approvals",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/promote", false)
			path = appendProposalPromoteOptions(path, proposalProposer, proposalEnv, proposalNotBefore)
			path = appendCanaryOptions(path, proposalCanaryServices, proposalCanaryRoutes)
			path = appendCanaryHeaderOptions(path, proposalCanaryHeaders)
			path = appendCanaryPercentOption(path, proposalCanaryPercent)
			path = appendCanaryStepOptions(path, proposalCanarySteps)
			path = appendCanaryGuardOptions(path, proposalCanaryMinRequests, proposalCanaryMaxErrorRate, proposalCanaryMaxP95Latency)
			path = appendCanaryAutoOptions(path, proposalCanaryAuto, proposalCanaryAutoInterval, proposalCanaryAutoReviewer)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	rejectCmd := &cobra.Command{
		Use:   "reject [id]",
		Short: "Reject a stored proposal without applying it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := appendMutationOptions("/api/v1/proposals/"+url.PathEscape(args[0])+"/reject", false)
			path = appendProposalReviewOptions(path, proposalReviewer, proposalReviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	applyCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when approving or applying a proposal")
	applyCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when approving or applying a proposal")
	approveCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when approving a proposal")
	approveCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when approving a proposal")
	promoteCmd.Flags().StringVar(&proposalProposer, "proposer", "", "Identity to record as the creator of the promoted proposal")
	promoteCmd.Flags().StringVar(&proposalEnv, "env", "", "Environment name for the promoted proposal, such as staging or prod")
	promoteCmd.Flags().StringVar(&proposalNotBefore, "not-before", "", "Do not allow the promoted proposal to apply before this RFC3339 timestamp")
	promoteCmd.Flags().StringSliceVar(&proposalCanaryServices, "canary-service", nil, "Optional service names to include in the promoted canary rollout")
	promoteCmd.Flags().StringSliceVar(&proposalCanaryRoutes, "canary-route", nil, "Optional route selectors to include in the promoted canary rollout")
	promoteCmd.Flags().StringSliceVar(&proposalCanaryHeaders, "canary-header", nil, "Optional header matchers to include in the promoted canary rollout, for example X-Iket-Canary=identity-v2")
	promoteCmd.Flags().IntVar(&proposalCanaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	promoteCmd.Flags().IntSliceVar(&proposalCanarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	promoteCmd.Flags().IntVar(&proposalCanaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	promoteCmd.Flags().Float64Var(&proposalCanaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	promoteCmd.Flags().StringVar(&proposalCanaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	promoteCmd.Flags().BoolVar(&proposalCanaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	promoteCmd.Flags().StringVar(&proposalCanaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	promoteCmd.Flags().StringVar(&proposalCanaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	expandCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when expanding an active canary rollout")
	expandCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when expanding an active canary rollout")
	expandCmd.Flags().StringSliceVar(&proposalCanaryServices, "canary-service", nil, "Additional service names to include in the canary rollout")
	expandCmd.Flags().StringSliceVar(&proposalCanaryRoutes, "canary-route", nil, "Additional route selectors to include in the canary rollout")
	expandCmd.Flags().StringSliceVar(&proposalCanaryHeaders, "canary-header", nil, "Additional header matchers to include in the canary rollout, for example X-Iket-Canary=identity-v2")
	expandCmd.Flags().IntVar(&proposalCanaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	expandCmd.Flags().IntSliceVar(&proposalCanarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	expandCmd.Flags().IntVar(&proposalCanaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	expandCmd.Flags().Float64Var(&proposalCanaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	expandCmd.Flags().StringVar(&proposalCanaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	expandCmd.Flags().BoolVar(&proposalCanaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	expandCmd.Flags().StringVar(&proposalCanaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	expandCmd.Flags().StringVar(&proposalCanaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	advanceCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when advancing an active canary rollout")
	advanceCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when advancing an active canary rollout")
	reconcileCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when reconciling an active canary rollout")
	reconcileCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when reconciling an active canary rollout")
	completeCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when completing an active canary rollout")
	completeCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when completing an active canary rollout")
	rejectCmd.Flags().StringVar(&proposalReviewer, "reviewer", "", "Reviewer identity to record when rejecting a proposal")
	rejectCmd.Flags().StringVar(&proposalReviewNote, "review-note", "", "Reviewer note to record when rejecting a proposal")

	proposalCmd.AddCommand(approveCmd)
	proposalCmd.AddCommand(applyCmd)
	canaryCmd.AddCommand(advanceCmd)
	canaryCmd.AddCommand(reconcileCmd)
	canaryCmd.AddCommand(expandCmd)
	canaryCmd.AddCommand(completeCmd)
	proposalCmd.AddCommand(canaryCmd)
	proposalCmd.AddCommand(promoteCmd)
	proposalCmd.AddCommand(rejectCmd)

	rootCmd.AddCommand(proposalCmd)
}

type proposalQueueDigestInput struct {
	Queue []struct {
		ID                  string   `json:"id"`
		Environment         string   `json:"environment"`
		NextAction          string   `json:"next_action"`
		Urgency             string   `json:"urgency"`
		SLABreached         bool     `json:"sla_breached"`
		SLAAgeSeconds       int64    `json:"sla_age_seconds"`
		SLAThresholdSeconds int64    `json:"sla_threshold_seconds"`
		ReadyForApply       bool     `json:"ready_for_apply"`
		PriorityScore       int      `json:"priority_score"`
		PriorityReason      string   `json:"priority_reason"`
		ReadyAgeSeconds     int64    `json:"ready_age_seconds"`
		BlockerCount        int      `json:"blocker_count"`
		Blockers            []string `json:"blockers"`
	} `json:"queue"`
	Summary map[string]interface{} `json:"summary"`
}

type proposalBlockedDigestInput struct {
	BlockedProposalCount int `json:"blocked_proposal_count"`
	Blockers             []struct {
		Reason      string   `json:"reason"`
		Count       int      `json:"count"`
		ProposalIDs []string `json:"proposal_ids"`
	} `json:"blockers"`
}

type proposalBatchBlockedSummaryInput struct {
	Queue []struct {
		ID            string   `json:"id"`
		Action        string   `json:"action"`
		Status        string   `json:"status"`
		Environment   string   `json:"environment"`
		NextAction    string   `json:"next_action"`
		ReadyForApply bool     `json:"ready_for_apply"`
		BlockerCount  int      `json:"blocker_count"`
		Blockers      []string `json:"blockers"`
	} `json:"queue"`
	Summary map[string]interface{} `json:"summary"`
}

func buildProposalQueueDigest(queueResp, blockedResp []byte) ([]byte, error) {
	var queue proposalQueueDigestInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}
	var blocked proposalBlockedDigestInput
	if err := json.Unmarshal(blockedResp, &blocked); err != nil {
		return nil, fmt.Errorf("failed to decode blocked proposal report: %w", err)
	}

	topReady := make([]map[string]interface{}, 0)
	topBlocked := make([]map[string]interface{}, 0)
	topSLABreaches := make([]map[string]interface{}, 0)
	for _, item := range queue.Queue {
		entry := map[string]interface{}{
			"proposal_id":           item.ID,
			"environment":           item.Environment,
			"next_action":           item.NextAction,
			"urgency":               item.Urgency,
			"sla_breached":          item.SLABreached,
			"sla_age_seconds":       item.SLAAgeSeconds,
			"sla_threshold_seconds": item.SLAThresholdSeconds,
			"priority_score":        item.PriorityScore,
			"priority_reason":       item.PriorityReason,
		}
		if item.SLABreached {
			topSLABreaches = append(topSLABreaches, entry)
		}
		if item.ReadyForApply {
			entry["ready_age_seconds"] = item.ReadyAgeSeconds
			topReady = append(topReady, entry)
			continue
		}
		primaryBlocker := ""
		if len(item.Blockers) > 0 {
			primaryBlocker = item.Blockers[0]
		}
		entry["blocker_count"] = item.BlockerCount
		entry["primary_blocker"] = primaryBlocker
		topBlocked = append(topBlocked, entry)
	}

	sort.SliceStable(topReady, func(i, j int) bool {
		ii, _ := topReady[i]["ready_age_seconds"].(int64)
		jj, _ := topReady[j]["ready_age_seconds"].(int64)
		return ii > jj
	})
	sort.SliceStable(topBlocked, func(i, j int) bool {
		ii, _ := topBlocked[i]["priority_score"].(int)
		jj, _ := topBlocked[j]["priority_score"].(int)
		return ii > jj
	})
	sort.SliceStable(topSLABreaches, func(i, j int) bool {
		ii, _ := topSLABreaches[i]["sla_age_seconds"].(int64)
		jj, _ := topSLABreaches[j]["sla_age_seconds"].(int64)
		return ii > jj
	})
	if len(topReady) > 5 {
		topReady = topReady[:5]
	}
	if len(topBlocked) > 5 {
		topBlocked = topBlocked[:5]
	}
	if len(topSLABreaches) > 5 {
		topSLABreaches = topSLABreaches[:5]
	}

	topBlockers := make([]map[string]interface{}, 0, len(blocked.Blockers))
	for _, blocker := range blocked.Blockers {
		topBlockers = append(topBlockers, map[string]interface{}{
			"reason":       blocker.Reason,
			"count":        blocker.Count,
			"proposal_ids": blocker.ProposalIDs,
		})
	}
	if len(topBlockers) > 5 {
		topBlockers = topBlockers[:5]
	}

	result := map[string]interface{}{
		"generated_at":           time.Now().UTC(),
		"queue_summary":          queue.Summary,
		"blocked_proposal_count": blocked.BlockedProposalCount,
		"top_ready":              topReady,
		"top_blocked":            topBlocked,
		"attention_required": map[string]interface{}{
			"top_sla_breaches": topSLABreaches,
			"sla_breach_count": func() interface{} {
				if queue.Summary == nil {
					return 0
				}
				if count, ok := queue.Summary["sla_breach_count"]; ok {
					return count
				}
				return len(topSLABreaches)
			}(),
			"sla_breaches_by_environment": func() interface{} {
				if queue.Summary == nil {
					return map[string]interface{}{}
				}
				if byEnv, ok := queue.Summary["sla_breaches_by_environment"]; ok {
					return byEnv
				}
				return map[string]interface{}{}
			}(),
			"oldest_sla_breach": func() interface{} {
				if queue.Summary == nil {
					return map[string]interface{}{}
				}
				if oldest, ok := queue.Summary["oldest_sla_breach"]; ok {
					return oldest
				}
				return map[string]interface{}{}
			}(),
		},
		"top_blockers": topBlockers,
	}
	return json.MarshalIndent(result, "", "  ")
}

func buildProposalBatchBlockedView(queueResp []byte) ([]byte, error) {
	var queue proposalBatchBlockedSummaryInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}

	type blockerGroup struct {
		Reason      string   `json:"reason"`
		Count       int      `json:"count"`
		ProposalIDs []string `json:"proposal_ids"`
	}

	index := map[string]*blockerGroup{}
	byNextAction := map[string]int{}
	byAction := map[string]int{}
	blockedProposalIDs := make([]string, 0)

	for _, item := range queue.Queue {
		if item.ReadyForApply || len(item.Blockers) == 0 {
			continue
		}
		blockedProposalIDs = append(blockedProposalIDs, item.ID)
		nextActionKey := strings.TrimSpace(item.NextAction)
		if nextActionKey == "" {
			nextActionKey = "unknown"
		}
		byNextAction[nextActionKey]++
		actionKey := strings.TrimSpace(item.Action)
		if actionKey == "" {
			actionKey = "unknown"
		}
		byAction[actionKey]++
		for _, blocker := range item.Blockers {
			group := index[blocker]
			if group == nil {
				group = &blockerGroup{Reason: blocker}
				index[blocker] = group
			}
			group.Count++
			group.ProposalIDs = append(group.ProposalIDs, item.ID)
		}
	}

	blockers := make([]blockerGroup, 0, len(index))
	for _, group := range index {
		blockers = append(blockers, *group)
	}
	sort.SliceStable(blockers, func(i, j int) bool {
		if blockers[i].Count != blockers[j].Count {
			return blockers[i].Count > blockers[j].Count
		}
		return blockers[i].Reason < blockers[j].Reason
	})

	result := map[string]interface{}{
		"generated_at":           time.Now().UTC(),
		"blocked_proposal_count": len(blockedProposalIDs),
		"blocked_proposal_ids":   blockedProposalIDs,
		"by_next_action":         byNextAction,
		"by_action":              byAction,
		"filters":                queue.Summary["filters"],
		"blockers":               blockers,
	}
	return json.MarshalIndent(result, "", "  ")
}

func buildProposalBatchExplainView(queueResp []byte) ([]byte, error) {
	var queue proposalBatchBlockedSummaryInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}

	explanation := "No proposals matched the current batch filters."
	primaryBlocker := ""
	nextAction := ""
	affectedCount := 0
	affectedProposalIDs := make([]string, 0)
	byNextAction := map[string]int{}
	byBlocker := map[string]int{}
	topBlockerCount := 0
	var filters map[string]interface{}
	if queue.Summary != nil {
		if rawFilters, ok := queue.Summary["filters"].(map[string]interface{}); ok {
			filters = rawFilters
		}
	}

	for _, item := range queue.Queue {
		if item.ReadyForApply {
			continue
		}
		affectedCount++
		affectedProposalIDs = append(affectedProposalIDs, item.ID)
		nextActionKey := strings.TrimSpace(item.NextAction)
		if nextActionKey == "" {
			nextActionKey = "unknown"
		}
		byNextAction[nextActionKey]++
		if nextAction == "" {
			nextAction = nextActionKey
		}
		if len(item.Blockers) > 0 {
			blocker := item.Blockers[0]
			byBlocker[blocker]++
			if primaryBlocker == "" || byBlocker[blocker] > topBlockerCount {
				primaryBlocker = blocker
				topBlockerCount = byBlocker[blocker]
			}
		}
	}

	if affectedCount > 0 {
		switch nextAction {
		case "apply":
			explanation = fmt.Sprintf("%d proposal(s) in this batch are ready to apply.", affectedCount)
		case "needs_approval":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked on approval. Record approvals or use batch approve for this slice.", affectedCount)
		case "needs_schedule":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked by schedule or maintenance-window constraints.", affectedCount)
		case "needs_verification":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked on verification or shadow/canary checks.", affectedCount)
		default:
			explanation = fmt.Sprintf("%d proposal(s) matched this batch slice but are not ready yet.", affectedCount)
		}
	}

	suggestedAction, suggestedCommand := buildProposalBatchSuggestedRemediation(nextAction, filters)
	suggestedSteps := buildProposalBatchSuggestedSteps(nextAction, filters)
	suggestedStepObjects := buildProposalBatchSuggestedStepObjects(nextAction, filters)
	planStatus, currentStepIndex, currentStep := buildProposalBatchPlanState(affectedCount, suggestedStepObjects)
	executionHints := buildProposalBatchExecutionHints(nextAction, filters, suggestedCommand)
	generatedAt := time.Now().UTC()
	planID := fmt.Sprintf("plan-%s", generatedAt.Format("20060102-150405.000000000"))

	result := map[string]interface{}{
		"generated_at":           generatedAt,
		"affected_count":         affectedCount,
		"affected_proposal_ids":  affectedProposalIDs,
		"primary_blocker":        primaryBlocker,
		"next_action":            nextAction,
		"by_next_action":         byNextAction,
		"by_blocker":             byBlocker,
		"filters":                filters,
		"suggested_action":       suggestedAction,
		"suggested_command":      suggestedCommand,
		"suggested_steps":        suggestedSteps,
		"suggested_step_objects": suggestedStepObjects,
		"suggested_plan": map[string]interface{}{
			"plan_id":            planID,
			"generated_at":       generatedAt,
			"summary":            explanation,
			"status":             planStatus,
			"next_action":        nextAction,
			"primary_blocker":    primaryBlocker,
			"current_step_index": currentStepIndex,
			"current_step":       currentStep,
			"execution_hints":    executionHints,
			"step_count":         len(suggestedStepObjects),
			"steps":              suggestedStepObjects,
		},
		"explanation": explanation,
	}
	return json.MarshalIndent(result, "", "  ")
}

func buildProposalBatchSuggestedRemediation(nextAction string, filters map[string]interface{}) (string, string) {
	selectorFlags := proposalBatchSelectorFlags(filters)
	switch nextAction {
	case "apply":
		return "apply_batch", "iket proposal batch act --action apply" + selectorFlags
	case "needs_approval":
		return "approve_batch", "iket proposal batch act --action approve" + selectorFlags
	case "needs_schedule":
		return "inspect_schedule_constraints", "iket proposal batch blocked" + selectorFlags
	case "needs_verification":
		return "inspect_verification_constraints", "iket proposal batch explain" + selectorFlags
	default:
		if strings.TrimSpace(selectorFlags) == "" {
			return "inspect_batch", "iket proposal batch explain"
		}
		return "inspect_batch", "iket proposal batch explain" + selectorFlags
	}
}

func proposalBatchSelectorFlags(filters map[string]interface{}) string {
	if len(filters) == 0 {
		return ""
	}
	parts := make([]string, 0, 5)
	if environment, ok := filters["environment"].(string); ok && strings.TrimSpace(environment) != "" {
		parts = append(parts, "--env "+environment)
	}
	if status, ok := filters["status"].(string); ok && strings.TrimSpace(status) != "" {
		parts = append(parts, "--status "+status)
	}
	if nextAction, ok := filters["next_action"].(string); ok && strings.TrimSpace(nextAction) != "" {
		parts = append(parts, "--next-action "+nextAction)
	}
	if urgency, ok := filters["urgency"].(string); ok && strings.TrimSpace(urgency) != "" {
		parts = append(parts, "--urgency "+urgency)
	}
	if ready, ok := filters["ready"].(bool); ok {
		if ready {
			parts = append(parts, "--ready-only")
		} else {
			parts = append(parts, "--blocked-only")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func buildProposalBatchSuggestedSteps(nextAction string, filters map[string]interface{}) []string {
	stepObjects := buildProposalBatchSuggestedStepObjects(nextAction, filters)
	steps := make([]string, 0, len(stepObjects))
	for _, step := range stepObjects {
		description := strings.TrimSpace(step["description"])
		command := strings.TrimSpace(step["command"])
		if description == "" {
			continue
		}
		if command == "" {
			steps = append(steps, description)
			continue
		}
		steps = append(steps, description+" Command: `"+command+"`.")
	}
	return steps
}

func buildProposalBatchSuggestedStepObjects(nextAction string, filters map[string]interface{}) []map[string]string {
	selectorFlags := proposalBatchSelectorFlags(filters)
	var steps []map[string]string
	switch nextAction {
	case "apply":
		steps = []map[string]string{
			{
				"kind":        "confirm",
				"status":      "pending",
				"description": "Confirm the selected slice is still healthy and expected.",
				"reason":      "Applying a ready batch should follow a final sanity check.",
			},
			{
				"kind":        "preview",
				"status":      "pending",
				"command":     "iket proposal batch act --action apply --dry-run" + selectorFlags,
				"description": "Preview the apply batch before making changes.",
				"reason":      "A dry-run confirms which proposals will be applied.",
			},
			{
				"kind":        "apply",
				"status":      "pending",
				"command":     "iket proposal batch act --action apply" + selectorFlags,
				"description": "Execute the apply batch and include reviewer metadata if required.",
				"reason":      "This performs the selected rollout slice.",
			},
		}
	case "needs_approval":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Review the blocked slice if more context is needed.",
				"reason":      "This confirms the slice is primarily approval-blocked.",
			},
			{
				"kind":        "preview",
				"status":      "pending",
				"command":     "iket proposal batch act --action approve --dry-run" + selectorFlags,
				"description": "Preview the approval batch before recording approvals.",
				"reason":      "A dry-run shows which proposals will receive approvals.",
			},
			{
				"kind":        "approve",
				"status":      "pending",
				"command":     "iket proposal batch act --action approve" + selectorFlags,
				"description": "Record approvals for the selected slice and include reviewer metadata if required.",
				"reason":      "This advances the approval-blocked proposals.",
			},
		}
	case "needs_schedule":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch blocked" + selectorFlags,
				"description": "Inspect the blocked slice to confirm the scheduling constraint.",
				"reason":      "Blocked summaries help verify window-related constraints.",
			},
			{
				"kind":        "wait",
				"status":      "pending",
				"description": "Review the proposal queue or readiness details once the maintenance window opens.",
				"reason":      "Scheduling blockers usually clear only when time-based policy conditions change.",
			},
			{
				"kind":        "recheck",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Re-run the explanation after the schedule window changes, then apply the batch when it becomes ready.",
				"reason":      "This confirms the slice is no longer schedule-blocked.",
			},
		}
	case "needs_verification":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Inspect verification blockers for the selected slice.",
				"reason":      "Verification blockers often need closer review before rollout can continue.",
			},
			{
				"kind":        "verify",
				"status":      "pending",
				"description": "Run any required verification or shadow/canary checks for the selected slice.",
				"reason":      "These proposals are waiting on verification to pass.",
			},
			{
				"kind":        "recheck",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Re-run the explanation and then preview or apply the batch once verification blockers clear.",
				"reason":      "This confirms the slice is ready for the next rollout action.",
			},
		}
	default:
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Inspect the selected slice for more context.",
				"reason":      "This gives the most direct explanation for the current batch state.",
			},
			{
				"kind":        "summarize",
				"status":      "pending",
				"command":     "iket proposal batch blocked" + selectorFlags,
				"description": "Use grouped blocker counts if you need a broader blocked summary.",
				"reason":      "Blocked summaries help spot dominant failure modes across the slice.",
			},
		}
	}
	for i := range steps {
		steps[i]["step_index"] = fmt.Sprintf("%d", i)
		if i == 0 {
			steps[i]["status"] = "current"
			continue
		}
		if strings.TrimSpace(steps[i]["status"]) == "" {
			steps[i]["status"] = "pending"
		}
	}
	return steps
}

func buildProposalBatchPlanState(affectedCount int, steps []map[string]string) (string, int, map[string]string) {
	if affectedCount == 0 || len(steps) == 0 {
		return "empty", -1, nil
	}
	for i, step := range steps {
		if strings.TrimSpace(step["status"]) == "current" {
			return "pending", i, step
		}
	}
	return "pending", 0, steps[0]
}

func buildProposalBatchExecutionHints(nextAction string, filters map[string]interface{}, suggestedCommand string) map[string]interface{} {
	selectorFlags := proposalBatchSelectorFlags(filters)
	hints := map[string]interface{}{
		"ready_to_execute":   false,
		"requires_reviewer":  false,
		"execution_mode":     "inspection",
		"recommended_action": strings.TrimSpace(nextAction),
		"next_command":       suggestedCommand,
		"dry_run_command":    "",
		"execute_command":    "",
	}
	switch nextAction {
	case "apply":
		hints["ready_to_execute"] = true
		hints["requires_reviewer"] = true
		hints["execution_mode"] = "mutation"
		hints["recommended_action"] = "apply"
		hints["dry_run_command"] = "iket proposal batch act --action apply --dry-run" + selectorFlags
		hints["execute_command"] = "iket proposal batch act --action apply" + selectorFlags
	case "needs_approval":
		hints["ready_to_execute"] = true
		hints["requires_reviewer"] = true
		hints["execution_mode"] = "mutation"
		hints["recommended_action"] = "approve"
		hints["dry_run_command"] = "iket proposal batch act --action approve --dry-run" + selectorFlags
		hints["execute_command"] = "iket proposal batch act --action approve" + selectorFlags
	case "needs_schedule":
		hints["recommended_action"] = "inspect_schedule_constraints"
		hints["next_command"] = "iket proposal batch blocked" + selectorFlags
	case "needs_verification":
		hints["recommended_action"] = "inspect_verification_constraints"
		hints["next_command"] = "iket proposal batch explain" + selectorFlags
	default:
		hints["recommended_action"] = "inspect"
		if strings.TrimSpace(selectorFlags) == "" {
			hints["next_command"] = "iket proposal batch explain"
		} else {
			hints["next_command"] = "iket proposal batch explain" + selectorFlags
		}
	}
	return hints
}

func loadProposalQueueDigest(environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) ([]byte, error) {
	if readyOnly && blockedOnly {
		return nil, fmt.Errorf("--ready-only and --blocked-only cannot be used together")
	}
	queuePath := "/api/v1/proposals/queue"
	queuePath = appendQueryParam(queuePath, "environment", environment)
	queuePath = appendQueryParam(queuePath, "status", status)
	queuePath = appendQueryParam(queuePath, "next_action", nextAction)
	queuePath = appendQueryParam(queuePath, "urgency", urgency)
	if readyOnly {
		queuePath = appendQueryParam(queuePath, "ready", "true")
	}
	if blockedOnly {
		queuePath = appendQueryParam(queuePath, "ready", "false")
	}
	if limit > 0 {
		queuePath = appendQueryParam(queuePath, "limit", fmt.Sprintf("%d", limit))
	}
	queueResp, err := apiClient.Do("GET", queuePath, nil)
	if err != nil {
		return nil, err
	}

	blockedPath := "/api/v1/proposals/queue/blocked-report"
	blockedPath = appendQueryParam(blockedPath, "environment", environment)
	blockedPath = appendQueryParam(blockedPath, "status", status)
	blockedResp, err := apiClient.Do("GET", blockedPath, nil)
	if err != nil {
		return nil, err
	}

	return buildProposalQueueDigest(queueResp, blockedResp)
}

func writeStructuredOutputFile(outputPath string, payload []byte, label string) error {
	var content interface{}
	if err := json.Unmarshal(payload, &content); err != nil {
		return fmt.Errorf("failed to decode %s: %w", label, err)
	}
	var (
		output []byte
		err    error
	)
	if strings.HasSuffix(strings.ToLower(outputPath), ".yaml") || strings.HasSuffix(strings.ToLower(outputPath), ".yml") {
		output, err = yaml.Marshal(content)
		if err != nil {
			return fmt.Errorf("failed to encode %s as yaml: %w", label, err)
		}
	} else {
		output, err = json.MarshalIndent(content, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode %s as json: %w", label, err)
		}
	}
	if err := os.WriteFile(outputPath, output, 0644); err != nil {
		return fmt.Errorf("failed to write %s export: %w", label, err)
	}
	return nil
}

func buildProposalBatchMutationPath(dryRun bool, action, reviewer, reviewNote, environment, status, nextAction, urgency string, limit int) (string, error) {
	action = strings.TrimSpace(strings.ToLower(action))
	var path string
	switch action {
	case "approve":
		path = appendMutationOptions("/api/v1/proposals/queue/approve-ready", dryRun)
	case "apply":
		path = appendMutationOptions("/api/v1/proposals/queue/apply-ready", dryRun)
	default:
		return "", fmt.Errorf("--action must be approve or apply")
	}
	path = appendProposalReviewOptions(path, reviewer, reviewNote)
	path = appendQueryParam(path, "environment", environment)
	path = appendQueryParam(path, "status", status)
	path = appendQueryParam(path, "next_action", nextAction)
	path = appendQueryParam(path, "urgency", urgency)
	if limit > 0 {
		path = appendQueryParam(path, "limit", fmt.Sprintf("%d", limit))
	}
	return path, nil
}

func validateProposalBatchActOptions(action, view, outputPath string) (string, string, error) {
	action = strings.TrimSpace(strings.ToLower(action))
	view = strings.TrimSpace(strings.ToLower(view))
	switch action {
	case "approve", "apply", "blocked", "explain":
		return action, view, nil
	case "export":
		if strings.TrimSpace(outputPath) == "" {
			return "", "", fmt.Errorf("--output is required when --action export")
		}
		if view == "" {
			view = "queue"
		}
		return action, view, nil
	default:
		return "", "", fmt.Errorf("--action must be approve, apply, blocked, explain, or export")
	}
}

func executeProposalBatchAction(action, view, outputPath, reviewer, reviewNote, environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int, dryRun bool) error {
	normalizedAction, normalizedView, err := validateProposalBatchActOptions(action, view, outputPath)
	if err != nil {
		return err
	}
	switch normalizedAction {
	case "approve", "apply":
		path, err := buildProposalBatchMutationPath(dryRun, normalizedAction, reviewer, reviewNote, environment, status, nextAction, urgency, limit)
		if err != nil {
			return err
		}
		resp, err := apiClient.Do("POST", path, nil)
		if err != nil {
			return err
		}
		printResponse(resp)
		return nil
	case "blocked", "explain":
		payload, _, err := loadProposalBatchView(normalizedAction, environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return err
		}
		printResponse(payload)
		return nil
	case "export":
		payload, label, err := loadProposalBatchView(normalizedView, environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return err
		}
		if err := writeStructuredOutputFile(outputPath, payload, label); err != nil {
			return err
		}
		fmt.Printf("Exported %s to %s\n", label, outputPath)
		return nil
	default:
		return fmt.Errorf("unsupported batch action %q", normalizedAction)
	}
}

func buildProposalQueuePath(environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) (string, error) {
	if readyOnly && blockedOnly {
		return "", fmt.Errorf("--ready-only and --blocked-only cannot be used together")
	}
	path := "/api/v1/proposals/queue"
	path = appendQueryParam(path, "environment", environment)
	path = appendQueryParam(path, "status", status)
	path = appendQueryParam(path, "next_action", nextAction)
	path = appendQueryParam(path, "urgency", urgency)
	if readyOnly {
		path = appendQueryParam(path, "ready", "true")
	}
	if blockedOnly {
		path = appendQueryParam(path, "ready", "false")
	}
	if limit > 0 {
		path = appendQueryParam(path, "limit", fmt.Sprintf("%d", limit))
	}
	return path, nil
}

func loadProposalBatchView(view, environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) ([]byte, string, error) {
	view = strings.TrimSpace(strings.ToLower(view))
	switch view {
	case "", "queue":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		return resp, "proposal batch queue", nil
	case "digest":
		resp, err := loadProposalQueueDigest(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		return resp, "proposal batch digest", nil
	case "blocked":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		blocked, err := buildProposalBatchBlockedView(resp)
		if err != nil {
			return nil, "", err
		}
		return blocked, "proposal batch blocked report", nil
	case "explain":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		explain, err := buildProposalBatchExplainView(resp)
		if err != nil {
			return nil, "", err
		}
		return explain, "proposal batch explanation", nil
	default:
		return nil, "", fmt.Errorf("--view must be queue, digest, blocked, or explain")
	}
}

func initNotificationCmd(rootCmd *cobra.Command) {
	var (
		notificationEvent    string
		notificationProposal string
		notificationWebhook  string
		notificationSuccess  string
		notificationLimit    int
	)
	notificationCmd := &cobra.Command{
		Use:   "notification",
		Short: "Notification delivery history and replay",
	}

	deliveriesCmd := &cobra.Command{
		Use:   "deliveries",
		Short: "List notification delivery history",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/notifications/deliveries"
			path = appendQueryParam(path, "event", notificationEvent)
			path = appendQueryParam(path, "proposal_id", notificationProposal)
			path = appendQueryParam(path, "webhook", notificationWebhook)
			path = appendQueryParam(path, "success", notificationSuccess)
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	deliveriesCmd.Flags().StringVar(&notificationEvent, "event", "", "Filter notification deliveries by event name")
	deliveriesCmd.Flags().StringVar(&notificationProposal, "proposal", "", "Filter notification deliveries by proposal id")
	deliveriesCmd.Flags().StringVar(&notificationWebhook, "webhook", "", "Filter notification deliveries by webhook name or URL")
	deliveriesCmd.Flags().StringVar(&notificationSuccess, "success", "", "Filter notification deliveries by success state: true or false")
	notificationCmd.AddCommand(deliveriesCmd)

	notificationCmd.AddCommand(&cobra.Command{
		Use:   "show [id]",
		Short: "Show a recorded notification delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/notifications/deliveries/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	notificationCmd.AddCommand(&cobra.Command{
		Use:   "replay [id]",
		Short: "Replay a recorded notification delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/notifications/deliveries/"+url.PathEscape(args[0])+"/replay", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	replayFailedCmd := &cobra.Command{
		Use:   "replay-failed",
		Short: "Replay failed notification deliveries, optionally filtered",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/notifications/deliveries/replay-failed"
			path = appendQueryParam(path, "event", notificationEvent)
			path = appendQueryParam(path, "proposal_id", notificationProposal)
			path = appendQueryParam(path, "webhook", notificationWebhook)
			if notificationLimit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", notificationLimit))
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	replayFailedCmd.Flags().StringVar(&notificationEvent, "event", "", "Replay only failed deliveries for this event")
	replayFailedCmd.Flags().StringVar(&notificationProposal, "proposal", "", "Replay only failed deliveries for this proposal id")
	replayFailedCmd.Flags().StringVar(&notificationWebhook, "webhook", "", "Replay only failed deliveries for this webhook name or URL")
	replayFailedCmd.Flags().IntVar(&notificationLimit, "limit", 0, "Replay at most this many failed deliveries")
	notificationCmd.AddCommand(replayFailedCmd)

	rootCmd.AddCommand(notificationCmd)
}
