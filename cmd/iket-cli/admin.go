package main

import (
	"github.com/spf13/cobra"
	"strings"
)

var gatewayPolicyHitsWindow string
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
var gatewayRoutePolicyPath string
var gatewayRoutePolicyMethod string
var gatewayRoutePolicyHeaders []string
var gatewayRoutePolicyBucketKey string
var gatewayRoutePolicyDiffFromPath string
var gatewayRoutePolicyDiffFromMethod string
var gatewayRoutePolicyDiffFromHeaders []string
var gatewayRoutePolicyDiffFromBucketKey string
var gatewayRoutePolicyDiffToPath string
var gatewayRoutePolicyDiffToMethod string
var gatewayRoutePolicyDiffToHeaders []string
var gatewayRoutePolicyDiffToBucketKey string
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
var gatewayLimitClassDigestAssertionGroupPresetExplainName string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles []string
var gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets []string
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

func initGatewayAdminCmds(rootCmd *cobra.Command) {
	gatewayCmd, _, err := rootCmd.Find([]string{"gateway"})
	if err != nil || gatewayCmd == nil {
		return
	}

	registerGatewayOverviewCommands(gatewayCmd)
	registerGatewayDigestProfileCommands(gatewayCmd)
	registerGatewayDigestPresetCommands(gatewayCmd)
	registerGatewayLimitCommands(gatewayCmd)
	registerGatewayPolicyCommands(gatewayCmd)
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

	addProposalListCommand(proposalCmd)

	addProposalQueueAndBatchCommands(proposalCmd, proposalQueueCommandOptions{
		environment: &proposalEnv,
		status: &proposalQueueStatus,
		nextAction: &proposalQueueNextAction,
		urgency: &proposalQueueUrgency,
		readyOnly: &proposalQueueReadyOnly,
		blockedOnly: &proposalQueueBlockedOnly,
		limit: &proposalQueueLimit,
		reviewer: &proposalReviewer,
		reviewNote: &proposalReviewNote,
		batchAction: &proposalBatchAction,
		batchView: &proposalBatchView,
		batchOutput: &proposalBatchOutput,
		dryRun: &dryRun,
	})

	addProposalDetailReadCommands(proposalCmd)

	addProposalMutationCommands(proposalCmd, proposalMutationOptions{
		reviewer: &proposalReviewer,
		reviewNote: &proposalReviewNote,
		proposer: &proposalProposer,
		environment: &proposalEnv,
		notBefore: &proposalNotBefore,
		canaryServices: &proposalCanaryServices,
		canaryRoutes: &proposalCanaryRoutes,
		canaryHeaders: &proposalCanaryHeaders,
		canaryPercent: &proposalCanaryPercent,
		canarySteps: &proposalCanarySteps,
		canaryMinRequests: &proposalCanaryMinRequests,
		canaryMaxErrorRate: &proposalCanaryMaxErrorRate,
		canaryMaxP95Latency: &proposalCanaryMaxP95Latency,
		canaryAuto: &proposalCanaryAuto,
		canaryAutoInterval: &proposalCanaryAutoInterval,
		canaryAutoReviewer: &proposalCanaryAutoReviewer,
	})

	rootCmd.AddCommand(proposalCmd)
}
