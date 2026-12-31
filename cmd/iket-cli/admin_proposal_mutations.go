package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

// proposalMutationOptions keeps shared flag values connected across proposal
// mutation commands while allowing their registration to live outside admin.go.
type proposalMutationOptions struct {
	reviewer *string
	reviewNote *string
	proposer *string
	environment *string
	notBefore *string
	canaryServices *[]string
	canaryRoutes *[]string
	canaryHeaders *[]string
	canaryPercent *int
	canarySteps *[]int
	canaryMinRequests *int
	canaryMaxErrorRate *float64
	canaryMaxP95Latency *string
	canaryAuto *bool
	canaryAutoInterval *string
	canaryAutoReviewer *string
}

func addProposalMutationCommands(proposalCmd *cobra.Command, options proposalMutationOptions) {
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
			path = appendCanaryOptions(path, *options.canaryServices, *options.canaryRoutes)
			path = appendCanaryHeaderOptions(path, *options.canaryHeaders)
			path = appendCanaryPercentOption(path, *options.canaryPercent)
			path = appendCanaryStepOptions(path, *options.canarySteps)
			path = appendCanaryGuardOptions(path, *options.canaryMinRequests, *options.canaryMaxErrorRate, *options.canaryMaxP95Latency)
			path = appendCanaryAutoOptions(path, *options.canaryAuto, *options.canaryAutoInterval, *options.canaryAutoReviewer)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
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
			path = appendProposalPromoteOptions(path, *options.proposer, *options.environment, *options.notBefore)
			path = appendCanaryOptions(path, *options.canaryServices, *options.canaryRoutes)
			path = appendCanaryHeaderOptions(path, *options.canaryHeaders)
			path = appendCanaryPercentOption(path, *options.canaryPercent)
			path = appendCanaryStepOptions(path, *options.canarySteps)
			path = appendCanaryGuardOptions(path, *options.canaryMinRequests, *options.canaryMaxErrorRate, *options.canaryMaxP95Latency)
			path = appendCanaryAutoOptions(path, *options.canaryAuto, *options.canaryAutoInterval, *options.canaryAutoReviewer)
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
			path = appendProposalReviewOptions(path, *options.reviewer, *options.reviewNote)
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	applyCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when approving or applying a proposal")
	applyCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when approving or applying a proposal")
	approveCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when approving a proposal")
	approveCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when approving a proposal")
	promoteCmd.Flags().StringVar(options.proposer, "proposer", "", "Identity to record as the creator of the promoted proposal")
	promoteCmd.Flags().StringVar(options.environment, "env", "", "Environment name for the promoted proposal, such as staging or prod")
	promoteCmd.Flags().StringVar(options.notBefore, "not-before", "", "Do not allow the promoted proposal to apply before this RFC3339 timestamp")
	promoteCmd.Flags().StringSliceVar(options.canaryServices, "canary-service", nil, "Optional service names to include in the promoted canary rollout")
	promoteCmd.Flags().StringSliceVar(options.canaryRoutes, "canary-route", nil, "Optional route selectors to include in the promoted canary rollout")
	promoteCmd.Flags().StringSliceVar(options.canaryHeaders, "canary-header", nil, "Optional header matchers to include in the promoted canary rollout, for example X-Iket-Canary=identity-v2")
	promoteCmd.Flags().IntVar(options.canaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	promoteCmd.Flags().IntSliceVar(options.canarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	promoteCmd.Flags().IntVar(options.canaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	promoteCmd.Flags().Float64Var(options.canaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	promoteCmd.Flags().StringVar(options.canaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	promoteCmd.Flags().BoolVar(options.canaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	promoteCmd.Flags().StringVar(options.canaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	promoteCmd.Flags().StringVar(options.canaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	expandCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when expanding an active canary rollout")
	expandCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when expanding an active canary rollout")
	expandCmd.Flags().StringSliceVar(options.canaryServices, "canary-service", nil, "Additional service names to include in the canary rollout")
	expandCmd.Flags().StringSliceVar(options.canaryRoutes, "canary-route", nil, "Additional route selectors to include in the canary rollout")
	expandCmd.Flags().StringSliceVar(options.canaryHeaders, "canary-header", nil, "Additional header matchers to include in the canary rollout, for example X-Iket-Canary=identity-v2")
	expandCmd.Flags().IntVar(options.canaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	expandCmd.Flags().IntSliceVar(options.canarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	expandCmd.Flags().IntVar(options.canaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	expandCmd.Flags().Float64Var(options.canaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	expandCmd.Flags().StringVar(options.canaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	expandCmd.Flags().BoolVar(options.canaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	expandCmd.Flags().StringVar(options.canaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	expandCmd.Flags().StringVar(options.canaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	advanceCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when advancing an active canary rollout")
	advanceCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when advancing an active canary rollout")
	reconcileCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when reconciling an active canary rollout")
	reconcileCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when reconciling an active canary rollout")
	completeCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when completing an active canary rollout")
	completeCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when completing an active canary rollout")
	rejectCmd.Flags().StringVar(options.reviewer, "reviewer", "", "Reviewer identity to record when rejecting a proposal")
	rejectCmd.Flags().StringVar(options.reviewNote, "review-note", "", "Reviewer note to record when rejecting a proposal")

	proposalCmd.AddCommand(approveCmd)
	proposalCmd.AddCommand(applyCmd)
	canaryCmd.AddCommand(advanceCmd)
	canaryCmd.AddCommand(reconcileCmd)
	canaryCmd.AddCommand(expandCmd)
	canaryCmd.AddCommand(completeCmd)
	proposalCmd.AddCommand(canaryCmd)
	proposalCmd.AddCommand(promoteCmd)
	proposalCmd.AddCommand(rejectCmd)
}
