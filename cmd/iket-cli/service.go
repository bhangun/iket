package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

func initServiceCmd(rootCmd *cobra.Command) {
	serviceCmd := &cobra.Command{
		Use:   "service",
		Short: "Service management",
	}

	serviceCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List services",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/services", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	// Add Wizard-based Create and Set
	initServiceWizard(serviceCmd)
	initServiceSet(serviceCmd)

	var (
		applyReplace        bool
		applyMerge          bool
		proposeReplace      bool
		proposeMerge        bool
		proposer            string
		environment         string
		notBefore           string
		canaryServices      []string
		canaryRoutes        []string
		canaryHeaders       []string
		canaryPercent       int
		canarySteps         []int
		canaryMinRequests   int
		canaryMaxErrorRate  float64
		canaryMaxP95Latency string
		canaryAuto          bool
		canaryAutoInterval  string
		canaryAutoReviewer  string
		diffReplace         bool
		diffMerge           bool
	)
	applyCmd := &cobra.Command{
		Use:   "apply [file]",
		Short: "Apply services from a file to the remote gateway",
		Long:  "Apply a full service definition file to the remote gateway. Use --replace to replace the entire remote services set, or --merge to merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if applyReplace && applyMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if applyReplace {
				strategy = "replace"
			}
			if applyMerge {
				strategy = "merge"
			}
			return runPush(args[0], "/api/v1/services", strategy)
		},
	}
	applyCmd.Flags().BoolVar(&applyReplace, "replace", false, "Replace the entire remote services set with the file contents")
	applyCmd.Flags().BoolVar(&applyMerge, "merge", false, "Merge the file contents into the current remote services set")
	serviceCmd.AddCommand(applyCmd)

	proposeCmd := &cobra.Command{
		Use:   "propose [file]",
		Short: "Create a pending service proposal from a file",
		Long:  "Create a pending proposal instead of applying a service definition file immediately. Use --replace to propose replacing the entire remote services set, or --merge to propose a merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if proposeReplace && proposeMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if proposeReplace {
				strategy = "replace"
			}
			if proposeMerge {
				strategy = "merge"
			}
			return runPushWithMode(args[0], "/api/v1/services", strategy, false, true, proposer, environment, notBefore, canaryServices, canaryRoutes, canaryHeaders, canaryPercent, canarySteps, canaryMinRequests, canaryMaxErrorRate, canaryMaxP95Latency, canaryAuto, canaryAutoInterval, canaryAutoReviewer)
		},
	}
	proposeCmd.Flags().BoolVar(&proposeReplace, "replace", false, "Create a proposal for replacing the entire remote services set")
	proposeCmd.Flags().BoolVar(&proposeMerge, "merge", false, "Create a proposal for merging into the current remote services set")
	proposeCmd.Flags().StringVar(&proposer, "proposer", "", "Identity to record as the proposal creator")
	proposeCmd.Flags().StringVar(&environment, "env", "", "Environment name to record on the proposal, such as staging or prod")
	proposeCmd.Flags().StringVar(&notBefore, "not-before", "", "Do not allow proposal apply before this RFC3339 timestamp")
	proposeCmd.Flags().StringSliceVar(&canaryServices, "canary-service", nil, "Optional service names to apply first during canary rollout")
	proposeCmd.Flags().StringSliceVar(&canaryRoutes, "canary-route", nil, "Optional route selectors to apply first during canary rollout, for example identity:/auth/{rest:.*}")
	proposeCmd.Flags().StringSliceVar(&canaryHeaders, "canary-header", nil, "Optional header matchers to activate canary routes, for example X-Iket-Canary=identity-v2")
	proposeCmd.Flags().IntVar(&canaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	proposeCmd.Flags().IntSliceVar(&canarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	proposeCmd.Flags().IntVar(&canaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	proposeCmd.Flags().Float64Var(&canaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	proposeCmd.Flags().StringVar(&canaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	proposeCmd.Flags().BoolVar(&canaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	proposeCmd.Flags().StringVar(&canaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	proposeCmd.Flags().StringVar(&canaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	serviceCmd.AddCommand(proposeCmd)

	diffCmd := &cobra.Command{
		Use:   "diff [file]",
		Short: "Preview service changes without applying them",
		Long:  "Preview how a service definition file would change the remote gateway. Use --replace to preview a full remote service replacement, or --merge to preview a merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if diffReplace && diffMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if diffReplace {
				strategy = "replace"
			}
			if diffMerge {
				strategy = "merge"
			}
			return runPushWithOptions(args[0], "/api/v1/services", strategy, true)
		},
	}
	diffCmd.Flags().BoolVar(&diffReplace, "replace", false, "Preview replacing the entire remote services set with the file contents")
	diffCmd.Flags().BoolVar(&diffMerge, "merge", false, "Preview merging the file contents into the current remote services set")
	serviceCmd.AddCommand(diffCmd)

	serviceCmd.AddCommand(&cobra.Command{
		Use:   "delete [name]",
		Short: "Delete a service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", appendMutationOptions("/api/v1/services/"+args[0], false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(serviceCmd)
}
