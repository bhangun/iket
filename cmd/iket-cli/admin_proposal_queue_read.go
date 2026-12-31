package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func addProposalQueueReadCommands(proposalCmd *cobra.Command, options proposalQueueCommandOptions) {
	queueCmd := &cobra.Command{
		Use:   "queue",
		Short: "Show proposals with readiness summaries and current blockers",
	}
	queueCmd.Flags().StringVar(options.environment, "env", "", "Filter queue entries to one environment")
	queueCmd.Flags().StringVar(options.status, "status", "", "Filter queue entries to one proposal status")
	queueCmd.Flags().StringVar(options.nextAction, "next-action", "", "Filter queue entries to one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	queueCmd.Flags().StringVar(options.urgency, "urgency", "", "Filter queue entries to one urgency level: fresh, aging, or overdue")
	queueCmd.Flags().BoolVar(options.readyOnly, "ready-only", false, "Only include proposals ready to apply")
	queueCmd.Flags().BoolVar(options.blockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	queueCmd.Flags().IntVar(options.limit, "limit", 0, "Limit the number of queue entries returned")
	queueCmd.RunE = func(cmd *cobra.Command, args []string) error {
		if *options.readyOnly && *options.blockedOnly {
			return fmt.Errorf("--ready-only and --blocked-only cannot be used together")
		}
		path := "/api/v1/proposals/queue"
		path = appendQueryParam(path, "environment", *options.environment)
		path = appendQueryParam(path, "status", *options.status)
		path = appendQueryParam(path, "next_action", *options.nextAction)
		path = appendQueryParam(path, "urgency", *options.urgency)
		if *options.readyOnly {
			path = appendQueryParam(path, "ready", "true")
		}
		if *options.blockedOnly {
			path = appendQueryParam(path, "ready", "false")
		}
		if *options.limit > 0 {
			path = appendQueryParam(path, "limit", fmt.Sprintf("%d", *options.limit))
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
			digest, err := loadProposalQueueDigest(*options.environment, *options.status, *options.nextAction, *options.urgency, *options.readyOnly, *options.blockedOnly, *options.limit)
			if err != nil {
				return err
			}
			printResponse(digest)
			return nil
		},
	}
	digestCmd.Flags().StringVar(options.environment, "env", "", "Only include proposals in one environment")
	digestCmd.Flags().StringVar(options.status, "status", "", "Only include proposals in one status")
	digestCmd.Flags().StringVar(options.nextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	digestCmd.Flags().StringVar(options.urgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	digestCmd.Flags().BoolVar(options.readyOnly, "ready-only", false, "Only include proposals ready to apply")
	digestCmd.Flags().BoolVar(options.blockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	digestCmd.Flags().IntVar(options.limit, "limit", 0, "Limit the number of queue entries used for the digest")
	proposalCmd.AddCommand(digestCmd)

	exportDigestCmd := &cobra.Command{
		Use:   "export-digest [file]",
		Short: "Export the compact rollout digest to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			digest, err := loadProposalQueueDigest(*options.environment, *options.status, *options.nextAction, *options.urgency, *options.readyOnly, *options.blockedOnly, *options.limit)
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
	exportDigestCmd.Flags().StringVar(options.environment, "env", "", "Only include proposals in one environment")
	exportDigestCmd.Flags().StringVar(options.status, "status", "", "Only include proposals in one status")
	exportDigestCmd.Flags().StringVar(options.nextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	exportDigestCmd.Flags().StringVar(options.urgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	exportDigestCmd.Flags().BoolVar(options.readyOnly, "ready-only", false, "Only include proposals ready to apply")
	exportDigestCmd.Flags().BoolVar(options.blockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	exportDigestCmd.Flags().IntVar(options.limit, "limit", 0, "Limit the number of queue entries used for the digest")
	proposalCmd.AddCommand(exportDigestCmd)

	notifyDigestCmd := &cobra.Command{
		Use:   "notify-digest",
		Short: "Emit proposal queue digest notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := buildProposalQueuePath(*options.environment, *options.status, *options.nextAction, *options.urgency, *options.readyOnly, *options.blockedOnly, *options.limit)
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
	notifyDigestCmd.Flags().StringVar(options.environment, "env", "", "Only include proposals in one environment")
	notifyDigestCmd.Flags().StringVar(options.status, "status", "", "Only include proposals in one status")
	notifyDigestCmd.Flags().StringVar(options.nextAction, "next-action", "", "Only include proposals with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	notifyDigestCmd.Flags().StringVar(options.urgency, "urgency", "", "Only include proposals with one urgency level: fresh, aging, or overdue")
	notifyDigestCmd.Flags().BoolVar(options.readyOnly, "ready-only", false, "Only include proposals ready to apply")
	notifyDigestCmd.Flags().BoolVar(options.blockedOnly, "blocked-only", false, "Only include proposals that still have blockers")
	notifyDigestCmd.Flags().IntVar(options.limit, "limit", 0, "Limit the number of queue entries used for the digest notification")
	proposalCmd.AddCommand(notifyDigestCmd)

	blockedReportCmd := &cobra.Command{
		Use:   "blocked-report",
		Short: "Summarize blocked proposals by blocker reason",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/proposals/queue/blocked-report"
			path = appendQueryParam(path, "environment", *options.environment)
			path = appendQueryParam(path, "status", *options.status)
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	blockedReportCmd.Flags().StringVar(options.environment, "env", "", "Only include blocked proposals in one environment")
	blockedReportCmd.Flags().StringVar(options.status, "status", "", "Only include blocked proposals in one status")
	proposalCmd.AddCommand(blockedReportCmd)

	exportQueueCmd := &cobra.Command{
		Use:   "export-queue [file]",
		Short: "Export the proposal queue to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if *options.readyOnly && *options.blockedOnly {
				return fmt.Errorf("--ready-only and --blocked-only cannot be used together")
			}
			path := "/api/v1/proposals/queue"
			path = appendQueryParam(path, "environment", *options.environment)
			path = appendQueryParam(path, "status", *options.status)
			path = appendQueryParam(path, "next_action", *options.nextAction)
			path = appendQueryParam(path, "urgency", *options.urgency)
			if *options.readyOnly {
				path = appendQueryParam(path, "ready", "true")
			}
			if *options.blockedOnly {
				path = appendQueryParam(path, "ready", "false")
			}
			if *options.limit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", *options.limit))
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
	exportQueueCmd.Flags().StringVar(options.environment, "env", "", "Only include queue entries in one environment")
	exportQueueCmd.Flags().StringVar(options.status, "status", "", "Only include queue entries in one status")
	exportQueueCmd.Flags().StringVar(options.nextAction, "next-action", "", "Only include queue entries with one next action such as apply, needs_approval, needs_schedule, or needs_verification")
	exportQueueCmd.Flags().StringVar(options.urgency, "urgency", "", "Only include queue entries with one urgency level: fresh, aging, or overdue")
	exportQueueCmd.Flags().BoolVar(options.readyOnly, "ready-only", false, "Only export proposals ready to apply")
	exportQueueCmd.Flags().BoolVar(options.blockedOnly, "blocked-only", false, "Only export proposals that still have blockers")
	exportQueueCmd.Flags().IntVar(options.limit, "limit", 0, "Limit the number of queue entries exported")
	proposalCmd.AddCommand(exportQueueCmd)

	exportBlockedCmd := &cobra.Command{
		Use:   "export-blocked [file]",
		Short: "Export the blocked proposal report to a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/proposals/queue/blocked-report"
			path = appendQueryParam(path, "environment", *options.environment)
			path = appendQueryParam(path, "status", *options.status)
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
	exportBlockedCmd.Flags().StringVar(options.environment, "env", "", "Only include blocked proposals in one environment")
	exportBlockedCmd.Flags().StringVar(options.status, "status", "", "Only include blocked proposals in one status")
	proposalCmd.AddCommand(exportBlockedCmd)

}
