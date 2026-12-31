package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

func addProposalListCommand(proposalCmd *cobra.Command) {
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
}

func addProposalDetailReadCommands(proposalCmd *cobra.Command) {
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
}
