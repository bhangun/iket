package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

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
