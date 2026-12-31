package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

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
