package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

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
