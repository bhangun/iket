package main

import "github.com/spf13/cobra"

func initPluginCmd(rootCmd *cobra.Command) {
	pluginCmd := &cobra.Command{
		Use:   "plugin",
		Short: "Plugin management",
	}

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/plugins", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "enable [name]",
		Short: "Enable a plugin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/plugins/"+args[0]+"/enable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "disable [name]",
		Short: "Disable a plugin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/plugins/"+args[0]+"/disable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(pluginCmd)
}
