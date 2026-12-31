package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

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
