package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

func initCertRemoteCmds(rootCmd *cobra.Command) {
	certCmd, _, err := rootCmd.Find([]string{"cert"})
	if err != nil || certCmd == nil {
		return
	}

	certCmd.AddCommand(&cobra.Command{
		Use:   "list-remote",
		Short: "List certificates on the remote gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/certificates", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	uploadCmd := &cobra.Command{
		Use:   "upload [file]",
		Short: "Upload certificate metadata or payload to the remote gateway",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := loadStructuredFile(args[0])
			if err != nil {
				return err
			}
			resp, err := apiClient.Do("POST", "/api/v1/certificates", payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	certCmd.AddCommand(uploadCmd)

	certCmd.AddCommand(&cobra.Command{
		Use:   "delete-remote [id]",
		Short: "Delete a remote certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", "/api/v1/certificates/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}
