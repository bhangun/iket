package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func initClientCmd(rootCmd *cobra.Command) {
	clientCmd := &cobra.Command{
		Use:   "client",
		Short: "Client app management (API Keys)",
	}

	clientCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List client apps",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/clients", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	clientCmd.AddCommand(&cobra.Command{
		Use:   "get [key-or-fingerprint]",
		Short: "Get one redacted client app profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/clients/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	var (
		clientName        string
		clientKey         string
		clientGenerateKey bool
		clientGroup       string
		clientScopes      []string
		clientTags        []string
		updateName        string
		updateGroup       string
		updateScopes      []string
		updateTags        []string
		rotateKey         string
		rotateGenerateKey bool
	)

	addCmd := &cobra.Command{
		Use:   "add [id]",
		Short: "Add a client app",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(clientKey) != "" && clientGenerateKey {
				return fmt.Errorf("--key cannot be combined with --generate-key")
			}
			id := args[0]
			payload := map[string]interface{}{
				"id":           id,
				"name":         clientName,
				"key":          clientKey,
				"generate_key": clientGenerateKey || strings.TrimSpace(clientKey) == "",
				"group":        clientGroup,
				"scopes":       clientScopes,
				"tags":         clientTags,
			}
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/clients", false), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	addCmd.Flags().StringVar(&clientName, "name", "", "Display name of the client")
	addCmd.Flags().StringVar(&clientKey, "key", "", "Bring your own API key for the client; omitted by default to let Iket generate one")
	addCmd.Flags().BoolVar(&clientGenerateKey, "generate-key", false, "Generate an API key on the server (default when --key is omitted)")
	addCmd.Flags().StringVar(&clientGroup, "group", "", "Group for the client")
	addCmd.Flags().StringSliceVar(&clientScopes, "scopes", []string{}, "Scopes for the client (comma separated)")
	addCmd.Flags().StringSliceVar(&clientTags, "tags", []string{}, "Tags for the client (comma separated)")

	clientCmd.AddCommand(addCmd)

	updateCmd := &cobra.Command{
		Use:   "update [key-or-fingerprint]",
		Short: "Update a client app profile without rotating its API key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload := map[string]interface{}{}
			if cmd.Flags().Changed("name") {
				payload["name"] = updateName
			}
			if cmd.Flags().Changed("group") {
				payload["group"] = updateGroup
			}
			if cmd.Flags().Changed("scopes") {
				payload["scopes"] = updateScopes
			}
			if cmd.Flags().Changed("tags") {
				payload["tags"] = updateTags
			}
			if len(payload) == 0 {
				return fmt.Errorf("provide at least one profile field: --name, --group, --scopes, or --tags")
			}
			resp, err := apiClient.Do("PATCH", appendMutationOptions("/api/v1/clients/"+url.PathEscape(args[0]), false), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	updateCmd.Flags().StringVar(&updateName, "name", "", "Display name of the client")
	updateCmd.Flags().StringVar(&updateGroup, "group", "", "Group for the client")
	updateCmd.Flags().StringSliceVar(&updateScopes, "scopes", []string{}, "Scopes for the client (comma separated); pass an empty value to clear")
	updateCmd.Flags().StringSliceVar(&updateTags, "tags", []string{}, "Tags for the client (comma separated); pass an empty value to clear")

	clientCmd.AddCommand(updateCmd)

	rotateCmd := &cobra.Command{
		Use:   "rotate [key-or-fingerprint]",
		Short: "Rotate a client API key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(rotateKey) != "" && rotateGenerateKey {
				return fmt.Errorf("--key cannot be combined with --generate-key")
			}
			payload := map[string]interface{}{
				"key":          rotateKey,
				"generate_key": rotateGenerateKey || strings.TrimSpace(rotateKey) == "",
			}
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/clients/"+url.PathEscape(args[0])+"/rotate", false), payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	rotateCmd.Flags().StringVar(&rotateKey, "key", "", "Bring your own replacement API key; omitted by default to let Iket generate one")
	rotateCmd.Flags().BoolVar(&rotateGenerateKey, "generate-key", false, "Generate the replacement API key on the server (default when --key is omitted)")

	clientCmd.AddCommand(rotateCmd)

	clientCmd.AddCommand(&cobra.Command{
		Use:   "enable [key-or-fingerprint]",
		Short: "Enable a suspended client app",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/clients/"+url.PathEscape(args[0])+"/enable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	clientCmd.AddCommand(&cobra.Command{
		Use:   "disable [key-or-fingerprint]",
		Short: "Suspend a client app without deleting its key metadata",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/clients/"+url.PathEscape(args[0])+"/disable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	clientCmd.AddCommand(&cobra.Command{
		Use:   "delete [key-or-fingerprint]",
		Short: "Delete a client app by key or fingerprint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", appendMutationOptions("/api/v1/clients/"+url.PathEscape(args[0]), false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(clientCmd)
}

