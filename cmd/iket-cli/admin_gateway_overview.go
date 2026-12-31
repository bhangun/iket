package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayOverviewCommands(gatewayCmd *cobra.Command) {
	registerGatewayTelemetryCommands(gatewayCmd)
gatewayCmd.AddCommand(&cobra.Command{
		Use:   "metrics",
		Short: "Get gateway metrics snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/metrics", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "system",
		Short: "Get system metrics snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/metrics/system", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "backends",
		Short: "Get backend health and failover state",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/backends", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	routePolicyCmd := &cobra.Command{
		Use:   "route-policy",
		Short: "Inspect the resolved AI guardrails and preset stack for a matched route",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayRoutePolicyPath) == "" {
				return fmt.Errorf("--path is required")
			}
			values := url.Values{}
			values.Set("path", strings.TrimSpace(gatewayRoutePolicyPath))
			if strings.TrimSpace(gatewayRoutePolicyMethod) != "" {
				values.Set("method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyMethod)))
			}
			if strings.TrimSpace(gatewayRoutePolicyBucketKey) != "" {
				values.Set("bucket_key", strings.TrimSpace(gatewayRoutePolicyBucketKey))
			}
			for _, header := range gatewayRoutePolicyHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("header", strings.TrimSpace(header))
				}
			}
			path := "/api/v1/gateway/route-policy?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyPath, "path", "", "Route path to inspect")
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyMethod, "method", "GET", "HTTP method to match")
	routePolicyCmd.Flags().StringSliceVar(&gatewayRoutePolicyHeaders, "header", nil, "Optional route-match header in Name:Value format; repeat as needed")
	routePolicyCmd.Flags().StringVar(&gatewayRoutePolicyBucketKey, "bucket-key", "inspect", "Optional rollout bucket key for percent-gated routes")
	gatewayCmd.AddCommand(routePolicyCmd)

	routePolicyDiffCmd := &cobra.Command{
		Use:   "route-policy-diff",
		Short: "Compare the resolved AI guardrails for two matched routes",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayRoutePolicyDiffFromPath) == "" || strings.TrimSpace(gatewayRoutePolicyDiffToPath) == "" {
				return fmt.Errorf("--from-path and --to-path are required")
			}
			values := url.Values{}
			values.Set("from_path", strings.TrimSpace(gatewayRoutePolicyDiffFromPath))
			values.Set("to_path", strings.TrimSpace(gatewayRoutePolicyDiffToPath))
			values.Set("from_method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyDiffFromMethod)))
			values.Set("to_method", strings.ToUpper(strings.TrimSpace(gatewayRoutePolicyDiffToMethod)))
			if strings.TrimSpace(gatewayRoutePolicyDiffFromBucketKey) != "" {
				values.Set("from_bucket_key", strings.TrimSpace(gatewayRoutePolicyDiffFromBucketKey))
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffToBucketKey) != "" {
				values.Set("to_bucket_key", strings.TrimSpace(gatewayRoutePolicyDiffToBucketKey))
			}
			for _, header := range gatewayRoutePolicyDiffFromHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("from_header", strings.TrimSpace(header))
				}
			}
			for _, header := range gatewayRoutePolicyDiffToHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("to_header", strings.TrimSpace(header))
				}
			}
			path := "/api/v1/gateway/route-policy/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromPath, "from-path", "", "First route path to inspect")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromMethod, "from-method", "GET", "First route HTTP method")
	routePolicyDiffCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffFromHeaders, "from-header", nil, "Optional first route-match header in Name:Value format; repeat as needed")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffFromBucketKey, "from-bucket-key", "inspect", "Optional first rollout bucket key for percent-gated routes")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToPath, "to-path", "", "Second route path to inspect")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToMethod, "to-method", "GET", "Second route HTTP method")
	routePolicyDiffCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffToHeaders, "to-header", nil, "Optional second route-match header in Name:Value format; repeat as needed")
	routePolicyDiffCmd.Flags().StringVar(&gatewayRoutePolicyDiffToBucketKey, "to-bucket-key", "inspect", "Optional second rollout bucket key for percent-gated routes")
	gatewayCmd.AddCommand(routePolicyDiffCmd)
}
