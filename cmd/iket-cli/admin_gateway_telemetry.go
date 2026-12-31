package main

import (
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayTelemetryCommands(gatewayCmd *cobra.Command) {
	var since string

	backendTelemetryCmd := &cobra.Command{
		Use:   "backend-telemetry",
		Short: "Get aggregated backend telemetry",
		Long:  "Show bounded backend outcome, route, and latency aggregates. Raw upstream URLs and request paths are not returned.",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/telemetry/backends"
			if value := strings.TrimSpace(since); value != "" {
				values := url.Values{}
				values.Set("since", value)
				path += "?" + values.Encode()
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	backendTelemetryCmd.Flags().StringVar(&since, "since", "", "Include events at or after this RFC3339 timestamp")
	gatewayCmd.AddCommand(backendTelemetryCmd)
}
