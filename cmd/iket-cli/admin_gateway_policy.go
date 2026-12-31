package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayPolicyCommands(gatewayCmd *cobra.Command) {
gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-hits",
		Short: "Get gateway policy-hit counters by reason and route",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/policy-hits"
			if strings.TrimSpace(gatewayPolicyHitsWindow) != "" {
				path += "?window=" + url.QueryEscape(strings.TrimSpace(gatewayPolicyHitsWindow))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-hits").Flags().StringVar(&gatewayPolicyHitsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "policy-alerts",
		Short: "Detect recent policy-hit spikes by route and reason",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayPolicyAlertsWindow))
			}
			if gatewayPolicyAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyAlertsMinCount))
			}
			path := "/api/v1/gateway/policy-alerts"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "policy-alerts").Flags().StringVar(&gatewayPolicyAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "policy-alerts").Flags().IntVar(&gatewayPolicyAlertsMinCount, "min-count", 3, "Minimum hits in the window before a route/reason becomes an alert")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-policy-alerts",
		Short: "Emit gateway policy alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayPolicyAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayPolicyAlertsWindow))
			}
			if gatewayPolicyAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayPolicyAlertsMinCount))
			}
			path := "/api/v1/gateway/policy-alerts/notify"
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "notify-policy-alerts").Flags().StringVar(&gatewayPolicyAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "notify-policy-alerts").Flags().IntVar(&gatewayPolicyAlertsMinCount, "min-count", 3, "Minimum hits in the window before a route/reason becomes an alert")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "shadow-report",
		Short: "Get aggregated live-vs-shadow route comparison data",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/shadow-report", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "shadow-evaluate",
		Short: "Evaluate shadow route health against configured thresholds",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/shadow-evaluate", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
}
