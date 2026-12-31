package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayLimitCommands(gatewayCmd *cobra.Command) {
gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-hits",
		Short: "Get route rate/concurrency limiter hit counters by type and route",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/gateway/limit-hits"
			if strings.TrimSpace(gatewayLimitHitsWindow) != "" {
				path += "?window=" + url.QueryEscape(strings.TrimSpace(gatewayLimitHitsWindow))
			}
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "limit-hits").Flags().StringVar(&gatewayLimitHitsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-buckets",
		Short: "Show recent limiter pressure grouped by anonymized bucket",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitBucketsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitBucketsWindow))
			}
			if gatewayLimitBucketsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitBucketsMinCount))
			}
			path := "/api/v1/gateway/limit-buckets"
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
	adminSubcommand(gatewayCmd, "limit-buckets").Flags().StringVar(&gatewayLimitBucketsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-buckets").Flags().IntVar(&gatewayLimitBucketsMinCount, "min-count", 1, "Minimum limiter hits in the window before a bucket appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-classes",
		Short: "Show recent limiter pressure grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassesWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassesWindow))
			}
			if gatewayLimitClassesMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassesMinCount))
			}
			path := "/api/v1/gateway/limit-classes"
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
	adminSubcommand(gatewayCmd, "limit-classes").Flags().StringVar(&gatewayLimitClassesWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-classes").Flags().IntVar(&gatewayLimitClassesMinCount, "min-count", 1, "Minimum limiter hits in the window before a class appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-alerts",
		Short: "Detect recent limiter saturation spikes grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassAlertsWindow))
			}
			if gatewayLimitClassAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-class-alerts"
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
	adminSubcommand(gatewayCmd, "limit-class-alerts").Flags().StringVar(&gatewayLimitClassAlertsWindow, "window", "5m", "Recent window to summarize, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-class-alerts").Flags().IntVar(&gatewayLimitClassAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a class alert appears")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-snoozes",
		Short: "Show currently snoozed limiter class incidents",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			if strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin) != "" {
				values.Set("expiring_within", strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin))
			}
			path := "/api/v1/gateway/limit-class-snoozes"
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
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only show snoozes for the named bucket class")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only show snoozes for the service name")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only show snoozes for the matched route path")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only show snoozes for the limiter type")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only show snoozes for the limiter key type")
	adminSubcommand(gatewayCmd, "limit-class-snoozes").Flags().StringVar(&gatewayLimitClassSnoozesExpiringWithin, "expiring-within", "", "Only show snoozes expiring within a duration such as 15m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-class-snoozes",
		Short: "Emit notifications for limiter class snoozes that are nearing expiry",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			if strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin) != "" {
				values.Set("expiring_within", strings.TrimSpace(gatewayLimitClassSnoozesExpiringWithin))
			}
			path := "/api/v1/gateway/limit-class-snoozes/notify"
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
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only notify for snoozes in the named bucket class")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only notify for snoozes in the service name")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only notify for snoozes in the matched route path")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only notify for snoozes in the limiter type")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only notify for snoozes in the limiter key type")
	adminSubcommand(gatewayCmd, "notify-limit-class-snoozes").Flags().StringVar(&gatewayLimitClassSnoozesExpiringWithin, "expiring-within", "15m", "Only notify for snoozes expiring within a duration such as 15m or 1h")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-class-incidents",
		Short: "Show currently open limiter incidents grouped by named bucket class",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassIncidentsSeverity) != "" {
				values.Set("severity", strings.TrimSpace(gatewayLimitClassIncidentsSeverity))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsBucketClass) != "" {
				values.Set("bucket_class", strings.TrimSpace(gatewayLimitClassIncidentsBucketClass))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsServiceName) != "" {
				values.Set("service_name", strings.TrimSpace(gatewayLimitClassIncidentsServiceName))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsRoutePath) != "" {
				values.Set("route_path", strings.TrimSpace(gatewayLimitClassIncidentsRoutePath))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsLimitType) != "" {
				values.Set("limit_type", strings.TrimSpace(gatewayLimitClassIncidentsLimitType))
			}
			if strings.TrimSpace(gatewayLimitClassIncidentsKeyType) != "" {
				values.Set("key_type", strings.TrimSpace(gatewayLimitClassIncidentsKeyType))
			}
			path := "/api/v1/gateway/limit-class-incidents"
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
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsSeverity, "severity", "", "Only show incidents at the exact severity: warning, elevated, or critical")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsBucketClass, "bucket-class", "", "Only show incidents for the named bucket class")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsServiceName, "service", "", "Only show incidents for the service name")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsRoutePath, "route", "", "Only show incidents for the matched route path")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsLimitType, "limit-type", "", "Only show incidents for the limiter type")
	adminSubcommand(gatewayCmd, "limit-class-incidents").Flags().StringVar(&gatewayLimitClassIncidentsKeyType, "key-type", "", "Only show incidents for the limiter key type")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "acknowledge-limit-class-incident",
		Short: "Acknowledge an open limiter class incident",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayLimitClassIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayLimitClassIncidentReviewer),
			}
			if strings.TrimSpace(gatewayLimitClassIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayLimitClassIncidentNote)
			}
			path := "/api/v1/gateway/limit-class-incidents/" + url.PathEscape(strings.TrimSpace(gatewayLimitClassIncidentID)) + "/acknowledge"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentID, "incident-id", "", "Limit class incident ID to acknowledge")
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentReviewer, "reviewer", "", "Reviewer acknowledging the incident")
	adminSubcommand(gatewayCmd, "acknowledge-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentNote, "note", "", "Optional acknowledgement note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "snooze-limit-class-incident",
		Short: "Snooze an open limiter class incident for a bounded duration",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(gatewayLimitClassIncidentID) == "" {
				return fmt.Errorf("--incident-id is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentReviewer) == "" {
				return fmt.Errorf("--reviewer is required")
			}
			if strings.TrimSpace(gatewayLimitClassIncidentSnoozeDuration) == "" {
				return fmt.Errorf("--duration is required")
			}
			payload := map[string]string{
				"reviewer": strings.TrimSpace(gatewayLimitClassIncidentReviewer),
				"duration": strings.TrimSpace(gatewayLimitClassIncidentSnoozeDuration),
			}
			if strings.TrimSpace(gatewayLimitClassIncidentNote) != "" {
				payload["note"] = strings.TrimSpace(gatewayLimitClassIncidentNote)
			}
			path := "/api/v1/gateway/limit-class-incidents/" + url.PathEscape(strings.TrimSpace(gatewayLimitClassIncidentID)) + "/snooze"
			resp, err := apiClient.Do("POST", path, payload)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentID, "incident-id", "", "Limit class incident ID to snooze")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentReviewer, "reviewer", "", "Reviewer snoozing the incident")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentSnoozeDuration, "duration", "", "How long to snooze the incident, such as 15m or 1h")
	adminSubcommand(gatewayCmd, "snooze-limit-class-incident").Flags().StringVar(&gatewayLimitClassIncidentNote, "note", "", "Optional snooze note")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-class-alerts",
		Short: "Emit gateway limiter class alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitClassAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitClassAlertsWindow))
			}
			if gatewayLimitClassAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitClassAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-class-alerts/notify"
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

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "limit-alerts",
		Short: "Detect recent limiter saturation spikes by route and limiter type",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitAlertsWindow))
			}
			if gatewayLimitAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-alerts"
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
	adminSubcommand(gatewayCmd, "limit-alerts").Flags().StringVar(&gatewayLimitAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "limit-alerts").Flags().IntVar(&gatewayLimitAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a route/type becomes an alert")

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "notify-limit-alerts",
		Short: "Emit gateway limiter alert notifications through configured webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			values := url.Values{}
			if strings.TrimSpace(gatewayLimitAlertsWindow) != "" {
				values.Set("window", strings.TrimSpace(gatewayLimitAlertsWindow))
			}
			if gatewayLimitAlertsMinCount > 0 {
				values.Set("min_count", fmt.Sprintf("%d", gatewayLimitAlertsMinCount))
			}
			path := "/api/v1/gateway/limit-alerts/notify"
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
	adminSubcommand(gatewayCmd, "notify-limit-alerts").Flags().StringVar(&gatewayLimitAlertsWindow, "window", "5m", "Recent window to evaluate, such as 5m or 1h")
	adminSubcommand(gatewayCmd, "notify-limit-alerts").Flags().IntVar(&gatewayLimitAlertsMinCount, "min-count", 3, "Minimum limiter hits in the window before a route/type becomes an alert")
}
