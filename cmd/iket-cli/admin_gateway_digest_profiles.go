package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayDigestProfileCommands(gatewayCmd *cobra.Command) {
limitClassDigestProfileCmd := &cobra.Command{
		Use:   "limit-class-digest-profile",
		Short: "Inspect the resolved limiter digest receiver view for one notification webhook",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileName)
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			path := "/api/v1/gateway/limit-class-digest-profile?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileCmd.Flags().StringVar(&gatewayLimitClassDigestProfileWebhook, "webhook", "", "Notification webhook name to inspect")
	limitClassDigestProfileCmd.Flags().StringVar(&gatewayLimitClassDigestProfileName, "profile", "", "Named digest profile to inspect")
	gatewayCmd.AddCommand(limitClassDigestProfileCmd)

	limitClassDigestProfileDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-diff",
		Short: "Compare two resolved limiter digest receiver views",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileDiffToProfile)
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffFromWebhook, "from-webhook", "", "First notification webhook name to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffFromProfile, "from-profile", "", "First named digest profile to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffToWebhook, "to-webhook", "", "Second notification webhook name to compare")
	limitClassDigestProfileDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileDiffToProfile, "to-profile", "", "Second named digest profile to compare")
	gatewayCmd.AddCommand(limitClassDigestProfileDiffCmd)

	limitClassDigestProfileExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain",
		Short: "Explain how one resolved limiter digest field got its final value",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainProfile)
			field := strings.TrimSpace(gatewayLimitClassDigestProfileExplainField)
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-profile/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainWebhook, "webhook", "", "Notification webhook name to explain")
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainProfile, "profile", "", "Named digest profile to explain")
	limitClassDigestProfileExplainCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainField, "field", "", "Resolved digest receiver field to explain")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainCmd)

	limitClassDigestProfileExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-diff",
		Short: "Compare the precedence trace for one limiter digest receiver field",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffToProfile)
			field := strings.TrimSpace(gatewayLimitClassDigestProfileExplainDiffField)
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			if field == "" {
				return fmt.Errorf("--field is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			values.Set("field", field)
			path := "/api/v1/gateway/limit-class-digest-profile/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffFromWebhook, "from-webhook", "", "First notification webhook name to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffFromProfile, "from-profile", "", "First named digest profile to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffToWebhook, "to-webhook", "", "Second notification webhook name to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffToProfile, "to-profile", "", "Second named digest profile to explain")
	limitClassDigestProfileExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainDiffField, "field", "", "Resolved digest receiver field to compare")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainDiffCmd)

	limitClassDigestProfileExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-bundle",
		Short: "Explain multiple resolved limiter digest fields in one inspection call",
		RunE: func(cmd *cobra.Command, args []string) error {
			webhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleWebhook)
			profile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleProfile)
			fields := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleFields))
			for _, field := range gatewayLimitClassDigestProfileExplainBundleFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			bundles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestProfileExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			if (webhook == "" && profile == "") || (webhook != "" && profile != "") {
				return fmt.Errorf("exactly one of --webhook or --profile is required")
			}
			if len(fields) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --field or --bundle is required")
			}
			values := url.Values{}
			if webhook != "" {
				values.Set("webhook", webhook)
			}
			if profile != "" {
				values.Set("profile", profile)
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleWebhook, "webhook", "", "Notification webhook name to explain")
	limitClassDigestProfileExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleProfile, "profile", "", "Named digest profile to explain")
	limitClassDigestProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleBundles, "bundle", nil, "Named explain bundle to apply; repeat as needed")
	limitClassDigestProfileExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleFields, "field", nil, "Resolved digest receiver field to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainBundleCmd)

	limitClassDigestProfileExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-profile-explain-bundle-diff",
		Short: "Compare a multi-field explain bundle across two limiter digest receiver targets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromWebhook)
			fromProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromProfile)
			toWebhook := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToWebhook)
			toProfile := strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToProfile)
			bundles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestProfileExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			fields := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffFields))
			for _, field := range gatewayLimitClassDigestProfileExplainBundleDiffFields {
				field = strings.TrimSpace(field)
				if field != "" {
					fields = append(fields, field)
				}
			}
			diffProfiles := make([]string, 0, len(gatewayLimitClassDigestProfileExplainBundleDiffProfiles))
			for _, profile := range gatewayLimitClassDigestProfileExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					diffProfiles = append(diffProfiles, profile)
				}
			}
			if (fromWebhook == "" && fromProfile == "") || (fromWebhook != "" && fromProfile != "") {
				return fmt.Errorf("exactly one of --from-webhook or --from-profile is required")
			}
			if (toWebhook == "" && toProfile == "") || (toWebhook != "" && toProfile != "") {
				return fmt.Errorf("exactly one of --to-webhook or --to-profile is required")
			}
			if len(diffProfiles) == 0 && len(bundles) == 0 && len(fields) == 0 {
				return fmt.Errorf("at least one --diff-profile, --bundle, or --field is required")
			}
			values := url.Values{}
			if fromWebhook != "" {
				values.Set("from_webhook", fromWebhook)
			}
			if fromProfile != "" {
				values.Set("from_profile", fromProfile)
			}
			if toWebhook != "" {
				values.Set("to_webhook", toWebhook)
			}
			if toProfile != "" {
				values.Set("to_profile", toProfile)
			}
			if strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromRole) != "" {
				values.Set("from_role", strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffFromRole))
			}
			if strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToRole) != "" {
				values.Set("to_role", strings.TrimSpace(gatewayLimitClassDigestProfileExplainBundleDiffToRole))
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, profile := range diffProfiles {
				values.Add("diff_profile", profile)
			}
			for _, field := range fields {
				values.Add("field", field)
			}
			path := "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromWebhook, "from-webhook", "", "First notification webhook name to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromProfile, "from-profile", "", "First named digest profile to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffFromRole, "from-role", "", "Expected role label for the first target when using role-aware diff profiles")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToWebhook, "to-webhook", "", "Second notification webhook name to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToProfile, "to-profile", "", "Second named digest profile to explain")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestProfileExplainBundleDiffToRole, "to-role", "", "Expected role label for the second target when using role-aware diff profiles")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffProfiles, "diff-profile", nil, "Named explain diff profile to apply; repeat as needed")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffBundles, "bundle", nil, "Named explain bundle to apply; repeat as needed")
	limitClassDigestProfileExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestProfileExplainBundleDiffFields, "field", nil, "Resolved digest receiver field to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestProfileExplainBundleDiffCmd)
}
