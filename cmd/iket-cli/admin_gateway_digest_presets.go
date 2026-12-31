package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func registerGatewayDigestPresetCommands(gatewayCmd *cobra.Command) {
limitClassDigestAssertionPresetCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset",
		Short: "Inspect one resolved limiter digest assertion preset chain",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetName, "preset", "", "Assertion preset name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetCmd)

	limitClassDigestAssertionPresetDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-diff",
		Short: "Compare two resolved limiter digest assertion preset chains",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetDiffFromName, "from-preset", "", "First assertion preset name to compare")
	limitClassDigestAssertionPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetDiffToName, "to-preset", "", "Second assertion preset name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetDiffCmd)

	limitClassDigestAssertionGroupPresetCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset",
		Short: "Inspect one resolved limiter digest assertion group preset chain",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetName, "preset", "", "Assertion group preset name to inspect")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetCmd)

	limitClassDigestAssertionGroupPresetDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-diff",
		Short: "Compare two resolved limiter digest assertion group preset chains",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetDiffFromName, "from-preset", "", "First assertion group preset name to compare")
	limitClassDigestAssertionGroupPresetDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetDiffToName, "to-preset", "", "Second assertion group preset name to compare")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetDiffCmd)

	limitClassDigestAssertionGroupPresetExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain",
		Short: "Explain the resolved groups for one limiter digest assertion group preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainName)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainName, "preset", "", "Assertion group preset name to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainCmd)

	limitClassDigestAssertionGroupPresetExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-bundle",
		Short: "Explain multiple limiter digest assertion group presets in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			presets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					presets = append(presets, preset)
				}
			}
			if len(bundles) == 0 && len(presets) == 0 {
				return fmt.Errorf("at least one --bundle or --preset is required")
			}
			values := url.Values{}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, preset := range presets {
				values.Add("preset", preset)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleBundles, "bundle", nil, "Named assertion group preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundlePresets, "preset", nil, "Assertion group preset name to include; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainBundleCmd)

	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-bundle-diff",
		Short: "Compare multiple limiter digest assertion group preset bundles in one call",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromBundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					fromBundles = append(fromBundles, bundle)
				}
			}
			fromPresets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					fromPresets = append(fromPresets, preset)
				}
			}
			toBundles := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					toBundles = append(toBundles, bundle)
				}
			}
			toPresets := make([]string, 0, len(gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets))
			for _, preset := range gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets {
				preset = strings.TrimSpace(preset)
				if preset != "" {
					toPresets = append(toPresets, preset)
				}
			}
			if len(fromBundles) == 0 && len(fromPresets) == 0 {
				return fmt.Errorf("at least one --from-bundle or --from-preset is required")
			}
			if len(toBundles) == 0 && len(toPresets) == 0 {
				return fmt.Errorf("at least one --to-bundle or --to-preset is required")
			}
			values := url.Values{}
			for _, bundle := range fromBundles {
				values.Add("from_bundle", bundle)
			}
			for _, preset := range fromPresets {
				values.Add("from_preset", preset)
			}
			for _, bundle := range toBundles {
				values.Add("to_bundle", bundle)
			}
			for _, preset := range toPresets {
				values.Add("to_preset", preset)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromBundles, "from-bundle", nil, "Named assertion group preset explain bundle for the first side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffFromPresets, "from-preset", nil, "Assertion group preset name for the first side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToBundles, "to-bundle", nil, "Named assertion group preset explain bundle for the second side; repeat as needed")
	limitClassDigestAssertionGroupPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionGroupPresetExplainBundleDiffToPresets, "to-preset", nil, "Assertion group preset name for the second side; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainBundleDiffCmd)

	limitClassDigestAssertionGroupPresetExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-group-preset-explain-diff",
		Short: "Compare the stage-by-stage resolved groups for two limiter digest assertion group presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionGroupPresetExplainDiffToName)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			path := "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionGroupPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainDiffFromName, "from-preset", "", "First assertion group preset name to explain")
	limitClassDigestAssertionGroupPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionGroupPresetExplainDiffToName, "to-preset", "", "Second assertion group preset name to explain")
	gatewayCmd.AddCommand(limitClassDigestAssertionGroupPresetExplainDiffCmd)

	limitClassDigestAssertionPresetExplainCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain",
		Short: "Explain the resolved rules or groups for one limiter digest assertion preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainKind)
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionPresetExplainCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainKind, "kind", "", "Assertion preset section to explain: rules or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainCmd)

	limitClassDigestAssertionPresetExplainBundleCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-bundle",
		Short: "Explain multiple resolved sections of one limiter digest assertion preset",
		RunE: func(cmd *cobra.Command, args []string) error {
			preset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionPresetExplainBundleBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleKinds))
			for _, kind := range gatewayLimitClassDigestAssertionPresetExplainBundleKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if preset == "" {
				return fmt.Errorf("--preset is required")
			}
			if len(kinds) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --kind or --bundle is required")
			}
			values := url.Values{}
			values.Set("preset", preset)
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleName, "preset", "", "Assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleKinds, "kind", nil, "Assertion preset section to explain; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainBundleCmd)

	limitClassDigestAssertionPresetExplainBundleDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-bundle-diff",
		Short: "Compare multiple resolved sections across two limiter digest assertion presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainBundleDiffToName)
			bundles := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles))
			for _, bundle := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles {
				bundle = strings.TrimSpace(bundle)
				if bundle != "" {
					bundles = append(bundles, bundle)
				}
			}
			kinds := make([]string, 0, len(gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds))
			for _, kind := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds {
				kind = strings.TrimSpace(kind)
				if kind != "" {
					kinds = append(kinds, kind)
				}
			}
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			if len(kinds) == 0 && len(bundles) == 0 {
				return fmt.Errorf("at least one --kind or --bundle is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			for _, profile := range gatewayLimitClassDigestAssertionPresetExplainBundleDiffProfiles {
				profile = strings.TrimSpace(profile)
				if profile != "" {
					values.Add("diff_profile", profile)
				}
			}
			for _, bundle := range bundles {
				values.Add("bundle", bundle)
			}
			for _, kind := range kinds {
				values.Add("kind", kind)
			}
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffFromName, "from-preset", "", "First assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffToName, "to-preset", "", "Second assertion preset name to explain")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffProfiles, "diff-profile", nil, "Named assertion preset explain diff profile to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffBundles, "bundle", nil, "Named assertion preset explain bundle to apply; repeat as needed")
	limitClassDigestAssertionPresetExplainBundleDiffCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionPresetExplainBundleDiffKinds, "kind", nil, "Assertion preset section to compare; repeat as needed")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainBundleDiffCmd)

	limitClassDigestAssertionPresetExplainDiffCmd := &cobra.Command{
		Use:   "limit-class-digest-assertion-preset-explain-diff",
		Short: "Compare the stage-by-stage resolved rules or groups for two limiter digest assertion presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			fromPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffFromName)
			toPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffToName)
			kind := strings.TrimSpace(gatewayLimitClassDigestAssertionPresetExplainDiffKind)
			if fromPreset == "" || toPreset == "" {
				return fmt.Errorf("--from-preset and --to-preset are required")
			}
			if kind == "" {
				return fmt.Errorf("--kind is required")
			}
			values := url.Values{}
			values.Set("from_preset", fromPreset)
			values.Set("to_preset", toPreset)
			values.Set("kind", kind)
			path := "/api/v1/gateway/limit-class-digest-assertion-preset/explain/diff?" + values.Encode()
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffFromName, "from-preset", "", "First assertion preset name to explain")
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffToName, "to-preset", "", "Second assertion preset name to explain")
	limitClassDigestAssertionPresetExplainDiffCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionPresetExplainDiffKind, "kind", "", "Assertion preset section to compare: rules or groups")
	gatewayCmd.AddCommand(limitClassDigestAssertionPresetExplainDiffCmd)
}
