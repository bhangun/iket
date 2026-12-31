package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func initGatewayCmd(rootCmd *cobra.Command) {
	gatewayCmd := &cobra.Command{
		Use:   "gateway",
		Short: "Gateway management",
	}

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Get gateway status",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/status", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "edition",
		Short: "Get gateway edition and capabilities",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/edition", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	var capabilityCategory string
	capabilitiesCmd := &cobra.Command{
		Use:   "capabilities",
		Short: "List active gateway capabilities",
		RunE: func(cmd *cobra.Command, args []string) error {
			endpoint := "/api/v1/gateway/capabilities"
			if strings.TrimSpace(capabilityCategory) != "" {
				endpoint += "?category=" + url.QueryEscape(capabilityCategory)
			}
			resp, err := apiClient.Do("GET", endpoint, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	capabilitiesCmd.Flags().StringVar(&capabilityCategory, "category", "", "Filter capabilities by category")
	gatewayCmd.AddCommand(capabilitiesCmd)

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "capability <key>",
		Short: "Check whether the active gateway edition supports a capability",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/capabilities/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "extension <name>",
		Short: "Get registered management route extension details",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/gateway/extensions/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	var extensionCapability string
	var extensionUnsupportedCapability string
	var extensionSearch string
	var extensionReleaseStage string
	var extensionCompatibilityStatus string
	var extensionProviderKind string
	var extensionProviderName string
	var extensionPermission string
	var extensionRoutePrefix string
	var extensionLinkRel string
	var extensionCategory string
	var extensionTag string
	var extensionStatus string
	var extensionsSupported bool
	var extensionsUnsupported bool
	extensionsCmd := &cobra.Command{
		Use:   "extensions",
		Short: "List registered management route extensions",
		RunE: func(cmd *cobra.Command, args []string) error {
			if extensionsSupported && extensionsUnsupported {
				return fmt.Errorf("use only one of --supported or --unsupported")
			}
			endpoint := "/api/v1/gateway/extensions"
			query := url.Values{}
			if capability := strings.TrimSpace(extensionCapability); capability != "" {
				query.Set("capability", capability)
			}
			if capability := strings.TrimSpace(extensionUnsupportedCapability); capability != "" {
				query.Set("unsupported_capability", capability)
			}
			if search := strings.TrimSpace(extensionSearch); search != "" {
				query.Set("q", search)
			}
			if stage := strings.TrimSpace(extensionReleaseStage); stage != "" {
				query.Set("release_stage", stage)
			}
			if compatibility := strings.TrimSpace(extensionCompatibilityStatus); compatibility != "" {
				query.Set("compatibility_status", compatibility)
			}
			if providerKind := strings.TrimSpace(extensionProviderKind); providerKind != "" {
				query.Set("provider_kind", providerKind)
			}
			if providerName := strings.TrimSpace(extensionProviderName); providerName != "" {
				query.Set("provider", providerName)
			}
			if permission := strings.TrimSpace(extensionPermission); permission != "" {
				query.Set("permission", permission)
			}
			if routePrefix := strings.TrimSpace(extensionRoutePrefix); routePrefix != "" {
				query.Set("route_prefix", routePrefix)
			}
			if rel := strings.TrimSpace(extensionLinkRel); rel != "" {
				query.Set("link_rel", rel)
			}
			if category := strings.TrimSpace(extensionCategory); category != "" {
				query.Set("category", category)
			}
			if tag := strings.TrimSpace(extensionTag); tag != "" {
				query.Set("tag", tag)
			}
			if status := strings.TrimSpace(extensionStatus); status != "" {
				query.Set("support_status", status)
			}
			if extensionsSupported {
				query.Set("supported", "true")
			}
			if extensionsUnsupported {
				query.Set("supported", "false")
			}
			if encoded := query.Encode(); encoded != "" {
				endpoint += "?" + encoded
			}

			resp, err := apiClient.Do("GET", endpoint, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	extensionsCmd.Flags().StringVar(&extensionCapability, "capability", "", "Filter extensions by required capability")
	extensionsCmd.Flags().StringVar(&extensionUnsupportedCapability, "unsupported-capability", "", "Filter extensions blocked by an unsupported capability")
	extensionsCmd.Flags().StringVar(&extensionSearch, "search", "", "Search extensions by name, description, version, compatibility, provider, permission, route, link, release stage, category, tag, or capability")
	extensionsCmd.Flags().StringVar(&extensionReleaseStage, "stage", "", "Filter extensions by release stage")
	extensionsCmd.Flags().StringVar(&extensionCompatibilityStatus, "compatibility", "", "Filter extensions by compatibility status")
	extensionsCmd.Flags().StringVar(&extensionProviderKind, "provider-kind", "", "Filter extensions by provider kind")
	extensionsCmd.Flags().StringVar(&extensionProviderName, "provider", "", "Filter extensions by provider name")
	extensionsCmd.Flags().StringVar(&extensionPermission, "permission", "", "Filter extensions by declared permission key")
	extensionsCmd.Flags().StringVar(&extensionRoutePrefix, "route-prefix", "", "Filter extensions by mounted route prefix")
	extensionsCmd.Flags().StringVar(&extensionLinkRel, "link-rel", "", "Filter extensions by typed link relation")
	extensionsCmd.Flags().StringVar(&extensionCategory, "category", "", "Filter extensions by category")
	extensionsCmd.Flags().StringVar(&extensionTag, "tag", "", "Filter extensions by tag")
	extensionsCmd.Flags().StringVar(&extensionStatus, "status", "", "Filter extensions by support status")
	extensionsCmd.Flags().BoolVar(&extensionsSupported, "supported", false, "Show only extensions supported by the active edition")
	extensionsCmd.Flags().BoolVar(&extensionsUnsupported, "unsupported", false, "Show only extensions unavailable in the active edition")
	gatewayCmd.AddCommand(extensionsCmd)

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "config",
		Short: "Get/Set gateway config",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				resp, err := apiClient.Do("GET", "/api/v1/gateway/config", nil)
				if err != nil {
					return err
				}
				printResponse(resp)
				return nil
			}

			// Set config from file
			cfg, err := loadStructuredFile(args[0])
			if err != nil {
				return err
			}

			path := appendMutationOptions("/api/v1/gateway/config", dryRun)
			resp, err := apiClient.Do("PUT", path, cfg)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	gatewayCmd.AddCommand(&cobra.Command{
		Use:   "reload",
		Short: "Reload gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/gateway/reload", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	var (
		selfTestPath   string
		selfTestMethod string
	)
	selfTestCmd := &cobra.Command{
		Use:   "self-test",
		Short: "Run config self-test for a sample request",
		RunE: func(cmd *cobra.Command, args []string) error {
			apiPath := fmt.Sprintf("/api/v1/gateway/config/self-test?path=%s&method=%s", url.QueryEscape(selfTestPath), url.QueryEscape(strings.ToUpper(selfTestMethod)))
			resp, err := apiClient.Do("GET", apiPath, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	selfTestCmd.Flags().StringVar(&selfTestPath, "path", "/example", "Sample request path")
	selfTestCmd.Flags().StringVar(&selfTestMethod, "method", "GET", "Sample request method")
	gatewayCmd.AddCommand(selfTestCmd)

	rootCmd.AddCommand(gatewayCmd)
}
