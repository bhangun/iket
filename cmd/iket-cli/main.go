package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/app"
	"github.com/spf13/cobra"
)

var (
	apiClient     *APIClient
	cliConfig     *CLIConfig
	force         bool
	dryRun        bool
	revisionLabel string
	revisionNote  string
	changeRef     string
)

var rootCmd = &cobra.Command{
	Use:     "iket",
	Short:   "Iket Gateway management CLI",
	Version: app.Version,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		topLevel := topLevelCommandName(cmd)
		if topLevel == "cert" || topLevel == "setup" || topLevel == "context" || topLevel == "enroll" || topLevel == "server" || topLevel == "docker" || topLevel == "simulate" || topLevel == "test" || topLevel == "gen" || topLevel == "update" || topLevel == "migrate" || topLevel == "openapi" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-provider-test" {
			if configFlag := cmd.Flags().Lookup("config"); configFlag != nil && strings.TrimSpace(configFlag.Value.String()) != "" {
				return nil
			}
		}
		if cmd.CommandPath() == "iket gateway identity-scenario init" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario validate" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario validate-suite" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario run" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario suite" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario suite-diff" {
			return nil
		}
		if cmd.CommandPath() == "iket gateway identity-scenario suite-diff-pack" {
			return nil
		}

		var err error
		cliConfig, err = loadCLIConfig()
		if err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}

		ctx := cliConfig.GetCurrentContext()

		// Strict mode protection
		if ctx.Strict && !force {
			cmdPath := cmd.CommandPath()
			isDangerous := isDangerousCommandPath(cmdPath, args)

			if isDangerous {
				requireLabel, requireNote, requireChangeRef := strictRevisionMetadataRequirements(cmd, args)
				if requireLabel && strings.TrimSpace(revisionLabel) == "" {
					return fmt.Errorf("strict mode requires --label for mutating commands like %q", cmdPath)
				}
				if requireNote && strings.TrimSpace(revisionNote) == "" {
					return fmt.Errorf("strict mode requires --note for high-impact commands like %q", cmdPath)
				}
				if requireChangeRef && strings.TrimSpace(changeRef) == "" {
					return fmt.Errorf("strict mode requires --change-ref for high-impact commands like %q", cmdPath)
				}
				fmt.Printf("⚠️  STRICT MODE ENABLED for context %q\n", cliConfig.CurrentContext)
				fmt.Printf("You are about to execute: %s %s\n", cmdPath, strings.Join(args, " "))
				if strings.TrimSpace(revisionLabel) != "" {
					fmt.Printf("Revision label: %s\n", strings.TrimSpace(revisionLabel))
				}
				if strings.TrimSpace(revisionNote) != "" {
					fmt.Printf("Revision note: %s\n", strings.TrimSpace(revisionNote))
				}
				if strings.TrimSpace(changeRef) != "" {
					fmt.Printf("Change reference: %s\n", strings.TrimSpace(changeRef))
				}
				fmt.Print("Are you sure you want to proceed? (y/N): ")
				var confirm string
				fmt.Scanln(&confirm)
				if strings.ToLower(confirm) != "y" {
					return fmt.Errorf("operation cancelled")
				}
			}
		}

		apiClient, err = NewAPIClientForNamedContext(cliConfig.CurrentContext, ctx)
		if err != nil {
			return fmt.Errorf("failed to initialize API client: %w", err)
		}
		if err := verifyAPIClientContextIdentity(ctx, apiClient); err != nil {
			return fmt.Errorf("failed to verify CLI context identity: %w", err)
		}

		return nil
	},
}

func topLevelCommandName(cmd *cobra.Command) string {
	for cmd.Parent() != nil && cmd.Parent().Parent() != nil {
		cmd = cmd.Parent()
	}
	return cmd.Name()
}

func isDangerousCommandPath(cmdPath string, args []string) bool {
	safeCommandPaths := map[string]bool{
		"iket gateway status":                                                                        true,
		"iket gateway edition":                                                                       true,
		"iket gateway capabilities":                                                                  true,
		"iket gateway capability":                                                                    true,
		"iket gateway extension":                                                                     true,
		"iket gateway extensions":                                                                    true,
		"iket gateway self-test":                                                                     true,
		"iket gateway identity-provider-test":                                                        true,
		"iket gateway metrics":                                                                       true,
		"iket gateway system":                                                                        true,
		"iket gateway backends":                                                                      true,
		"iket gateway route-policy":                                                                  true,
		"iket gateway route-policy-diff":                                                             true,
		"iket gateway route-policy-diff-suite":                                                       true,
		"iket gateway limit-class-digest-profile":                                                    true,
		"iket gateway limit-class-digest-profile-diff":                                               true,
		"iket gateway limit-class-digest-profile-explain":                                            true,
		"iket gateway limit-class-digest-profile-explain-diff":                                       true,
		"iket gateway limit-class-digest-profile-explain-bundle":                                     true,
		"iket gateway limit-class-digest-profile-explain-bundle-diff":                                true,
		"iket gateway limit-class-digest-assertion-preset":                                           true,
		"iket gateway limit-class-digest-assertion-preset-diff":                                      true,
		"iket gateway limit-class-digest-assertion-group-preset":                                     true,
		"iket gateway limit-class-digest-assertion-group-preset-diff":                                true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset":            true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile":      true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-diff": true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile":                                                       true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-diff":                                                  true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile":                           true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-diff":                      true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff-profile":      true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff-profile-diff": true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain":                   true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-diff":              true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle":            true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle-diff":       true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-suite": true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile":                                                                                                           true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile-diff":                                                                                                      true,
		"iket gateway limit-class-digest-assertion-bundle-diff-comparison-profile":                                                                                                true,
		"iket gateway limit-class-digest-assertion-bundle-diff-comparison-profile-diff":                                                                                           true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile-explain":                                                                                                   true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile-explain-diff":                                                                                              true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile-explain-bundle":                                                                                            true,
		"iket gateway limit-class-digest-assertion-bundle-diff-profile-explain-bundle-diff":                                                                                       true,
		"iket gateway limit-class-digest-assertion-bundle-diff-suite":                                                                                                             true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain":                                               true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle":                                        true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff":                                   true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-diff":                                          true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain":                                                                           true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle":                                                                    true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff":                                                               true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-diff":                                                                      true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset-diff":                                                                                    true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset-explain":                                                                                 true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-bundle":                                                                          true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-bundle-diff":                                                                     true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-assertion-preset-explain-diff":                                                                            true,
		"iket gateway limit-class-digest-assertion-group-preset-explain":                                                                                                          true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-bundle":                                                                                                   true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-bundle-diff":                                                                                              true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-diff":                                                                                                     true,
		"iket gateway limit-class-digest-assertion-preset-explain":                                                                                                                true,
		"iket gateway limit-class-digest-assertion-preset-explain-bundle":                                                                                                         true,
		"iket gateway limit-class-digest-assertion-preset-explain-bundle-diff":                                                                                                    true,
		"iket gateway limit-class-digest-assertion-preset-explain-diff":                                                                                                           true,
		"iket gateway limit-hits":                                       true,
		"iket gateway limit-buckets":                                    true,
		"iket gateway limit-classes":                                    true,
		"iket gateway limit-class-alerts":                               true,
		"iket gateway limit-class-snoozes":                              true,
		"iket gateway notify-limit-class-snoozes":                       true,
		"iket gateway limit-class-incidents":                            true,
		"iket gateway acknowledge-limit-class-incident":                 true,
		"iket gateway snooze-limit-class-incident":                      true,
		"iket gateway notify-limit-class-alerts":                        true,
		"iket gateway limit-alerts":                                     true,
		"iket gateway notify-limit-alerts":                              true,
		"iket gateway policy-hits":                                      true,
		"iket gateway policy-alerts":                                    true,
		"iket gateway policy-incidents":                                 true,
		"iket gateway notify-policy-incident-attention":                 true,
		"iket gateway notify-policy-incident-history-checkpoints":       true,
		"iket gateway heartbeat-policy-incident-history-checkpoint":     true,
		"iket gateway policy-incident-history-checkpoint-lease":         true,
		"iket gateway lease-policy-incident-history-checkpoint":         true,
		"iket gateway release-policy-incident-history-checkpoint-lease": true,
		"iket gateway policy-incident-history-checkpoints-summary":      true,
		"iket gateway acknowledge-policy-incident":                      true,
		"iket gateway assign-policy-incident":                           true,
		"iket gateway snooze-policy-incident":                           true,
		"iket gateway notify-policy-alerts":                             true,
		"iket gateway shadow-report":                                    true,
		"iket gateway shadow-evaluate":                                  true,
		"iket simulate":                                                 true,
		"iket test":                                                     true,
		"iket service list":                                             true,
		"iket route list":                                               true,
		"iket route get":                                                true,
		"iket logs tail":                                                true,
		"iket logs list":                                                true,
		"iket logs trace":                                               true,
		"iket plugin list":                                              true,
		"iket plugin get":                                               true,
		"iket plugin status":                                            true,
		"iket plugin health":                                            true,
		"iket plugin diff-config":                                       true,
		"iket client list":                                              true,
		"iket client get":                                               true,
		"iket context list":                                             true,
		"iket context test":                                             true,
		"iket cert status":                                              true,
		"iket cert list-remote":                                         true,
		"iket backup list":                                              true,
		"iket revision list":                                            true,
		"iket revision show":                                            true,
		"iket revision diff":                                            true,
		"iket notification deliveries":                                  true,
		"iket notification show":                                        true,
		"iket proposal list":                                            true,
		"iket proposal queue":                                           true,
		"iket proposal show":                                            true,
		"iket proposal readiness":                                       true,
		"iket proposal verify":                                          true,
		"iket proposal canary status":                                   true,
		"iket proposal canary evaluate":                                 true,
		"iket config diff":                                              true,
		"iket service diff":                                             true,
		"iket route diff-create":                                        true,
		"iket route diff-update":                                        true,
	}

	if cmdPath == "iket gateway config" && len(args) == 0 {
		return false
	}
	return !safeCommandPaths[cmdPath]
}

func strictRevisionMetadataRequirements(cmd *cobra.Command, args []string) (requireLabel bool, requireNote bool, requireChangeRef bool) {
	if cmd == nil || dryRun {
		return false, false, false
	}
	cmdPath := cmd.CommandPath()
	if !isDangerousCommandPath(cmdPath, args) {
		return false, false, false
	}

	requireLabel = true
	highImpact := map[string]bool{
		"iket service delete":   true,
		"iket route delete":     true,
		"iket route disable":    true,
		"iket plugin disable":   true,
		"iket client delete":    true,
		"iket client disable":   true,
		"iket client enable":    true,
		"iket client rotate":    true,
		"iket client update":    true,
		"iket backup restore":   true,
		"iket revision restore": true,
	}
	if highImpact[cmdPath] {
		return true, true, true
	}

	switch cmdPath {
	case "iket proposal approve", "iket proposal apply", "iket proposal reject", "iket proposal canary advance", "iket proposal canary reconcile", "iket proposal canary expand", "iket proposal canary complete":
		return false, false, false
	case "iket config apply", "iket service apply":
		replace, _ := cmd.Flags().GetBool("replace")
		return true, replace, replace
	case "iket config propose", "iket service propose":
		replace, _ := cmd.Flags().GetBool("replace")
		return true, replace, replace
	case "iket push config", "iket push services":
		strategy, _ := cmd.Flags().GetString("strategy")
		replace := strings.EqualFold(strings.TrimSpace(strategy), "replace")
		return true, replace, replace
	case "iket gateway config":
		return len(args) > 0, len(args) > 0, len(args) > 0
	default:
		return true, false, false
	}
}

func main() {
	rootCmd.PersistentFlags().BoolVarP(&force, "force", "f", false, "Force execution without confirmation")
	rootCmd.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "Simulate the command without making changes")
	rootCmd.PersistentFlags().StringVar(&revisionLabel, "label", "", "Attach a short label to recorded configuration revisions for mutating commands")
	rootCmd.PersistentFlags().StringVar(&revisionNote, "note", "", "Attach a human note to recorded configuration revisions for mutating commands")
	rootCmd.PersistentFlags().StringVar(&changeRef, "change-ref", "", "Attach a change ticket, rollout ID, or external reference to recorded configuration revisions")

	initCertCmd(rootCmd)
	initContextCmd(rootCmd)
	initSetupCmd(rootCmd)
	initEnrollCmd(rootCmd)
	initServerCmd(rootCmd)
	initGenCmd(rootCmd)
	initUpdateCmd(rootCmd)
	initMigrateCmd(rootCmd)
	initOpenAPICmd(rootCmd)
	initConfigApplyCmd(rootCmd)
	initPushCmd(rootCmd)
	initPullCmd(rootCmd)
	initGatewayCmd(rootCmd)
	initServiceCmd(rootCmd)
	initRouteCmd(rootCmd)
	initPluginCmd(rootCmd)
	initClientCmd(rootCmd)
	initLogsCmd(rootCmd)
	initSimulateCmd(rootCmd)
	initAdminCoverageCmds(rootCmd)

	if err := rootCmd.Execute(); err != nil {
		var exitErr cliExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		fmt.Println(formatCLIError(err))
		os.Exit(1)
	}
}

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
		selfTestPath      string
		selfTestMethod    string
		selfTestHeaders   []string
		selfTestBucketKey string
		selfTestPrincipal simulatePrincipalInput
	)
	selfTestCmd := &cobra.Command{
		Use:   "self-test",
		Short: "Run config self-test for a sample request",
		RunE: func(cmd *cobra.Command, args []string) error {
			principal, err := buildSamplePrincipal(selfTestPrincipal)
			if err != nil {
				return err
			}
			values := url.Values{}
			values.Set("path", selfTestPath)
			values.Set("method", strings.ToUpper(selfTestMethod))
			if strings.TrimSpace(selfTestBucketKey) != "" {
				values.Set("bucket_key", strings.TrimSpace(selfTestBucketKey))
			}
			appendSamplePrincipalQuery(values, principal)
			for _, header := range selfTestHeaders {
				if strings.TrimSpace(header) != "" {
					values.Add("header", strings.TrimSpace(header))
				}
			}
			apiPath := "/api/v1/gateway/config/self-test?" + values.Encode()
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
	selfTestCmd.Flags().StringSliceVar(&selfTestHeaders, "header", nil, "Optional route-match header in Name:Value format; repeat as needed")
	selfTestCmd.Flags().StringVar(&selfTestBucketKey, "bucket-key", "", "Optional rollout bucket key for percent-gated routes")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.PrincipalFile, "principal-file", "", "Optional JSON file describing a sample principal for auth-aware self-test")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.Source, "principal-source", "", "Sample principal source such as jwt, oauth2, apikey, mtls, or basic_auth")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.Subject, "principal-subject", "", "Sample principal subject")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.Issuer, "principal-issuer", "", "Sample principal issuer")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.ClientID, "principal-client-id", "", "Sample principal client ID")
	selfTestCmd.Flags().StringVar(&selfTestPrincipal.Tenant, "principal-tenant", "", "Sample principal tenant attribute")
	selfTestCmd.Flags().StringSliceVar(&selfTestPrincipal.Roles, "role", nil, "Sample principal role; repeat as needed")
	selfTestCmd.Flags().StringSliceVar(&selfTestPrincipal.Groups, "group", nil, "Sample principal group; repeat as needed")
	selfTestCmd.Flags().StringSliceVar(&selfTestPrincipal.Scopes, "scope", nil, "Sample principal scope; repeat as needed")
	selfTestCmd.Flags().StringSliceVar(&selfTestPrincipal.Audience, "audience", nil, "Sample principal audience; repeat as needed")
	selfTestCmd.Flags().StringSliceVar(&selfTestPrincipal.Attributes, "attribute", nil, "Sample principal custom attribute in key=value form; repeat as needed")
	gatewayCmd.AddCommand(selfTestCmd)

	var (
		identityProviderConfigPath                    string
		identityProviderClaimMap                      string
		identityProviderSampleClaimsFile              string
		identityProviderBearerToken                   string
		identityProviderBearerTokenFile               string
		identityProviderLiveTokenIntrospection        bool
		identityProviderCompareClaimMap               string
		identityProviderCompareClaimsFile             string
		identityProviderCompareBearerToken            string
		identityProviderCompareBearerTokenFile        string
		identityProviderCompareLiveTokenIntrospection bool
		identityProviderAuthorizationPolicy           string
		identityProviderRoutePath                     string
		identityProviderRouteMethod                   string
		identityProviderRouteHeaders                  []string
		identityProviderRouteBucketKey                string
		identityProviderCompareRoutePath              string
		identityProviderCompareRouteMethod            string
		identityProviderCompareRouteHeaders           []string
		identityProviderCompareRouteBucketKey         string
		identityProviderLDAPUsername                  string
		identityProviderLDAPPasswordRef               string
		identityProviderJSON                          bool
		identityProviderTimeout                       string
	)
	identityProviderTestCmd := &cobra.Command{
		Use:   "identity-provider-test <name>",
		Short: "Inspect one identity provider's federation reachability and config",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityProviderTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			cfg, source, err := loadConfigForIdentityProviderTest(identityProviderConfigPath)
			if err != nil {
				return err
			}
			sampleClaims, err := loadSampleClaimsMap(identityProviderSampleClaimsFile)
			if err != nil {
				return err
			}
			compareSampleClaims, err := loadSampleClaimsMap(identityProviderCompareClaimsFile)
			if err != nil {
				return err
			}
			bearerToken, err := readSampleBearerToken(simulatePrincipalInput{
				BearerToken:     identityProviderBearerToken,
				BearerTokenFile: identityProviderBearerTokenFile,
			})
			if err != nil {
				return err
			}
			compareBearerToken, err := readSampleBearerToken(simulatePrincipalInput{
				BearerToken:     identityProviderCompareBearerToken,
				BearerTokenFile: identityProviderCompareBearerTokenFile,
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(bearerToken) != "" && strings.TrimSpace(identityProviderRoutePath) == "" {
				return fmt.Errorf("--bearer-token and --bearer-token-file require --route-path")
			}
			if strings.TrimSpace(compareBearerToken) != "" && strings.TrimSpace(identityProviderRoutePath) == "" && strings.TrimSpace(identityProviderCompareRoutePath) == "" {
				return fmt.Errorf("--compare-bearer-token and --compare-bearer-token-file require --route-path or --compare-route-path")
			}
			routeHeaders, err := parseSimulateHeaders(identityProviderRouteHeaders)
			if err != nil {
				return err
			}
			compareRouteHeaders, err := parseSimulateHeaders(identityProviderCompareRouteHeaders)
			if err != nil {
				return err
			}
			report, err := inspectIdentityProvider(cfg, args[0], source, identityProviderClaimMap, identityProviderSampleClaimsFile, sampleClaims, bearerToken, identityProviderLiveTokenIntrospection, identityProviderCompareClaimMap, identityProviderCompareClaimsFile, compareSampleClaims, compareBearerToken, identityProviderCompareLiveTokenIntrospection, identityProviderAuthorizationPolicy, identityProviderRoutePath, identityProviderRouteMethod, routeHeaders, identityProviderRouteBucketKey, identityProviderCompareRoutePath, identityProviderCompareRouteMethod, compareRouteHeaders, identityProviderCompareRouteBucketKey, identityProviderLDAPUsername, identityProviderLDAPPasswordRef, timeout)
			if err != nil {
				return err
			}
			if identityProviderJSON {
				return printJSON(report)
			}
			return printIdentityProviderTestReport(report)
		},
	}
	identityProviderTestCmd.Flags().StringVar(&identityProviderConfigPath, "config", "", "Optional local config.yaml to inspect instead of the active remote context")
	identityProviderTestCmd.Flags().StringVar(&identityProviderClaimMap, "claim-map", "", "Optional claim map to use for normalized principal preview")
	identityProviderTestCmd.Flags().StringVar(&identityProviderSampleClaimsFile, "sample-claims-file", "", "Optional JSON or YAML claims object to normalize through the provider claim map")
	identityProviderTestCmd.Flags().StringVar(&identityProviderBearerToken, "bearer-token", "", "Optional sample bearer token to normalize through the selected route contract")
	identityProviderTestCmd.Flags().StringVar(&identityProviderBearerTokenFile, "bearer-token-file", "", "Optional file containing a sample bearer token to normalize through the selected route contract")
	identityProviderTestCmd.Flags().BoolVar(&identityProviderLiveTokenIntrospection, "live-token-introspection", false, "Allow provider-backed oauth2 introspection for opaque sample bearer tokens")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareClaimMap, "compare-claim-map", "", "Optional second claim map to compare against the primary normalized principal preview")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareClaimsFile, "compare-sample-claims-file", "", "Optional second JSON or YAML claims object to compare against the primary normalized principal preview")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareBearerToken, "compare-bearer-token", "", "Optional second sample bearer token to compare against the primary route contract preview")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareBearerTokenFile, "compare-bearer-token-file", "", "Optional file containing a second sample bearer token to compare against the primary route contract preview")
	identityProviderTestCmd.Flags().BoolVar(&identityProviderCompareLiveTokenIntrospection, "compare-live-token-introspection", false, "Allow provider-backed oauth2 introspection for the comparison opaque sample bearer token")
	identityProviderTestCmd.Flags().StringVar(&identityProviderAuthorizationPolicy, "authorization-policy", "", "Optional authorization policy to evaluate against the normalized principal previews")
	identityProviderTestCmd.Flags().StringVar(&identityProviderRoutePath, "route-path", "", "Optional route path to preview route auth, authorization, and identity projection behavior")
	identityProviderTestCmd.Flags().StringVar(&identityProviderRouteMethod, "route-method", "GET", "Optional route method to pair with --route-path")
	identityProviderTestCmd.Flags().StringSliceVar(&identityProviderRouteHeaders, "route-header", nil, "Optional route-match header in Name:Value format; repeat as needed")
	identityProviderTestCmd.Flags().StringVar(&identityProviderRouteBucketKey, "route-bucket-key", "", "Optional rollout bucket key to pair with --route-path for percent-gated routes")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareRoutePath, "compare-route-path", "", "Optional second route path to compare against the primary route contract")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareRouteMethod, "compare-route-method", "GET", "Optional second route method to pair with --compare-route-path")
	identityProviderTestCmd.Flags().StringSliceVar(&identityProviderCompareRouteHeaders, "compare-route-header", nil, "Optional second route-match header in Name:Value format; repeat as needed")
	identityProviderTestCmd.Flags().StringVar(&identityProviderCompareRouteBucketKey, "compare-route-bucket-key", "", "Optional second rollout bucket key to pair with --compare-route-path for percent-gated routes")
	identityProviderTestCmd.Flags().StringVar(&identityProviderLDAPUsername, "ldap-username", "", "Optional LDAP username for a live ldap_bind check")
	identityProviderTestCmd.Flags().StringVar(&identityProviderLDAPPasswordRef, "ldap-password-ref", "", "Secret ref for the LDAP password used with --ldap-username")
	identityProviderTestCmd.Flags().BoolVar(&identityProviderJSON, "json", false, "Print the provider inspection as JSON")
	identityProviderTestCmd.Flags().StringVar(&identityProviderTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	gatewayCmd.AddCommand(identityProviderTestCmd)
	initIdentityScenarioCmd(gatewayCmd)

	rootCmd.AddCommand(gatewayCmd)
}

func initServiceCmd(rootCmd *cobra.Command) {
	serviceCmd := &cobra.Command{
		Use:   "service",
		Short: "Service management",
	}

	serviceCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List services",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/services", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	// Add Wizard-based Create and Set
	initServiceWizard(serviceCmd)
	initServiceSet(serviceCmd)

	var (
		applyReplace        bool
		applyMerge          bool
		proposeReplace      bool
		proposeMerge        bool
		proposer            string
		environment         string
		notBefore           string
		canaryServices      []string
		canaryRoutes        []string
		canaryHeaders       []string
		canaryPercent       int
		canarySteps         []int
		canaryMinRequests   int
		canaryMaxErrorRate  float64
		canaryMaxP95Latency string
		canaryAuto          bool
		canaryAutoInterval  string
		canaryAutoReviewer  string
		diffReplace         bool
		diffMerge           bool
	)
	applyCmd := &cobra.Command{
		Use:   "apply [file]",
		Short: "Apply services from a file to the remote gateway",
		Long:  "Apply a full service definition file to the remote gateway. Use --replace to replace the entire remote services set, or --merge to merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if applyReplace && applyMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if applyReplace {
				strategy = "replace"
			}
			if applyMerge {
				strategy = "merge"
			}
			return runPush(args[0], "/api/v1/services", strategy)
		},
	}
	applyCmd.Flags().BoolVar(&applyReplace, "replace", false, "Replace the entire remote services set with the file contents")
	applyCmd.Flags().BoolVar(&applyMerge, "merge", false, "Merge the file contents into the current remote services set")
	serviceCmd.AddCommand(applyCmd)

	proposeCmd := &cobra.Command{
		Use:   "propose [file]",
		Short: "Create a pending service proposal from a file",
		Long:  "Create a pending proposal instead of applying a service definition file immediately. Use --replace to propose replacing the entire remote services set, or --merge to propose a merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if proposeReplace && proposeMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if proposeReplace {
				strategy = "replace"
			}
			if proposeMerge {
				strategy = "merge"
			}
			return runPushWithMode(args[0], "/api/v1/services", strategy, false, true, proposer, environment, notBefore, canaryServices, canaryRoutes, canaryHeaders, canaryPercent, canarySteps, canaryMinRequests, canaryMaxErrorRate, canaryMaxP95Latency, canaryAuto, canaryAutoInterval, canaryAutoReviewer)
		},
	}
	proposeCmd.Flags().BoolVar(&proposeReplace, "replace", false, "Create a proposal for replacing the entire remote services set")
	proposeCmd.Flags().BoolVar(&proposeMerge, "merge", false, "Create a proposal for merging into the current remote services set")
	proposeCmd.Flags().StringVar(&proposer, "proposer", "", "Identity to record as the proposal creator")
	proposeCmd.Flags().StringVar(&environment, "env", "", "Environment name to record on the proposal, such as staging or prod")
	proposeCmd.Flags().StringVar(&notBefore, "not-before", "", "Do not allow proposal apply before this RFC3339 timestamp")
	proposeCmd.Flags().StringSliceVar(&canaryServices, "canary-service", nil, "Optional service names to apply first during canary rollout")
	proposeCmd.Flags().StringSliceVar(&canaryRoutes, "canary-route", nil, "Optional route selectors to apply first during canary rollout, for example identity:/auth/{rest:.*}")
	proposeCmd.Flags().StringSliceVar(&canaryHeaders, "canary-header", nil, "Optional header matchers to activate canary routes, for example X-Iket-Canary=identity-v2")
	proposeCmd.Flags().IntVar(&canaryPercent, "canary-percent", 0, "Optional percentage of traffic to shift to canary routes, between 1 and 99")
	proposeCmd.Flags().IntSliceVar(&canarySteps, "canary-step", nil, "Optional canary progression steps, for example --canary-step 10 --canary-step 25 --canary-step 50 --canary-step 100")
	proposeCmd.Flags().IntVar(&canaryMinRequests, "canary-min-requests", 0, "Optional minimum observed canary requests required before completing the canary")
	proposeCmd.Flags().Float64Var(&canaryMaxErrorRate, "canary-max-error-rate", 0, "Optional maximum 5xx error rate allowed for the canary, between 0 and 1")
	proposeCmd.Flags().StringVar(&canaryMaxP95Latency, "canary-max-p95-latency", "", "Optional maximum p95 latency allowed for the canary, for example 500ms or 2s")
	proposeCmd.Flags().BoolVar(&canaryAuto, "canary-auto", false, "Automatically reconcile active canary rollout steps in the background")
	proposeCmd.Flags().StringVar(&canaryAutoInterval, "canary-auto-interval", "", "Optional interval for automatic canary reconcile, for example 30s or 5m")
	proposeCmd.Flags().StringVar(&canaryAutoReviewer, "canary-auto-reviewer", "", "Reviewer identity to record for automatic canary reconcile actions")
	serviceCmd.AddCommand(proposeCmd)

	diffCmd := &cobra.Command{
		Use:   "diff [file]",
		Short: "Preview service changes without applying them",
		Long:  "Preview how a service definition file would change the remote gateway. Use --replace to preview a full remote service replacement, or --merge to preview a merge into the current state.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			strategy := "merge"
			if diffReplace && diffMerge {
				return fmt.Errorf("choose only one of --replace or --merge")
			}
			if diffReplace {
				strategy = "replace"
			}
			if diffMerge {
				strategy = "merge"
			}
			return runPushWithOptions(args[0], "/api/v1/services", strategy, true)
		},
	}
	diffCmd.Flags().BoolVar(&diffReplace, "replace", false, "Preview replacing the entire remote services set with the file contents")
	diffCmd.Flags().BoolVar(&diffMerge, "merge", false, "Preview merging the file contents into the current remote services set")
	serviceCmd.AddCommand(diffCmd)

	serviceCmd.AddCommand(&cobra.Command{
		Use:   "delete [name]",
		Short: "Delete a service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("DELETE", appendMutationOptions("/api/v1/services/"+args[0], false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(serviceCmd)
}

func initRouteCmd(rootCmd *cobra.Command) {
	routeCmd := &cobra.Command{
		Use:   "route",
		Short: "Route management",
	}

	routeCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List routes",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/routes", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	// Add Targeted Set capability
	initRouteSet(routeCmd)

	routeCmd.AddCommand(&cobra.Command{
		Use:   "enable [id]",
		Short: "Enable a route",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/routes/"+args[0]+"/enable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	routeCmd.AddCommand(&cobra.Command{
		Use:   "disable [id]",
		Short: "Disable a route",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/routes/"+args[0]+"/disable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(routeCmd)
}

func initPluginCmd(rootCmd *cobra.Command) {
	pluginCmd := &cobra.Command{
		Use:   "plugin",
		Short: "Plugin management",
	}

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/plugins", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "enable [name]",
		Short: "Enable a plugin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/plugins/"+args[0]+"/enable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	pluginCmd.AddCommand(&cobra.Command{
		Use:   "disable [name]",
		Short: "Disable a plugin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", appendMutationOptions("/api/v1/plugins/"+args[0]+"/disable", false), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	rootCmd.AddCommand(pluginCmd)
}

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
