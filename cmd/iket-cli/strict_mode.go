package main

import (
	"strings"

	"github.com/spf13/cobra"
)

func topLevelCommandName(cmd *cobra.Command) string {
	for cmd.Parent() != nil && cmd.Parent().Parent() != nil {
		cmd = cmd.Parent()
	}
	return cmd.Name()
}

func isDangerousCommandPath(cmdPath string, args []string) bool {
	safeCommandPaths := map[string]bool{
		"iket gateway status":                                                        true,
		"iket gateway edition":                                                       true,
		"iket gateway capabilities":                                                  true,
		"iket gateway capability":                                                    true,
		"iket gateway extension":                                                     true,
		"iket gateway extensions":                                                    true,
		"iket gateway self-test":                                                     true,
		"iket gateway metrics":                                                       true,
		"iket gateway system":                                                        true,
		"iket gateway backends":                                                      true,
		"iket gateway backend-telemetry":                                             true,
		"iket gateway route-policy":                                                  true,
		"iket gateway route-policy-diff":                                             true,
		"iket gateway limit-class-digest-profile":                                    true,
		"iket gateway limit-class-digest-profile-diff":                               true,
		"iket gateway limit-class-digest-profile-explain":                            true,
		"iket gateway limit-class-digest-profile-explain-diff":                       true,
		"iket gateway limit-class-digest-profile-explain-bundle":                     true,
		"iket gateway limit-class-digest-profile-explain-bundle-diff":                true,
		"iket gateway limit-class-digest-assertion-preset":                           true,
		"iket gateway limit-class-digest-assertion-preset-diff":                      true,
		"iket gateway limit-class-digest-assertion-group-preset":                     true,
		"iket gateway limit-class-digest-assertion-group-preset-diff":                true,
		"iket gateway limit-class-digest-assertion-group-preset-explain":             true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-bundle":      true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-bundle-diff": true,
		"iket gateway limit-class-digest-assertion-group-preset-explain-diff":        true,
		"iket gateway limit-class-digest-assertion-preset-explain":                   true,
		"iket gateway limit-class-digest-assertion-preset-explain-bundle":            true,
		"iket gateway limit-class-digest-assertion-preset-explain-bundle-diff":       true,
		"iket gateway limit-class-digest-assertion-preset-explain-diff":              true,
		"iket gateway limit-hits":                                                    true,
		"iket gateway limit-buckets":                                                 true,
		"iket gateway limit-classes":                                                 true,
		"iket gateway limit-class-alerts":                                            true,
		"iket gateway limit-class-snoozes":                                           true,
		"iket gateway notify-limit-class-snoozes":                                    true,
		"iket gateway limit-class-incidents":                                         true,
		"iket gateway acknowledge-limit-class-incident":                              true,
		"iket gateway snooze-limit-class-incident":                                   true,
		"iket gateway notify-limit-class-alerts":                                     true,
		"iket gateway limit-alerts":                                                  true,
		"iket gateway notify-limit-alerts":                                           true,
		"iket gateway policy-hits":                                                   true,
		"iket gateway policy-alerts":                                                 true,
		"iket gateway shadow-report":                                                 true,
		"iket gateway shadow-evaluate":                                               true,
		"iket simulate":                                                              true,
		"iket test":                                                                  true,
		"iket service list":                                                          true,
		"iket route list":                                                            true,
		"iket route get":                                                             true,
		"iket logs tail":                                                             true,
		"iket logs list":                                                             true,
		"iket logs trace":                                                            true,
		"iket plugin list":                                                           true,
		"iket plugin get":                                                            true,
		"iket plugin status":                                                         true,
		"iket plugin health":                                                         true,
		"iket plugin diff-config":                                                    true,
		"iket client list":                                                           true,
		"iket client get":                                                            true,
		"iket context list":                                                          true,
		"iket context test":                                                          true,
		"iket context cert-status":                                                  true,
		"iket context cert-generations":                                            true,
		"iket cert status":                                                           true,
		"iket cert list-remote":                                                      true,
		"iket backup list":                                                           true,
		"iket revision list":                                                         true,
		"iket revision show":                                                         true,
		"iket revision diff":                                                         true,
		"iket notification deliveries":                                               true,
		"iket notification show":                                                     true,
		"iket proposal list":                                                         true,
		"iket proposal queue":                                                        true,
		"iket proposal show":                                                         true,
		"iket proposal readiness":                                                    true,
		"iket proposal verify":                                                       true,
		"iket proposal canary status":                                                true,
		"iket proposal canary evaluate":                                              true,
		"iket config diff":                                                           true,
		"iket service diff":                                                          true,
		"iket route diff-create":                                                     true,
		"iket route diff-update":                                                     true,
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
	if cmd.CommandPath() == "iket context cert-cleanup" {
		apply, _ := cmd.Flags().GetBool("apply")
		if !apply {
			return false, false, false
		}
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
		"iket context cert-rollback": true,
		"iket context cert-cleanup":  true,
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
