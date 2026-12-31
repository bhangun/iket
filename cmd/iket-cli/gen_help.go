package main

import "strings"

func buildGenCommandLongHelp() string {
	return "Launch an interactive generator for Docker-first Iket deployments, including config.yaml and service.yaml scaffolds.\n\n" +
		"Supported override keys for `--set` and `--from-env`:\n  - " + strings.Join(supportedDockerPresetOverrideKeys, "\n  - ") + "\n\n" +
		"Auth requirements:\n" + formatDockerAuthRequirementsBlock("  ") + "\n" +
		"Preflight checks:\n" + formatDockerPreflightChecksBlock("  ") + "\n" +
		"Warning policy:\n" +
		"  - `--fail-on-warning all` blocks generation on any warning\n" +
		"  - `--fail-on-warning security` blocks generation only on security warnings\n" +
		"  - `--warning-report ./warnings.md` writes a review artifact for local runs or CI\n" +
		"  - `--warning-report-format json` emits machine-readable warnings for CI parsing\n" +
		"  - `--print-warning-summary json` prints the warning payload to stdout\n" +
		"  - categories: " + strings.Join(supportedDockerWarningCategories, ", ") + "\n\n" +
		"Examples:\n" +
		"  iket gen --docker --preset ./presets/base.yaml --set deployment-name=team-a --set http-port=8088 --yes\n" +
		"  iket gen --docker --preset ./presets/base.yaml --from-env IKET_GEN_ --yes\n" +
		"  iket gen --docker --preset ./presets/base.yaml --fail-on-warning security --warning-report ./warnings.json --warning-report-format json --yes\n" +
		"  iket gen --docker --preset ./presets/base.yaml --print-warning-summary json --yes"
}

func formatDockerAuthRequirementsBlock(indent string) string {
	lines := []string{
		indent + "- public: no extra auth fields required",
		indent + "- apikey: requires api-key-header-name, api-key-client-id, and api-key-client-key",
		indent + "- jwt: requires jwt-algorithm plus jwt-secret for HS256 or jwt-public-key-file for RS256",
		indent + "- oauth2: requires oauth2-introspect-url, oauth2-client-id, and oauth2-client-secret",
	}
	return strings.Join(lines, "\n") + "\n"
}

func formatDockerPreflightChecksBlock(indent string) string {
	lines := []string{
		indent + "- image-name must be set",
		indent + "- http-port, https-port, and enrollment-port must be numeric and unique",
		indent + "- each service needs a name and host",
		indent + "- each route needs at least one method",
		indent + "- protected routes must declare an auth_plugin",
	}
	return strings.Join(lines, "\n") + "\n"
}

func buildGenPresetCommandLongHelp() string {
	return "Create or inspect Docker generator preset files.\n\n" +
		"Supported override keys for `--set` and `--from-env`:\n  - " + strings.Join(supportedDockerPresetOverrideKeys, "\n  - ") + "\n\n" +
		"Auth requirements:\n" + formatDockerAuthRequirementsBlock("  ") + "\n" +
		"Preflight checks:\n" + formatDockerPreflightChecksBlock("  ") + "\n" +
		"Examples:\n" +
		"  iket gen preset --docker --auth-mode jwt --set deployment-name=team-a --output ./presets/team-a.yaml\n" +
		"  iket gen preset --docker --from-env IKET_PRESET_ --stdout\n" +
		"  iket gen preset --inspect ./presets/team-a.yaml"
}
