package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func matchDockerWarningsForPolicy(warnings []dockerWizardWarning, selectors []string) ([]dockerWizardWarning, error) {
	if len(selectors) == 0 || len(warnings) == 0 {
		return nil, nil
	}

	supportedCategories := make(map[string]struct{}, len(supportedDockerWarningCategories))
	for _, category := range supportedDockerWarningCategories {
		supportedCategories[category] = struct{}{}
	}

	selectedCategories := make(map[string]struct{}, len(selectors))
	matchAll := false
	for _, selector := range selectors {
		normalized := strings.ToLower(strings.TrimSpace(selector))
		if normalized == "" {
			continue
		}
		if normalized == "all" {
			matchAll = true
			continue
		}
		if _, ok := supportedCategories[normalized]; !ok {
			return nil, fmt.Errorf("unsupported warning category %q; expected all or one of: %s", selector, strings.Join(supportedDockerWarningCategories, ", "))
		}
		selectedCategories[normalized] = struct{}{}
	}

	if !matchAll && len(selectedCategories) == 0 {
		return nil, nil
	}

	matching := make([]dockerWizardWarning, 0, len(warnings))
	for _, warning := range warnings {
		if matchAll {
			matching = append(matching, warning)
			continue
		}
		if _, ok := selectedCategories[warning.Category]; ok {
			matching = append(matching, warning)
		}
	}
	return matching, nil
}

func normalizeDockerWarningReportFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md":
		return "markdown", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("unsupported warning report format %q; choose markdown or json", format)
	}
}

type dockerWarningReport struct {
	GeneratedAt     string                           `json:"generated_at"`
	Deployment      string                           `json:"deployment"`
	OutputMode      string                           `json:"output_mode"`
	OutputDirectory string                           `json:"output_directory"`
	FailOnWarning   []string                         `json:"fail_on_warning,omitempty"`
	BlockingMatches []dockerWizardWarning            `json:"blocking_matches,omitempty"`
	Warnings        []dockerWizardWarning            `json:"warnings,omitempty"`
	GroupedWarnings map[string][]dockerWizardWarning `json:"grouped_warnings,omitempty"`
}

func newDockerWarningReport(answers dockerWizardAnswers, warnings []dockerWizardWarning, selectors []string, matchingWarnings []dockerWizardWarning) dockerWarningReport {
	return dockerWarningReport{
		GeneratedAt:     time.Now().Format(time.RFC3339),
		Deployment:      normalizeDeploymentName(answers.DeploymentName),
		OutputMode:      normalizeOutputMode(answers.OutputMode),
		OutputDirectory: strings.TrimSpace(answers.OutputDir),
		FailOnWarning:   selectors,
		BlockingMatches: matchingWarnings,
		Warnings:        warnings,
		GroupedWarnings: groupDockerWizardWarnings(warnings),
	}
}

func formatDockerWarningReport(format string, answers dockerWizardAnswers, warnings []dockerWizardWarning, selectors []string, matchingWarnings []dockerWizardWarning) (string, error) {
	normalizedFormat, err := normalizeDockerWarningReportFormat(format)
	if err != nil {
		return "", err
	}
	report := newDockerWarningReport(answers, warnings, selectors, matchingWarnings)

	if normalizedFormat == "json" {
		data, marshalErr := json.MarshalIndent(report, "", "  ")
		if marshalErr != nil {
			return "", marshalErr
		}
		return string(append(data, '\n')), nil
	}

	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Docker Generator Warning Report\n\n")
	fmt.Fprintf(&builder, "- generated_at: %s\n", report.GeneratedAt)
	fmt.Fprintf(&builder, "- deployment: %s\n", report.Deployment)
	fmt.Fprintf(&builder, "- output_mode: %s\n", report.OutputMode)
	fmt.Fprintf(&builder, "- output_directory: %s\n", report.OutputDirectory)
	if len(report.FailOnWarning) == 0 {
		fmt.Fprintf(&builder, "- fail_on_warning: none\n")
	} else {
		fmt.Fprintf(&builder, "- fail_on_warning: %s\n", strings.Join(report.FailOnWarning, ", "))
	}
	if len(report.BlockingMatches) == 0 {
		fmt.Fprintf(&builder, "- blocking_matches: none\n\n")
	} else {
		fmt.Fprintf(&builder, "- blocking_matches: %d\n\n", len(report.BlockingMatches))
	}

	if len(report.Warnings) == 0 {
		fmt.Fprintf(&builder, "## Warnings\n\nNo warnings detected.\n")
	} else {
		fmt.Fprintf(&builder, "## Warnings (%d)\n\n", len(report.Warnings))
		for _, category := range supportedDockerWarningCategories {
			items := report.GroupedWarnings[category]
			if len(items) == 0 {
				continue
			}
			fmt.Fprintf(&builder, "### %s (%d)\n\n", category, len(items))
			for _, warning := range items {
				fmt.Fprintf(&builder, "- %s\n", warning.Message)
			}
			fmt.Fprintf(&builder, "\n")
		}
	}

	if len(report.BlockingMatches) > 0 {
		fmt.Fprintf(&builder, "## Blocking Matches\n\n")
		for _, warning := range report.BlockingMatches {
			fmt.Fprintf(&builder, "- %s: %s\n", warning.Category, warning.Message)
		}
	}

	return builder.String(), nil
}

func writeDockerWarningReport(path string, format string, answers dockerWizardAnswers, warnings []dockerWizardWarning, selectors []string, matchingWarnings []dockerWizardWarning) error {
	resolvedPath, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(resolvedPath), 0755); err != nil {
		return err
	}
	reportText, err := formatDockerWarningReport(format, answers, warnings, selectors, matchingWarnings)
	if err != nil {
		return err
	}
	return os.WriteFile(resolvedPath, []byte(reportText), 0644)
}

func collectDockerWizardWarnings(answers dockerWizardAnswers) []dockerWizardWarning {
	warnings := make([]dockerWizardWarning, 0, 8)

	if strings.Contains(strings.ToLower(strings.TrimSpace(answers.ImageName)), ":latest") {
		warnings = append(warnings, dockerWizardWarning{Category: "deployment", Message: "image uses a `latest` tag; pin a versioned image for repeatable deployments"})
	}
	if strings.ToLower(strings.TrimSpace(answers.Timezone)) == "utc" {
		warnings = append(warnings, dockerWizardWarning{Category: "deployment", Message: "timezone is still the default UTC value"})
	}

	switch strings.ToLower(strings.TrimSpace(answers.AuthMode)) {
	case "apikey":
		if strings.Contains(strings.ToLower(strings.TrimSpace(answers.APIKeyClientKey)), "replace-me") {
			warnings = append(warnings, dockerWizardWarning{Category: "security", Message: "api key client key still uses a placeholder secret"})
		}
	case "jwt":
		if strings.EqualFold(strings.TrimSpace(answers.JWTAlgorithm), "HS256") &&
			strings.Contains(strings.ToLower(strings.TrimSpace(answers.JWTSecret)), "replace-me") {
			warnings = append(warnings, dockerWizardWarning{Category: "security", Message: "jwt shared secret still uses a placeholder value"})
		}
	case "oauth2":
		if strings.Contains(strings.ToLower(strings.TrimSpace(answers.OAuth2ClientSecret)), "replace-me") {
			warnings = append(warnings, dockerWizardWarning{Category: "security", Message: "oauth2 client secret still uses a placeholder value"})
		}
	}

	services := answers.Services
	if len(services) == 0 {
		services = []generatedServiceAnswers{defaultGeneratedService(answers)}
	}
	for _, service := range services {
		host := strings.ToLower(strings.TrimSpace(service.Host))
		if strings.Contains(host, "localhost") || strings.Contains(host, "127.0.0.1") {
			warnings = append(warnings, dockerWizardWarning{Category: "local-dev", Message: fmt.Sprintf("service %q still points to a localhost upstream", strings.TrimSpace(service.Name))})
		}
	}

	return warnings
}

func groupDockerWizardWarnings(warnings []dockerWizardWarning) map[string][]dockerWizardWarning {
	grouped := make(map[string][]dockerWizardWarning, 3)
	for _, warning := range warnings {
		grouped[warning.Category] = append(grouped[warning.Category], warning)
	}
	return grouped
}

