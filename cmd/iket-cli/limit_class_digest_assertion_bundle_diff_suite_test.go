package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplate(t *testing.T) {
	tests := []struct {
		name         string
		style        string
		want         []string
		wantCases    int
		wantProfiles int
	}{
		{
			name:         "default governed",
			want:         []string{"name: prod-bundle-diff", "profiles:", "prod-governance:", "adoption-warning:", "waiver:"},
			wantCases:    2,
			wantProfiles: 3,
		},
		{
			name:         "minimal",
			style:        "minimal",
			want:         []string{"name: bundle-diff", "diff_profiles: [policy]", "cases:", "audit-to-relaxed"},
			wantCases:    1,
			wantProfiles: 0,
		},
		{
			name:         "migration",
			style:        "migration",
			want:         []string{"name: migration-bundle-diff", "migration-adoption:", "migration-cutover:", "target-cutover-gate"},
			wantCases:    2,
			wantProfiles: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile = ""
				gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle = ""
			})
			path := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
			rootCmd := &cobra.Command{Use: "iket"}
			gatewayCmd := &cobra.Command{Use: "gateway"}
			initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
			rootCmd.AddCommand(gatewayCmd)
			args := []string{
				"gateway",
				"limit-class-digest-assertion-bundle-diff-suite",
				"--write-suite-template",
				path,
			}
			if tt.style != "" {
				args = append(args, "--template-style", tt.style)
			}
			rootCmd.SetArgs(args)

			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("write suite template returned error: %v", err)
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("failed to read written template: %v", err)
			}
			for _, expected := range tt.want {
				if !strings.Contains(string(content), expected) {
					t.Fatalf("expected template to contain %q, got %s", expected, content)
				}
			}

			manifest, err := loadLimitClassDigestAssertionBundleDiffSuiteManifest(path)
			if err != nil {
				t.Fatalf("written template should parse as a suite manifest: %v", err)
			}
			report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
				t.Fatalf("validate-only should not call API")
				return nil, 0, nil
			}, limitClassDigestAssertionBundleDiffSuiteOptions{
				ValidateOnly: true,
				Now:          time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC),
			})
			if report.Errors != 0 || report.Validated != tt.wantCases || len(report.SuiteProfileCatalog) != tt.wantProfiles {
				t.Fatalf("unexpected validation report for written template: %+v", report)
			}
		})
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateDefaultAdoption(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--write-ci-workflow-template",
		path,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"name: Iket Bundle Diff Suite",
		"security-events: write",
		"--file 'bundle-diff-suite.yaml'",
		"--adoption-ci",
		"--explain-ci-preset adoption",
		"--explain-gate-failures",
		"iket-bundle-diff-gates.md",
		"github/codeql-action/upload-sarif@v3",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template to contain %q, got %s", expected, output)
		}
	}
	if strings.Contains(output, "--strict-ci") {
		t.Fatalf("default ci workflow template should not use strict preset, got %s", output)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateStrictWithFile(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-preset",
		"strict",
		"--file",
		"suites/prod-bundle-diff.yaml",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write strict ci workflow template returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written strict ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"Bundle diff suite (strict)",
		"--file 'suites/prod-bundle-diff.yaml'",
		"--strict-ci",
		"--explain-ci-preset strict",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected strict ci workflow template to contain %q, got %s", expected, output)
		}
	}
	if strings.Contains(output, "--adoption-ci") {
		t.Fatalf("strict ci workflow template should not use adoption preset, got %s", output)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateWithInstallCommand(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-install-command",
		"curl -fsSL https://example.invalid/install-iket.sh | sh",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with install command returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"          curl -fsSL https://example.invalid/install-iket.sh | sh\n",
		"iket command was not found after --ci-workflow-install-command.",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with install command to contain %q, got %s", expected, output)
		}
	}
	if strings.Contains(output, "Replace this step with your team's Iket install command") {
		t.Fatalf("custom install command should replace placeholder guidance, got %s", output)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateRejectsUnknownPreset(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-preset",
		"surprise",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), `unsupported --ci-workflow-preset "surprise"`) {
		t.Fatalf("expected unsupported ci workflow preset error, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected ci workflow template file after invalid preset: %v", statErr)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPresetRequiresWriteTemplate(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--ci-workflow-preset",
		"strict",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-preset requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow preset requires write template error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteCIWorkflowInstallCommandRequiresWriteTemplate(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--ci-workflow-install-command",
		"brew install iket",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-install-command requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow install command requires write template error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateRejectsUnknownStyle(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle = ""
	})
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--write-suite-template",
		path,
		"--template-style",
		"surprise",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "unsupported --template-style") {
		t.Fatalf("expected unsupported template style error, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected template file after invalid style: %v", statErr)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteTemplateStyleRequiresWriteTemplate(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle = ""
	})
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(path, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		path,
		"--template-style",
		"minimal",
		"--validate-only",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--template-style requires --write-suite-template") {
		t.Fatalf("expected template style requires write-template error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteRejectsInvalidMaxSkipped(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped = -1
	})
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(path, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		path,
		"--validate-only",
		"--max-skipped",
		"-2",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--max-skipped must be -1 or greater") {
		t.Fatalf("expected invalid max skipped error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteMaxSkippedGate(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
		gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped = -1
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
defaults:
  diff_profiles: [policy]
cases:
  - name: selected
    tags: [prod]
    from_profile: audit
    to_profile: relaxed
  - name: skipped
    tags: [manual]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--include-tag",
		"prod",
		"--max-skipped",
		"0",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	err := rootCmd.Execute()
	exitErr, ok := err.(cliExitError)
	if !ok || exitErr.Code != routePolicyGateExitCode {
		t.Fatalf("expected max-skipped policy gate exit, got %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}
	var report limitClassDigestAssertionBundleDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse report: %v\n%s", err, data)
	}
	if report.Selected != 1 || report.Skipped != 1 || report.MaxSkipped == nil || *report.MaxSkipped != 0 || !limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report) || strings.Join(report.GateFailures, ",") != "max_skipped" {
		t.Fatalf("unexpected skipped gate report: %+v", report)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCIPresetJSONWithoutFile(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	outputPath := filepath.Join(t.TempDir(), "strict-ci-preset.json")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--explain-ci-preset",
		"strict",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain ci preset returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read ci preset explain: %v", err)
	}
	var explain limitClassDigestAssertionBundleDiffSuiteCIPresetExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse ci preset explain: %v\n%s", err, data)
	}
	if explain.Name != "strict" || !explain.HonorsExplicitOverrides || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.MutuallyExclusive, "--adoption-ci") {
		t.Fatalf("unexpected strict ci preset explain: %+v", explain)
	}
	output := string(data)
	for _, expected := range []string{`"flag": "--max-skipped"`, `"value": 0`, `"flag": "--require-suite-profile-selector"`, `"value": true`} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected strict ci preset JSON to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCIPresetMarkdownWithoutFile(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	outputPath := filepath.Join(t.TempDir(), "adoption-ci-preset.md")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--explain-ci-preset",
		"adoption",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain ci preset markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read ci preset markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite CI Preset: adoption",
		"| --min-selected | 1 |",
		"| --require-owner | true |",
		"## Unset By Default",
		"- --max-skipped",
		"- --fail-on-unused-suite-profile",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected adoption ci preset markdown to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCIPresetRejectsUnknown(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--explain-ci-preset",
		"surprise",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), `unsupported --explain-ci-preset "surprise"`) {
		t.Fatalf("expected unsupported ci preset error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCIPresetRejectsFile(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--explain-ci-preset",
		"strict",
		"--file",
		filepath.Join(t.TempDir(), "bundle-diff-suite.yaml"),
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-ci-preset cannot be combined with --file") {
		t.Fatalf("expected explain ci preset file conflict error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteStrictCIPresetAppliesCommonGates(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "strict-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: strict-ci-suite
profiles:
  prod-governance:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  unused-governance:
    owner: platform
    tags: [staged]
    diff_profiles: [policy]
defaults:
  owner: platform
  suite_profiles: [prod-governance]
cases:
  - name: selected
    tags: [prod]
    from_profile: audit
    to_profile: relaxed
  - name: skipped
    tags: [manual]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--strict-ci",
		"--exclude-tag",
		"manual",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	err := rootCmd.Execute()
	exitErr, ok := err.(cliExitError)
	if !ok || exitErr.Code != routePolicyGateExitCode {
		t.Fatalf("expected strict-ci policy gate exit, got %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read strict-ci report: %v", err)
	}
	var report limitClassDigestAssertionBundleDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse strict-ci report: %v\n%s", err, data)
	}
	if !report.StrictCI || report.MinSelected != 1 || report.MaxWarnings == nil || *report.MaxWarnings != 0 || report.MaxWaivers == nil || *report.MaxWaivers != 0 || report.MaxSkipped == nil || *report.MaxSkipped != 0 {
		t.Fatalf("strict-ci preset did not apply common budgets: %+v", report)
	}
	if report.MinSuiteProfileCoverage == nil || *report.MinSuiteProfileCoverage != 100 || report.FailOnWaiverExpiringWithin != "7d" {
		t.Fatalf("strict-ci preset did not apply profile or waiver gates: %+v", report)
	}
	if !report.FailOnExpiredWaiver || !report.FailOnUnusedSuiteProfile || !report.FailOnUnusedBaseline || !report.FailOnSuiteProfileError || !report.FailOnDuplicateCaseName {
		t.Fatalf("strict-ci preset did not apply fail-on gates: %+v", report)
	}
	if !report.RequireOwner || !report.RequireTag || !report.RequireSuiteProfile || !report.RequireSuiteProfileOwner || !report.RequireSuiteProfileTag || !report.RequireSuiteProfileSelector {
		t.Fatalf("strict-ci preset did not apply metadata gates: %+v", report)
	}
	if report.Selected != 1 || report.Skipped != 1 || report.Validated != 1 || report.Errors != 0 {
		t.Fatalf("unexpected strict-ci report summary: %+v", report)
	}
	for _, expected := range []string{"max_skipped", "unused_suite_profile"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(report.GateFailures, expected) {
			t.Fatalf("expected strict-ci gate failure %q, got %+v", expected, report.GateFailures)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainGateFailuresJSON(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "gate-explain.json")
	if err := os.WriteFile(suitePath, []byte(`
name: gate-explain-suite
profiles:
  prod-governance:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  staged-governance:
    owner: platform
    tags: [staged]
    diff_profiles: [policy]
defaults:
  owner: platform
  suite_profiles: [prod-governance]
cases:
  - name: selected
    tags: [prod]
    from_profile: audit
    to_profile: relaxed
  - name: skipped
    tags: [manual]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--strict-ci",
		"--exclude-tag",
		"manual",
		"--explain-gate-failures",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	err := rootCmd.Execute()
	exitErr, ok := err.(cliExitError)
	if !ok || exitErr.Code != routePolicyGateExitCode {
		t.Fatalf("expected gate explain to preserve gate exit, got %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read gate explain output: %v", err)
	}
	var explain limitClassDigestAssertionBundleDiffSuiteGateFailureExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse gate explain output: %v\n%s", err, data)
	}
	if explain.Suite != "gate-explain-suite" || !explain.StrictCI || explain.GateFailureCount != 2 {
		t.Fatalf("unexpected gate explain summary: %+v", explain)
	}
	maxSkipped := limitClassDigestAssertionBundleDiffSuiteTestGateFailureExplainItem(explain, "max_skipped")
	if maxSkipped == nil || maxSkipped.Scope != "case" || maxSkipped.Current == nil || *maxSkipped.Current != 1 || maxSkipped.Limit == nil || *maxSkipped.Limit != 0 || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(maxSkipped.Cases, "skipped") {
		t.Fatalf("expected max_skipped explain detail, got %+v", maxSkipped)
	}
	unusedProfile := limitClassDigestAssertionBundleDiffSuiteTestGateFailureExplainItem(explain, "unused_suite_profile")
	if unusedProfile == nil || unusedProfile.Scope != "profile" || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(unusedProfile.Profiles, "staged-governance") || unusedProfile.Remediation == "" {
		t.Fatalf("expected unused suite profile explain detail, got %+v", unusedProfile)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteStrictCIPresetHonorsExplicitOverrides(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "strict-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: strict-ci-suite
profiles:
  prod-governance:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  unused-governance:
    owner: platform
    tags: [staged]
    diff_profiles: [policy]
defaults:
  owner: platform
  suite_profiles: [prod-governance]
cases:
  - name: selected
    tags: [prod]
    from_profile: audit
    to_profile: relaxed
  - name: skipped
    tags: [manual]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--strict-ci",
		"--exclude-tag",
		"manual",
		"--max-skipped",
		"2",
		"--fail-on-unused-suite-profile=false",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("strict-ci with explicit overrides returned error: %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read strict-ci report: %v", err)
	}
	var report limitClassDigestAssertionBundleDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse strict-ci report: %v\n%s", err, data)
	}
	if !report.StrictCI || report.MaxSkipped == nil || *report.MaxSkipped != 2 {
		t.Fatalf("expected explicit max-skipped override to win, got %+v", report)
	}
	if report.FailOnUnusedSuiteProfile {
		t.Fatalf("expected explicit fail-on-unused-suite-profile=false override to win, got %+v", report)
	}
	if len(report.GateFailures) != 0 {
		t.Fatalf("expected explicit overrides to avoid strict-ci gate failures, got %+v", report.GateFailures)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteAdoptionCIPresetAppliesSoftGates(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "adoption-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: adoption-ci-suite
profiles:
  prod-governance:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  unused-governance:
    owner: platform
    tags: [staged]
    diff_profiles: [policy]
defaults:
  owner: platform
  tags: [prod]
  suite_profiles: [prod-governance]
cases:
  - name: duplicated
    from_profile: audit
    to_profile: relaxed
  - name: duplicated
    from_profile: audit
    to_profile: strict
  - name: skipped
    tags: [manual]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--adoption-ci",
		"--exclude-tag",
		"manual",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	err := rootCmd.Execute()
	exitErr, ok := err.(cliExitError)
	if !ok || exitErr.Code != routePolicyGateExitCode {
		t.Fatalf("expected adoption-ci duplicate-name gate exit, got %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read adoption-ci report: %v", err)
	}
	var report limitClassDigestAssertionBundleDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse adoption-ci report: %v\n%s", err, data)
	}
	if !report.AdoptionCI || report.StrictCI {
		t.Fatalf("expected adoption-ci report marker only, got %+v", report)
	}
	if report.MinSelected != 1 || !report.FailOnExpiredWaiver || report.FailOnWaiverExpiringWithin != "7d" || !report.FailOnUnusedBaseline || !report.FailOnSuiteProfileError || !report.FailOnDuplicateCaseName {
		t.Fatalf("adoption-ci preset did not apply expected gates: %+v", report)
	}
	if !report.RequireOwner || !report.RequireTag || report.RequireSuiteProfile || report.RequireSuiteProfileOwner || report.RequireSuiteProfileTag || report.RequireSuiteProfileSelector {
		t.Fatalf("adoption-ci preset applied unexpected metadata strictness: %+v", report)
	}
	if report.MaxWarnings != nil || report.MaxWaivers != nil || report.MaxSkipped != nil || report.MinSuiteProfileCoverage != nil || report.FailOnUnusedSuiteProfile {
		t.Fatalf("adoption-ci preset should leave warning/waiver/skipped/profile budgets permissive: %+v", report)
	}
	if report.Selected != 2 || report.Skipped != 1 || report.Validated != 2 || report.Errors != 0 || len(report.UnusedSuiteProfiles) != 1 {
		t.Fatalf("unexpected adoption-ci report summary: %+v", report)
	}
	if len(report.GateFailures) != 1 || report.GateFailures[0] != "duplicate_case_name" {
		t.Fatalf("expected only duplicate_case_name gate failure, got %+v", report.GateFailures)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteAdoptionCIPresetHonorsExplicitOverrides(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "adoption-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: adoption-ci-suite
profiles:
  prod-governance:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
defaults:
  tags: [prod]
  diff_profiles: [policy]
cases:
  - name: duplicated
    from_profile: audit
    to_profile: relaxed
  - name: duplicated
    from_profile: audit
    to_profile: strict
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--adoption-ci",
		"--require-owner=false",
		"--fail-on-duplicate-case-name=false",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("adoption-ci with explicit overrides returned error: %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read adoption-ci report: %v", err)
	}
	var report limitClassDigestAssertionBundleDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse adoption-ci report: %v\n%s", err, data)
	}
	if !report.AdoptionCI || report.RequireOwner || report.FailOnDuplicateCaseName {
		t.Fatalf("expected explicit adoption-ci overrides to win, got %+v", report)
	}
	if report.DuplicateCaseNameCount != 1 || len(report.GateFailures) != 0 {
		t.Fatalf("expected duplicate names to report without gating, got %+v", report)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteRejectsCombinedCIPresets(t *testing.T) {
	resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest()
	t.Cleanup(resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest)
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: combined-ci-suite
cases:
  - name: one
    from_profile: audit
    to_profile: relaxed
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--validate-only",
		"--strict-ci",
		"--adoption-ci",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--strict-ci cannot be combined with --adoption-ci") {
		t.Fatalf("expected combined CI preset error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListCasesJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
		gatewayLimitClassDigestAssertionBundleDiffSuiteListCases = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile = false
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(suitePath, []byte(`
name: catalog-suite
defaults:
  diff_profiles: [policy]
  bundles: [core]
  fields: [assertToRules]
  fail_on_change: true
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
  manual-review:
    owner: docs
    tags: [manual]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    tags: [release-2026-05]
    from_profile: audit
    to_profile: relaxed
  - name: manual-review
    suite_profiles: [manual-review]
    from_profile: audit
    to_profile: manual
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-cases",
		"--format",
		"json",
		"--output",
		outputPath,
		"--include-tag",
		"agent",
		"--require-owner",
		"--require-suite-profile",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list cases returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read case catalog: %v", err)
	}
	var catalog limitClassDigestAssertionBundleDiffSuiteCaseCatalog
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatalf("failed to parse case catalog: %v\n%s", err, data)
	}
	if catalog.Suite != "catalog-suite" || catalog.Total != 2 || catalog.Selected != 1 || catalog.Skipped != 1 || catalog.Validated != 1 || catalog.Errors != 0 {
		t.Fatalf("unexpected catalog summary: %+v", catalog)
	}
	if len(catalog.Cases) != 2 {
		t.Fatalf("expected two catalog cases, got %+v", catalog.Cases)
	}
	first := catalog.Cases[0]
	if first.Name != "audit-to-relaxed" || !first.Selected || first.Status != "validated" || first.Owner != "platform" || first.Path == "" {
		t.Fatalf("unexpected selected catalog case: %+v", first)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(first.SuiteProfiles, expectedProfile) {
			t.Fatalf("expected selected case profile %q, got %+v", expectedProfile, first.SuiteProfiles)
		}
	}
	for _, expectedTag := range []string{"prod", "agent", "release-2026-05"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(first.Tags, expectedTag) {
			t.Fatalf("expected selected case tag %q, got %+v", expectedTag, first.Tags)
		}
	}
	if first.FromProfile != "audit" || first.ToProfile != "relaxed" || !limitClassDigestAssertionBundleDiffSuiteTestHas(first.DiffProfiles, "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas(first.Bundles, "core") || !limitClassDigestAssertionBundleDiffSuiteTestHas(first.Fields, "assertToRules") {
		t.Fatalf("expected resolved selectors, got %+v", first)
	}
	if first.FailOnChange == nil || !*first.FailOnChange {
		t.Fatalf("expected resolved fail_on_change=true, got %+v", first.FailOnChange)
	}
	second := catalog.Cases[1]
	if second.Name != "manual-review" || second.Selected || second.Status != "skipped" || second.Reason != "include-tag filter" {
		t.Fatalf("unexpected skipped catalog case: %+v", second)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListCasesMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteListCases = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "cases.md")
	if err := os.WriteFile(suitePath, []byte(`
name: markdown-catalog-suite
defaults:
  diff_profiles: [policy]
  bundles: [core]
  fields: [assertToRules]
  fail_on_change: true
cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-cases",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list cases markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read case catalog markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Case Catalog",
		"- suite: markdown-catalog-suite",
		"| audit-to-relaxed | true | validated |",
		"| audit-to-relaxed | true | validated | - | - | - | block | audit | relaxed | policy | core | assertToRules | true |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown case catalog to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListCasesRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteListCases = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-cases",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--list-cases supports --format json or markdown") {
		t.Fatalf("expected list-cases format error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainSelectionJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "selection.json")
	if err := os.WriteFile(suitePath, []byte(`
name: selection-suite
profiles:
  prod-agent:
    owner: platform
    tags: [agent]
    diff_profiles: [policy]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
  - name: manual-review
    tags: [manual]
    from_profile: audit
    to_profile: manual
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"manual-review",
		"--include-tag",
		"agent",
		"--format",
		"json",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain selection returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read selection explain output: %v", err)
	}
	var explain limitClassDigestAssertionBundleDiffSuiteSelectionExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse selection explain output: %v\n%s", err, data)
	}
	if explain.Suite != "selection-suite" || explain.Query != "manual-review" || explain.Selected || explain.Status != "skipped" || explain.Reason != "include-tag filter" {
		t.Fatalf("unexpected selection explain summary: %+v", explain)
	}
	if explain.Case.Name != "manual-review" || explain.Case.Selected || explain.Case.Reason != "include-tag filter" {
		t.Fatalf("unexpected explained case: %+v", explain.Case)
	}
	if len(explain.Filters.IncludeTags) != 1 || explain.Filters.IncludeTags[0] != "agent" {
		t.Fatalf("expected include-tag filter in explain output, got %+v", explain.Filters)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainSelectionMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "selection.md")
	if err := os.WriteFile(suitePath, []byte(`
name: selection-markdown-suite
profiles:
  prod-agent:
    owner: platform
    tags: [agent]
    diff_profiles: [policy]
    bundles: [core]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
    fields: [assertToRules]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"audit-to-relaxed",
		"--include-tag",
		"agent",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain selection markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read selection markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Selection Explain: audit-to-relaxed",
		"- selected: true",
		"- reason: selected",
		"| diff_profiles | policy |",
		"| bundles | core |",
		"| fields | assertToRules |",
		"| include_tags | agent |",
		"## Matching Suite Profiles",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected selection markdown to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainSelectionRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"one",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-selection supports --format json or markdown") {
		t.Fatalf("expected explain-selection format error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCaseJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain.json")
	if err := os.WriteFile(suitePath, []byte(`
name: explain-suite
defaults:
  suite_profiles: [prod-agent]
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
    bundles: [core]
    fields: [assertToRules]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    fail_on_change: true
cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
    tags: [release-2026-05]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"audit-to-relaxed",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-owner",
		"--require-tag",
		"--require-suite-profile",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain case returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read explain output: %v", err)
	}
	var explain limitClassDigestAssertionBundleDiffSuiteCaseExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse explain output: %v\n%s", err, data)
	}
	if explain.Suite != "explain-suite" || explain.Query != "audit-to-relaxed" {
		t.Fatalf("unexpected explain header: %+v", explain)
	}
	if explain.Case.Status != "validated" || explain.Case.Owner != "platform" || explain.Case.Severity != "block" {
		t.Fatalf("unexpected explained case metadata: %+v", explain.Case)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.SuiteProfiles, expectedProfile) {
			t.Fatalf("expected resolved suite profile %q, got %+v", expectedProfile, explain.Case.SuiteProfiles)
		}
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.Tags, "release-2026-05") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.Tags, "agent") {
		t.Fatalf("expected merged tags, got %+v", explain.Case.Tags)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.DiffProfiles, "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.Bundles, "core") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Case.Fields, "assertToRules") {
		t.Fatalf("expected resolved selectors, got diff=%+v bundles=%+v fields=%+v", explain.Case.DiffProfiles, explain.Case.Bundles, explain.Case.Fields)
	}
	if explain.Case.FailOnChange == nil || !*explain.Case.FailOnChange {
		t.Fatalf("expected resolved fail_on_change=true, got %+v", explain.Case.FailOnChange)
	}
	if explain.Case.Path == "" {
		t.Fatalf("expected explain output to include resolved API path: %+v", explain.Case)
	}
	if len(explain.SuiteProfileCatalog) != 2 {
		t.Fatalf("expected matching profile catalog entries, got %+v", explain.SuiteProfileCatalog)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCaseMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain.md")
	if err := os.WriteFile(suitePath, []byte(`
name: markdown-explain-suite
defaults:
  diff_profiles: [policy]
  bundles: [core]
  fields: [assertToRules]
cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"audit-to-relaxed",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain case markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read explain markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Case Explain: audit-to-relaxed",
		"| diff_profiles | policy |",
		"| bundles | core |",
		"| fields | assertToRules |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown explain output to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainCaseRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"one",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-case supports --format json or markdown") {
		t.Fatalf("expected explain format error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainProfileJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector = false
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain-profile.json")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-explain-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
    bundles: [core]
    fields: [assertToRules]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    fail_on_change: true
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-profile",
		"prod-agent",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-suite-profile-owner",
		"--require-suite-profile-tag",
		"--require-suite-profile-selector",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain profile returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read explain profile output: %v", err)
	}
	var explain limitClassDigestAssertionBundleDiffSuiteProfileExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse explain profile output: %v\n%s", err, data)
	}
	if explain.Suite != "profile-explain-suite" || explain.Query != "prod-agent" {
		t.Fatalf("unexpected explain profile header: %+v", explain)
	}
	if explain.Profile.Name != "prod-agent" || explain.Profile.Owner != "platform" || explain.Profile.Severity != "block" {
		t.Fatalf("unexpected explained profile metadata: %+v", explain.Profile)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.Tags, "agent") {
		t.Fatalf("expected merged profile tags, got %+v", explain.Profile.Tags)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.ResolvedSuiteProfiles, expectedProfile) {
			t.Fatalf("expected resolved profile %q, got %+v", expectedProfile, explain.Profile.ResolvedSuiteProfiles)
		}
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.DiffProfiles, "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.Bundles, "core") || !limitClassDigestAssertionBundleDiffSuiteTestHas(explain.Profile.Fields, "assertToRules") {
		t.Fatalf("expected resolved selectors, got diff=%+v bundles=%+v fields=%+v", explain.Profile.DiffProfiles, explain.Profile.Bundles, explain.Profile.Fields)
	}
	if explain.Profile.FailOnChange == nil || !*explain.Profile.FailOnChange {
		t.Fatalf("expected resolved fail_on_change=true, got %+v", explain.Profile.FailOnChange)
	}
	if len(explain.IncludedProfiles) != 1 || explain.IncludedProfiles[0].Name != "base-prod" {
		t.Fatalf("expected base-prod included profile, got %+v", explain.IncludedProfiles)
	}
	if len(explain.SuiteProfileErrors) != 0 || len(explain.Profile.Errors) != 0 {
		t.Fatalf("expected no profile errors, got explain=%+v profile=%+v", explain.SuiteProfileErrors, explain.Profile.Errors)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainProfileMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain-profile.md")
	if err := os.WriteFile(suitePath, []byte(`
name: markdown-profile-explain-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    bundles: [core]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-profile",
		"prod-agent",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain profile markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read explain profile markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Profile Explain: prod-agent",
		"| owner | platform |",
		"| resolved_suite_profiles | base-prod, prod-agent |",
		"## Included Profiles",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown profile explain output to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteExplainProfileRejectsCaseExplain(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
profiles:
  prod:
    diff_profiles: [policy]
cases:
  - name: one
    suite_profiles: [prod]
    from_profile: a
    to_profile: b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"one",
		"--explain-profile",
		"prod",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-case cannot be combined with --explain-profile") {
		t.Fatalf("expected explain-case/explain-profile conflict error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListSuiteProfilesJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector = false
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profiles.json")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-catalog-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
    bundles: [core]
    fields: [assertToRules]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    fail_on_change: true
  audit-only:
    owner: audit
    tags: [audit]
    diff_profiles: [audit-policy]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-suite-profiles",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-suite-profile-owner",
		"--require-suite-profile-tag",
		"--require-suite-profile-selector",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list suite profiles returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile catalog output: %v", err)
	}
	var catalog limitClassDigestAssertionBundleDiffSuiteProfileCatalogReport
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatalf("failed to parse profile catalog output: %v\n%s", err, data)
	}
	if catalog.Suite != "profile-catalog-suite" || catalog.Total != 3 || catalog.ErrorCount != 0 || catalog.ProfiledSelectedCases != 1 || catalog.UnprofiledSelectedCases != 0 {
		t.Fatalf("unexpected profile catalog summary: %+v", catalog)
	}
	if len(catalog.UnusedSuiteProfiles) != 1 || catalog.UnusedSuiteProfiles[0] != "audit-only" {
		t.Fatalf("expected audit-only unused profile, got %+v", catalog.UnusedSuiteProfiles)
	}
	prodEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(limitClassDigestAssertionBundleDiffSuiteReport{SuiteProfileCatalog: catalog.SuiteProfileCatalog}, "prod-agent")
	if !ok {
		t.Fatalf("expected prod-agent catalog entry, got %+v", catalog.SuiteProfileCatalog)
	}
	if prodEntry.Owner != "platform" || prodEntry.Severity != "block" || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.Tags, "agent") || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.ResolvedSuiteProfiles, "base-prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.ResolvedSuiteProfiles, "prod-agent") || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.DiffProfiles, "policy") || prodEntry.CaseCount != 1 || prodEntry.SelectedCaseCount != 1 || len(prodEntry.CaseNames) != 1 || prodEntry.CaseNames[0] != "audit-to-relaxed" || len(prodEntry.SelectedCaseNames) != 1 || prodEntry.SelectedCaseNames[0] != "audit-to-relaxed" || len(prodEntry.Errors) != 0 {
		t.Fatalf("unexpected prod-agent catalog entry: %+v", prodEntry)
	}
	if prodEntry.FailOnChange == nil || !*prodEntry.FailOnChange {
		t.Fatalf("expected prod-agent fail_on_change=true, got %+v", prodEntry.FailOnChange)
	}
	auditEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(limitClassDigestAssertionBundleDiffSuiteReport{SuiteProfileCatalog: catalog.SuiteProfileCatalog}, "audit-only")
	if !ok || auditEntry.CaseCount != 0 || auditEntry.SelectedCaseCount != 0 || len(auditEntry.CaseNames) != 0 || len(auditEntry.SelectedCaseNames) != 0 {
		t.Fatalf("unexpected unused audit-only catalog entry: entry=%+v ok=%t", auditEntry, ok)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListSuiteProfilesMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profiles.md")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-catalog-markdown-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: warn
    bundles: [core]
cases:
  - name: audit-to-relaxed
    suite_profiles: [prod-agent]
    from_profile: audit
    to_profile: relaxed
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-suite-profiles",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list suite profiles markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile catalog markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Profile Catalog",
		"- suite: profile-catalog-markdown-suite",
		"| prod-agent | platform | agent, prod | warn | base-prod | base-prod, prod-agent | policy | core | - | - | 1 | 1 | audit-to-relaxed | audit-to-relaxed | - |",
		"| base-prod | platform | prod |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown profile catalog to contain %q, got %s", expected, output)
		}
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteListSuiteProfilesRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles = false
		gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
profiles:
  prod:
    diff_profiles: [policy]
cases:
  - name: one
    suite_profiles: [prod]
    from_profile: a
    to_profile: b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--list-suite-profiles",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--list-suite-profiles supports --format json or markdown") {
		t.Fatalf("expected list suite profiles format error, got %v", err)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuite(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
		gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected = 0
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	effectivePath := filepath.Join(t.TempDir(), "effective-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: effective-suite-source
defaults:
  suite_profiles: [prod-agent]
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    diff_profiles: [policy]
    bundles: [core]
    fields: [assertToRules]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    fail_on_change: true
cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
    tags: [release-2026-05]
    waiver:
      until: "2026-06-30"
      reason: "Temporary review window."
      blocked_reasons: [unexpected_changed_fields]
  - name: unrelated
    from_profile: audit
    to_profile: relaxed
    tags: [manual]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--include-tag",
		"release-2026-05",
		"--min-selected",
		"1",
		"--write-effective-suite",
		effectivePath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write effective suite returned error: %v", err)
	}
	data, err := os.ReadFile(effectivePath)
	if err != nil {
		t.Fatalf("failed to read effective suite: %v", err)
	}
	output := string(data)
	if strings.Contains(output, "suite_profiles:") || strings.Contains(output, "\nprofiles:") || strings.Contains(output, "\ndefaults:") {
		t.Fatalf("expected flattened effective suite without profiles/defaults, got %s", output)
	}
	effectiveManifest, err := loadLimitClassDigestAssertionBundleDiffSuiteManifest(effectivePath)
	if err != nil {
		t.Fatalf("effective suite should parse as a runnable manifest: %v\n%s", err, output)
	}
	if effectiveManifest.Name != "effective-suite-source" || len(effectiveManifest.Cases) != 1 {
		t.Fatalf("unexpected effective manifest summary: %+v", effectiveManifest)
	}
	got := effectiveManifest.Cases[0]
	if got.Name != "audit-to-relaxed" || got.Owner != "platform" || got.Severity != "block" {
		t.Fatalf("unexpected effective case metadata: %+v", got)
	}
	if len(got.SuiteProfiles) != 0 || len(got.SuiteProfile) != 0 {
		t.Fatalf("effective case should not depend on suite profiles: %+v", got)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Tags), "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Tags), "agent") || !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Tags), "release-2026-05") {
		t.Fatalf("expected merged tags in effective case, got %+v", got.Tags)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.DiffProfiles), "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Bundles), "core") || !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Fields), "assertToRules") {
		t.Fatalf("expected flattened selectors, got diff=%+v bundles=%+v fields=%+v", got.DiffProfiles, got.Bundles, got.Fields)
	}
	if got.FailOnChange == nil || !*got.FailOnChange {
		t.Fatalf("expected flattened fail_on_change=true, got %+v", got.FailOnChange)
	}
	if got.Waiver.Until != "2026-06-30" || got.Waiver.Reason == "" || !limitClassDigestAssertionBundleDiffSuiteTestHas([]string(got.Waiver.BlockedReasons), "unexpected_changed_fields") {
		t.Fatalf("expected flattened waiver, got %+v", got.Waiver)
	}
	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(effectiveManifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		ValidateOnly: true,
		Now:          time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC),
	})
	if report.Errors != 0 || report.Validated != 1 {
		t.Fatalf("unexpected effective suite validation report: %+v", report)
	}
}

func TestLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteRejectsExplainCase(t *testing.T) {
	t.Cleanup(func() {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile = ""
		gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
	})
	suitePath := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_profile: a
    to_profile: b
    diff_profiles: [policy]
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"limit-class-digest-assertion-bundle-diff-suite",
		"--file",
		suitePath,
		"--write-effective-suite",
		"-",
		"--explain-case",
		"one",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--write-effective-suite cannot be combined with --explain-case") {
		t.Fatalf("expected write-effective/explain conflict error, got %v", err)
	}
}

func TestLoadLimitClassDigestAssertionBundleDiffSuiteManifestParsesScalarAndPluralSelectors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle-diff-suite.yaml")
	content := []byte(`
name: prod-bundle-diff
defaults:
  owner: platform
  tags: prod
  severity: warn
  diff_profile: policy
  bundle: core
  field: assertToRules
cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
    tags: [agent]
    diff_profiles: [strict]
    bundles: [ops]
`)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	manifest, err := loadLimitClassDigestAssertionBundleDiffSuiteManifest(path)
	if err != nil {
		t.Fatalf("failed to load suite manifest: %v", err)
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Selected != 1 || report.Validated != 1 || report.Errors != 0 {
		t.Fatalf("unexpected validation summary: %+v", report)
	}
	got := report.Cases[0]
	if got.Owner != "platform" || got.Severity != "warn" {
		t.Fatalf("defaults were not applied: %+v", got)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "agent") {
		t.Fatalf("expected merged tags, got %+v", got.Tags)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.DiffProfiles, "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.DiffProfiles, "strict") {
		t.Fatalf("expected merged diff profiles, got %+v", got.DiffProfiles)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Bundles, "core") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Bundles, "ops") {
		t.Fatalf("expected merged bundles, got %+v", got.Bundles)
	}
	if len(got.Fields) != 1 || got.Fields[0] != "assertToRules" {
		t.Fatalf("unexpected fields: %+v", got.Fields)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteAppliesSuiteProfiles(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "prod-bundle-diff",
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-governance": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				Severity:     "warn",
				DiffProfile:  limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
				Bundle:       limitClassDigestAssertionBundleDiffSuiteStringList{"core"},
				FailOnChange: limitClassDigestAssertionBundleDiffSuiteTestBool(true),
			},
		},
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			SuiteProfile: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-governance"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"agent"},
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Selected != 1 || report.Validated != 1 || report.Errors != 0 {
		t.Fatalf("unexpected validation summary: %+v", report)
	}
	got := report.Cases[0]
	if got.Owner != "platform" || got.Severity != "warn" {
		t.Fatalf("expected suite profile metadata, got %+v", got)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.SuiteProfiles, "prod-governance") {
		t.Fatalf("expected applied suite profile, got %+v", got.SuiteProfiles)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "agent") {
		t.Fatalf("expected merged tags, got %+v", got.Tags)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.DiffProfiles, "policy") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Bundles, "core") {
		t.Fatalf("expected suite profile selectors, got diffProfiles=%+v bundles=%+v", got.DiffProfiles, got.Bundles)
	}
	if len(report.SuiteProfileSummary) != 1 || report.SuiteProfileSummary[0].Name != "prod-governance" || report.SuiteProfileSummary[0].Selected != 1 {
		t.Fatalf("unexpected suite profile summary: %+v", report.SuiteProfileSummary)
	}
	if len(report.UnusedSuiteProfiles) != 0 {
		t.Fatalf("did not expect unused suite profiles, got %+v", report.UnusedSuiteProfiles)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteComposesSuiteProfiles(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"base-prod": {
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
				Fields:       limitClassDigestAssertionBundleDiffSuiteStringList{"allowedChangedFields"},
			},
			"prod-agent": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"base-prod"},
				Owner:         "platform",
				Tags:          limitClassDigestAssertionBundleDiffSuiteStringList{"agent"},
				Bundles:       limitClassDigestAssertionBundleDiffSuiteStringList{"core"},
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "audit-to-relaxed",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
			Field:         limitClassDigestAssertionBundleDiffSuiteStringList{"assertToRules"},
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Errors != 0 || report.Validated != 1 {
		t.Fatalf("unexpected validation report: %+v", report)
	}
	got := report.Cases[0]
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.SuiteProfiles, expectedProfile) {
			t.Fatalf("expected applied suite profile %q, got %+v", expectedProfile, got.SuiteProfiles)
		}
	}
	for _, expectedField := range []string{"allowedChangedFields", "assertToRules"} {
		if !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Fields, expectedField) {
			t.Fatalf("expected merged field %q, got %+v", expectedField, got.Fields)
		}
	}
	if got.Owner != "platform" || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.Tags, "agent") {
		t.Fatalf("expected composed profile metadata, got %+v", got)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteBlocksOnUnexpectedChangesAndAssertions(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "prod-bundle-diff",
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			Bundles:      limitClassDigestAssertionBundleDiffSuiteStringList{"core"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuite(manifest, func(path string) ([]byte, int, error) {
		query := limitClassDigestAssertionBundleDiffSuiteTestQuery(t, path)
		if query.Get("from_profile") != "audit" || query.Get("to_profile") != "relaxed" || query.Get("diff_profile") != "policy" || query.Get("bundle") != "core" {
			t.Fatalf("unexpected query: %s", path)
		}
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"allowedChangedFields", "assertToRules"}, []string{"assertToRules"}, []limitClassDigestAssertionBundleDiffSuiteAssertionFailure{{
			Side:  "to",
			Field: "allowedChangedFields",
			Rule:  "contains:missing",
		}}), http.StatusOK, nil
	})

	if report.Blocked != 1 || report.Passed != 0 || report.Errors != 0 {
		t.Fatalf("unexpected report summary: %+v", report)
	}
	got := report.Cases[0]
	if got.Status != "blocked" || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.BlockedReasons, "unexpected_changed_fields") || !limitClassDigestAssertionBundleDiffSuiteTestHas(got.BlockedReasons, "assertion_failures") {
		t.Fatalf("unexpected case outcome: %+v", got)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteWarnsOnWarningSeverity(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			Severity:     "warn",
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{FailOnWarning: true})

	if report.Warned != 1 || report.Blocked != 0 || !limitClassDigestAssertionBundleDiffSuiteWarningGateFailed(report) {
		t.Fatalf("expected warning gate failure, got %+v", report)
	}
}

func TestParseLimitClassDigestAssertionBundleDiffSuiteWaiverExpiringWithinSupportsDayShorthand(t *testing.T) {
	duration, err := parseLimitClassDigestAssertionBundleDiffSuiteWaiverExpiringWithin("7d")
	if err != nil {
		t.Fatalf("expected 7d to parse, got %v", err)
	}
	if duration != 7*24*time.Hour {
		t.Fatalf("expected 7d to equal 168h, got %s", duration)
	}
	duration, err = parseLimitClassDigestAssertionBundleDiffSuiteWaiverExpiringWithin("48h")
	if err != nil || duration != 48*time.Hour {
		t.Fatalf("expected 48h to parse, got duration=%s err=%v", duration, err)
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteOwnerSummary(t *testing.T) {
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteOwnerSummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Owner: "platform", Status: "passed"},
		{Owner: "platform", Status: "warned", WaiverExpiring: true},
		{Owner: "security", Status: "skipped"},
		{Owner: "", Status: "error", MetadataErrors: []string{"owner_required", "tag_required"}},
		{Owner: "platform", Status: "waived"},
		{Owner: "security", Status: "blocked", WaiverExpired: true},
	})
	if got, want := len(summaries), 3; got != want {
		t.Fatalf("expected %d owner summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Owner, "platform"; got != want {
		t.Fatalf("expected first owner %q, got %q", want, got)
	}
	if summaries[0].Cases != 3 || summaries[0].Selected != 3 || summaries[0].Passed != 1 || summaries[0].Warned != 1 || summaries[0].Waived != 1 || summaries[0].ExpiringWaivers != 1 {
		t.Fatalf("unexpected platform summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Owner, "security"; got != want {
		t.Fatalf("expected second owner %q, got %q", want, got)
	}
	if summaries[1].Cases != 2 || summaries[1].Selected != 1 || summaries[1].Skipped != 1 || summaries[1].Blocked != 1 || summaries[1].ExpiredWaivers != 1 {
		t.Fatalf("unexpected security summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Owner, "(unowned)"; got != want {
		t.Fatalf("expected unowned bucket %q, got %q", want, got)
	}
	if summaries[2].Errors != 1 || summaries[2].MetadataErrors != 2 {
		t.Fatalf("unexpected unowned summary: %#v", summaries[2])
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteTagSummary(t *testing.T) {
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteTagSummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Tags: []string{"prod", "agent"}, Status: "passed"},
		{Tags: []string{"prod"}, Status: "warned", WaiverExpiring: true},
		{Tags: []string{"security"}, Status: "skipped"},
		{Tags: nil, Status: "error", MetadataErrors: []string{"tag_required"}},
		{Tags: []string{"agent"}, Status: "waived"},
		{Tags: []string{"security"}, Status: "blocked", WaiverExpired: true},
	})
	if got, want := len(summaries), 4; got != want {
		t.Fatalf("expected %d tag summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Tag, "agent"; got != want {
		t.Fatalf("expected first tag %q, got %q", want, got)
	}
	if summaries[0].Cases != 2 || summaries[0].Selected != 2 || summaries[0].Passed != 1 || summaries[0].Waived != 1 {
		t.Fatalf("unexpected agent summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Tag, "prod"; got != want {
		t.Fatalf("expected second tag %q, got %q", want, got)
	}
	if summaries[1].Cases != 2 || summaries[1].Selected != 2 || summaries[1].Passed != 1 || summaries[1].Warned != 1 || summaries[1].ExpiringWaivers != 1 {
		t.Fatalf("unexpected prod summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Tag, "security"; got != want {
		t.Fatalf("expected third tag %q, got %q", want, got)
	}
	if summaries[2].Cases != 2 || summaries[2].Selected != 1 || summaries[2].Skipped != 1 || summaries[2].Blocked != 1 || summaries[2].ExpiredWaivers != 1 {
		t.Fatalf("unexpected security summary: %#v", summaries[2])
	}
	if got, want := summaries[3].Tag, "(untagged)"; got != want {
		t.Fatalf("expected untagged bucket %q, got %q", want, got)
	}
	if summaries[3].Errors != 1 || summaries[3].MetadataErrors != 1 {
		t.Fatalf("unexpected untagged summary: %#v", summaries[3])
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteStatusSummary(t *testing.T) {
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteStatusSummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Status: "passed"},
		{Status: "warned", WaiverExpiring: true},
		{Status: "skipped"},
		{Status: "error", MetadataErrors: []string{"owner_required", "tag_required"}},
		{Status: "waived"},
		{Status: "blocked", WaiverExpired: true},
		{Status: ""},
	})
	if got, want := len(summaries), 7; got != want {
		t.Fatalf("expected %d status summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Status, "error"; got != want {
		t.Fatalf("expected first status %q, got %q", want, got)
	}
	if summaries[0].Cases != 1 || summaries[0].MetadataErrors != 2 {
		t.Fatalf("unexpected error summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Status, "blocked"; got != want {
		t.Fatalf("expected second status %q, got %q", want, got)
	}
	if summaries[1].Cases != 1 || summaries[1].ExpiredWaivers != 1 {
		t.Fatalf("unexpected blocked summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Status, "warned"; got != want {
		t.Fatalf("expected third status %q, got %q", want, got)
	}
	if summaries[2].Cases != 1 || summaries[2].ExpiringWaivers != 1 {
		t.Fatalf("unexpected warned summary: %#v", summaries[2])
	}
	if got, want := summaries[6].Status, "(unknown)"; got != want {
		t.Fatalf("expected unknown bucket %q, got %q", want, got)
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteWaiverSummary(t *testing.T) {
	waiver := &limitClassDigestAssertionBundleDiffSuiteWaiverReport{Until: "2026-06-30"}
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteWaiverSummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Status: "blocked", Waiver: waiver, WaiverExpired: true},
		{Status: "warned", Waiver: waiver, WaiverExpiring: true},
		{Status: "waived", Waiver: waiver},
		{Status: "passed"},
		{Status: "skipped"},
	})
	if got, want := len(summaries), 4; got != want {
		t.Fatalf("expected %d waiver summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].State, "expired"; got != want {
		t.Fatalf("expected first waiver state %q, got %q", want, got)
	}
	if summaries[0].Cases != 1 || summaries[0].Selected != 1 || summaries[0].Blocked != 1 || summaries[0].ExpiredWaivers != 1 {
		t.Fatalf("unexpected expired summary: %#v", summaries[0])
	}
	if got, want := summaries[1].State, "expiring"; got != want {
		t.Fatalf("expected second waiver state %q, got %q", want, got)
	}
	if summaries[1].Cases != 1 || summaries[1].Warned != 1 || summaries[1].ExpiringWaivers != 1 {
		t.Fatalf("unexpected expiring summary: %#v", summaries[1])
	}
	if got, want := summaries[2].State, "active"; got != want {
		t.Fatalf("expected third waiver state %q, got %q", want, got)
	}
	if summaries[2].Cases != 1 || summaries[2].Waived != 1 {
		t.Fatalf("unexpected active summary: %#v", summaries[2])
	}
	if got, want := summaries[3].State, "none"; got != want {
		t.Fatalf("expected fourth waiver state %q, got %q", want, got)
	}
	if summaries[3].Cases != 2 || summaries[3].Selected != 1 || summaries[3].Skipped != 1 || summaries[3].Passed != 1 {
		t.Fatalf("unexpected none summary: %#v", summaries[3])
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteBaselineSummary(t *testing.T) {
	cases := []limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Status: "blocked", BaselineFingerprint: "blocked-new"},
		{Status: "warned", BaselineFingerprint: "warn-new", WaiverExpiring: true},
		{Status: "baselined", OriginalStatus: "blocked", BaselineMatched: true, BaselineFingerprint: "known"},
		{Status: "passed"},
		{Status: "skipped"},
	}
	if summaries := buildLimitClassDigestAssertionBundleDiffSuiteBaselineSummary(cases, false); len(summaries) != 0 {
		t.Fatalf("expected no baseline summary without applied baseline, got %#v", summaries)
	}
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteBaselineSummary(cases, true)
	if got, want := len(summaries), 3; got != want {
		t.Fatalf("expected %d baseline summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].State, "miss"; got != want {
		t.Fatalf("expected first baseline state %q, got %q", want, got)
	}
	if summaries[0].Cases != 2 || summaries[0].Selected != 2 || summaries[0].Blocked != 1 || summaries[0].Warned != 1 || summaries[0].ExpiringWaivers != 1 {
		t.Fatalf("unexpected miss summary: %#v", summaries[0])
	}
	if got, want := summaries[1].State, "matched"; got != want {
		t.Fatalf("expected second baseline state %q, got %q", want, got)
	}
	if summaries[1].Cases != 1 || summaries[1].Selected != 1 || summaries[1].Baselined != 1 {
		t.Fatalf("unexpected matched summary: %#v", summaries[1])
	}
	if got, want := summaries[2].State, "none"; got != want {
		t.Fatalf("expected third baseline state %q, got %q", want, got)
	}
	if summaries[2].Cases != 2 || summaries[2].Selected != 1 || summaries[2].Skipped != 1 || summaries[2].Passed != 1 {
		t.Fatalf("unexpected none summary: %#v", summaries[2])
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteReasonSummary(t *testing.T) {
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteReasonSummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Status: "blocked", BlockedReasons: []string{"unexpected_changed_fields", "assertion_failures"}},
		{Status: "warned", BlockedReasons: []string{"unexpected_changed_fields"}, WaiverExpiring: true},
		{Status: "error", MetadataErrors: []string{"owner_required", "tag_required"}},
		{Status: "error"},
		{Status: "skipped", Reason: "excluded_by_owner_filter"},
		{Status: "passed"},
	})
	if got, want := len(summaries), 7; got != want {
		t.Fatalf("expected %d reason summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Reason, "metadata:owner_required"; got != want {
		t.Fatalf("expected first reason %q, got %q", want, got)
	}
	if summaries[0].Cases != 1 || summaries[0].Errors != 1 || summaries[0].MetadataErrors != 1 {
		t.Fatalf("unexpected owner metadata summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Reason, "metadata:tag_required"; got != want {
		t.Fatalf("expected second reason %q, got %q", want, got)
	}
	if summaries[1].Cases != 1 || summaries[1].Errors != 1 || summaries[1].MetadataErrors != 1 {
		t.Fatalf("unexpected tag metadata summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Reason, "error"; got != want {
		t.Fatalf("expected third reason %q, got %q", want, got)
	}
	if summaries[2].Cases != 1 || summaries[2].Errors != 1 {
		t.Fatalf("unexpected error summary: %#v", summaries[2])
	}
	if got, want := summaries[3].Reason, "blocked:assertion_failures"; got != want {
		t.Fatalf("expected fourth reason %q, got %q", want, got)
	}
	if summaries[3].Cases != 1 || summaries[3].Blocked != 1 {
		t.Fatalf("unexpected blocked:assertion_failures summary: %#v", summaries[3])
	}
	if got, want := summaries[4].Reason, "blocked:unexpected_changed_fields"; got != want {
		t.Fatalf("expected fifth reason %q, got %q", want, got)
	}
	if summaries[4].Cases != 2 || summaries[4].Selected != 2 || summaries[4].Blocked != 1 || summaries[4].Warned != 1 || summaries[4].ExpiringWaivers != 1 {
		t.Fatalf("unexpected blocked:unexpected_changed_fields summary: %#v", summaries[4])
	}
	if got, want := summaries[5].Reason, "reason:excluded_by_owner_filter"; got != want {
		t.Fatalf("expected sixth reason %q, got %q", want, got)
	}
	if summaries[5].Cases != 1 || summaries[5].Skipped != 1 {
		t.Fatalf("unexpected skipped reason summary: %#v", summaries[5])
	}
	if got, want := summaries[6].Reason, "(none)"; got != want {
		t.Fatalf("expected none reason %q, got %q", want, got)
	}
	if summaries[6].Cases != 1 || summaries[6].Selected != 1 || summaries[6].Passed != 1 {
		t.Fatalf("unexpected none reason summary: %#v", summaries[6])
	}
}

func TestBuildLimitClassDigestAssertionBundleDiffSuiteSeveritySummary(t *testing.T) {
	summaries := buildLimitClassDigestAssertionBundleDiffSuiteSeveritySummary([]limitClassDigestAssertionBundleDiffSuiteCaseReport{
		{Severity: "block", Status: "passed"},
		{Severity: "warn", Status: "warned", WaiverExpiring: true},
		{Severity: "block", Status: "skipped"},
		{Severity: "", Status: "error", MetadataErrors: []string{"severity_required"}},
		{Severity: "warn", Status: "waived"},
		{Severity: "block", Status: "blocked", WaiverExpired: true},
	})
	if got, want := len(summaries), 3; got != want {
		t.Fatalf("expected %d severity summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Severity, "block"; got != want {
		t.Fatalf("expected first severity %q, got %q", want, got)
	}
	if summaries[0].Cases != 3 || summaries[0].Selected != 2 || summaries[0].Skipped != 1 || summaries[0].Passed != 1 || summaries[0].Blocked != 1 || summaries[0].ExpiredWaivers != 1 {
		t.Fatalf("unexpected block summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Severity, "warn"; got != want {
		t.Fatalf("expected second severity %q, got %q", want, got)
	}
	if summaries[1].Cases != 2 || summaries[1].Selected != 2 || summaries[1].Warned != 1 || summaries[1].Waived != 1 || summaries[1].ExpiringWaivers != 1 {
		t.Fatalf("unexpected warn summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Severity, "(unspecified)"; got != want {
		t.Fatalf("expected unspecified bucket %q, got %q", want, got)
	}
	if summaries[2].Errors != 1 || summaries[2].MetadataErrors != 1 {
		t.Fatalf("unexpected unspecified summary: %#v", summaries[2])
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteFiltersAndMinSelected(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:        "prod",
				Owner:       "platform",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				FromProfile: "audit",
				ToProfile:   "relaxed",
			},
			{
				Name:        "dev",
				Owner:       "app",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"dev"},
				FromProfile: "audit",
				ToProfile:   "relaxed",
			},
		},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse(nil, nil, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		IncludeTags: []string{"prod"},
		Owners:      []string{"platform"},
		MinSelected: 2,
	})

	if report.Selected != 1 || report.Passed != 1 || report.Skipped != 1 {
		t.Fatalf("unexpected filtered report: %+v", report)
	}
	if got, want := strings.Join(report.GateFailures, ","), "min_selected"; got != want {
		t.Fatalf("expected min-selected gate failure %q, got %q", want, got)
	}
	if err := limitClassDigestAssertionBundleDiffSuiteMinSelectedError(report); err == nil {
		t.Fatalf("expected min-selected failure")
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteFiltersBySuiteProfile(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {Owner: "platform", DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"}},
			"bff-public": {Owner: "bff", DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"}},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:          "prod",
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
				FromProfile:   "audit",
				ToProfile:     "relaxed",
			},
			{
				Name:         "bff",
				SuiteProfile: limitClassDigestAssertionBundleDiffSuiteStringList{"bff-public"},
				FromProfile:  "audit",
				ToProfile:    "relaxed",
			},
		},
	}

	included := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		IncludeSuiteProfiles: []string{"prod-agent"},
		ValidateOnly:         true,
	})
	if included.Selected != 1 || included.Skipped != 1 || included.Cases[0].Status != "validated" || included.Cases[1].Status != "skipped" {
		t.Fatalf("unexpected include-suite-profile report: %+v", included)
	}

	excluded := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		ExcludeSuiteProfiles: []string{"prod-agent"},
		ValidateOnly:         true,
	})
	if excluded.Selected != 1 || excluded.Skipped != 1 || excluded.Cases[0].Status != "skipped" || excluded.Cases[1].Status != "validated" {
		t.Fatalf("unexpected exclude-suite-profile report: %+v", excluded)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteValidateOnlyReportsSelectorErrors(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "missing-selector",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Errors != 1 || report.Cases[0].Status != "error" {
		t.Fatalf("expected selector error, got %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteRejectsMissingDiffResponse(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuite(manifest, func(path string) ([]byte, int, error) {
		return []byte(`{}`), http.StatusOK, nil
	})

	if report.Errors != 1 || report.Cases[0].Status != "error" || report.Cases[0].Error != "bundle-diff response is missing diff" {
		t.Fatalf("expected missing diff response error, got %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteRequiresGovernanceMetadata(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "missing-metadata",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("metadata errors should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		RequireOwner: true,
		RequireTag:   true,
		ValidateOnly: true,
	})

	if report.Errors != 1 || report.MetadataErrors != 2 || report.Cases[0].Status != "error" {
		t.Fatalf("expected metadata validation failure, got %+v", report)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(report.Cases[0].MetadataErrors, "owner_required") || !limitClassDigestAssertionBundleDiffSuiteTestHas(report.Cases[0].MetadataErrors, "tag_required") {
		t.Fatalf("unexpected metadata errors: %+v", report.Cases[0].MetadataErrors)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteRequiresSuiteProfileMetadata(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "missing-suite-profile",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("metadata errors should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		RequireSuiteProfile: true,
		ValidateOnly:        true,
	})

	if report.Errors != 1 || report.MetadataErrors != 1 || report.Cases[0].Status != "error" {
		t.Fatalf("expected suite profile metadata validation failure, got %+v", report)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestHas(report.Cases[0].MetadataErrors, "suite_profile_required") {
		t.Fatalf("unexpected metadata errors: %+v", report.Cases[0].MetadataErrors)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteReportsProfileResolutionErrors(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"loop-a": {SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"loop-b"}},
			"loop-b": {SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"loop-a"}},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:          "missing-profile",
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"does-not-exist"},
				FromProfile:   "audit",
				ToProfile:     "relaxed",
			},
			{
				Name:          "cyclic-profile",
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"loop-a"},
				FromProfile:   "audit",
				ToProfile:     "relaxed",
			},
		},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("profile resolution errors should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Errors != 4 || report.SuiteProfileErrorCount != 2 || report.Cases[0].Status != "error" || report.Cases[1].Status != "error" {
		t.Fatalf("expected profile resolution errors, got %+v", report)
	}
	if !strings.Contains(report.Cases[0].Error, "unknown_suite_profile:does-not-exist") {
		t.Fatalf("expected unknown profile error, got %+v", report.Cases[0])
	}
	if !strings.Contains(report.Cases[1].Error, "cyclic_suite_profile:loop-a->loop-b->loop-a") {
		t.Fatalf("expected cyclic profile error, got %+v", report.Cases[1])
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteReportsUnusedSuiteProfiles(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent":  {DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"}},
			"stale-agent": {DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"}},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "audit-to-relaxed",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})
	if len(report.DefinedSuiteProfiles) != 2 || !limitClassDigestAssertionBundleDiffSuiteTestHas(report.DefinedSuiteProfiles, "prod-agent") || !limitClassDigestAssertionBundleDiffSuiteTestHas(report.DefinedSuiteProfiles, "stale-agent") {
		t.Fatalf("unexpected defined suite profiles: %+v", report.DefinedSuiteProfiles)
	}
	if len(report.UnusedSuiteProfiles) != 1 || report.UnusedSuiteProfiles[0] != "stale-agent" {
		t.Fatalf("unexpected unused suite profiles: %+v", report.UnusedSuiteProfiles)
	}
	if limitClassDigestAssertionBundleDiffSuiteUnusedSuiteProfileGateFailed(report) {
		t.Fatalf("unused suite profile gate should be opt-in: %+v", report)
	}

	gatedReport := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		FailOnUnusedSuiteProfile: true,
		ValidateOnly:             true,
	})
	if !limitClassDigestAssertionBundleDiffSuiteUnusedSuiteProfileGateFailed(gatedReport) {
		t.Fatalf("expected unused suite profile gate to fail: %+v", gatedReport)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteCanGateSuiteProfileCoverage(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:          "profiled-case",
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
				FromProfile:   "audit",
				ToProfile:     "relaxed",
			},
			{
				Name:         "unprofiled-case",
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
				FromProfile:  "audit",
				ToProfile:    "relaxed",
			},
		},
	}
	minCoverage := 75

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		MinSuiteProfileCoverage: &minCoverage,
		ValidateOnly:            true,
	})

	if report.Total != 2 || report.Selected != 2 || report.ProfiledSelectedCases != 1 || report.UnprofiledSelectedCases != 1 {
		t.Fatalf("unexpected suite profile coverage counts: %+v", report)
	}
	if len(report.UnprofiledSelectedCaseNames) != 1 || report.UnprofiledSelectedCaseNames[0] != "unprofiled-case" {
		t.Fatalf("expected selected unprofiled case name, got %+v", report.UnprofiledSelectedCaseNames)
	}
	if report.SuiteProfileCoveragePercent != 50 {
		t.Fatalf("expected 50%% suite profile coverage, got %.2f", report.SuiteProfileCoveragePercent)
	}
	if report.MinSuiteProfileCoverage == nil || *report.MinSuiteProfileCoverage != 75 || !limitClassDigestAssertionBundleDiffSuiteProfileCoverageGateFailed(report) {
		t.Fatalf("expected suite profile coverage gate to fail: %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteReportsDuplicateCaseNames(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{Name: "duplicate-case", FromProfile: "audit", ToProfile: "relaxed"},
			{Name: "Duplicate-Case", FromProfile: "audit", ToProfile: "strict"},
			{Name: "unique-case", FromProfile: "audit", ToProfile: "shadow"},
		},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.DuplicateCaseCount != 2 || report.DuplicateCaseNameCount != 1 || len(report.DuplicateCaseNames) != 1 || report.DuplicateCaseNames[0] != "duplicate-case" {
		t.Fatalf("expected duplicate case name to be reported, got cases=%d count=%d names=%+v", report.DuplicateCaseCount, report.DuplicateCaseNameCount, report.DuplicateCaseNames)
	}
	if len(report.DuplicateCaseNameDetails) != 1 || report.DuplicateCaseNameDetails[0].Name != "duplicate-case" || report.DuplicateCaseNameDetails[0].Cases != 2 {
		t.Fatalf("expected duplicate case name details with case count, got %+v", report.DuplicateCaseNameDetails)
	}
	if limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameGateFailed(report) {
		t.Fatalf("duplicate case names should be report-only unless the gate is enabled: %+v", report)
	}

	gatedReport := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		FailOnDuplicateCaseName: true,
		ValidateOnly:            true,
	})

	if !gatedReport.FailOnDuplicateCaseName || !limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameGateFailed(gatedReport) {
		t.Fatalf("expected duplicate case name gate to fail: %+v", gatedReport)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteValidateOnlyReportsUnusedProfileCatalogErrors(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "profile-catalog",
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			},
			"stale-agent": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"missing-base"},
			},
			"loop-a": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"loop-b"},
			},
			"loop-b": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"loop-a"},
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "valid-case",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	if report.Validated != 1 || report.SuiteProfileErrorCount != len(report.SuiteProfileErrors) || report.SuiteProfileErrorCount < 2 || report.Errors != report.SuiteProfileErrorCount {
		t.Fatalf("unexpected profile catalog validation report: %+v", report)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestContainsString(report.SuiteProfileErrors, "suite_profile:stale-agent:unknown_suite_profile:missing-base") {
		t.Fatalf("expected unused unknown profile error, got %+v", report.SuiteProfileErrors)
	}
	staleEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(report, "stale-agent")
	if !ok || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(staleEntry.Errors, "unknown_suite_profile:missing-base") {
		t.Fatalf("expected catalog entry error for unused profile, got entry=%+v ok=%t", staleEntry, ok)
	}
	if !limitClassDigestAssertionBundleDiffSuiteTestContainsSubstring(report.SuiteProfileErrors, "cyclic_suite_profile:") {
		t.Fatalf("expected unused cyclic profile error, got %+v", report.SuiteProfileErrors)
	}
	prodEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(report, "prod-agent")
	if !ok || prodEntry.Owner != "platform" || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.Tags, "prod") || !limitClassDigestAssertionBundleDiffSuiteTestHas(prodEntry.DiffProfiles, "policy") || len(prodEntry.Errors) != 0 {
		t.Fatalf("expected resolved prod-agent catalog entry, got entry=%+v ok=%t", prodEntry, ok)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteCanRequireSuiteProfileCatalogMetadata(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			},
			"incomplete": {},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "valid-case",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		RequireSuiteProfileOwner:    true,
		RequireSuiteProfileTag:      true,
		RequireSuiteProfileSelector: true,
		ValidateOnly:                true,
	})

	if report.Validated != 1 || report.SuiteProfileErrorCount != 3 || !limitClassDigestAssertionBundleDiffSuiteSuiteProfileErrorGateFailed(report) {
		t.Fatalf("expected suite profile metadata gate to fail, got %+v", report)
	}
	for _, expected := range []string{
		"suite_profile:incomplete:owner_required",
		"suite_profile:incomplete:tag_required",
		"suite_profile:incomplete:selector_required",
	} {
		if !limitClassDigestAssertionBundleDiffSuiteTestContainsString(report.SuiteProfileErrors, expected) {
			t.Fatalf("expected profile catalog error %q, got %+v", expected, report.SuiteProfileErrors)
		}
	}
	incompleteEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(report, "incomplete")
	if !ok || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(incompleteEntry.Errors, "owner_required") || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(incompleteEntry.Errors, "tag_required") || !limitClassDigestAssertionBundleDiffSuiteTestContainsString(incompleteEntry.Errors, "selector_required") {
		t.Fatalf("expected incomplete catalog entry errors, got entry=%+v ok=%t", incompleteEntry, ok)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteWaivesBlockedCase(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:         "audit-to-relaxed",
			FromProfile:  "audit",
			ToProfile:    "relaxed",
			WaiverUntil:  "2026-06-30",
			WaiverReason: "known migration drift",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		Now: time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC),
	})

	if report.Waived != 1 || report.Blocked != 0 || report.Cases[0].Status != "waived" || report.Cases[0].OriginalStatus != "blocked" {
		t.Fatalf("expected blocked case to be waived, got %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteTracksExpiredAndExpiringWaivers(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:         "expired",
				FromProfile:  "audit",
				ToProfile:    "relaxed",
				WaiverUntil:  "2026-05-27",
				WaiverReason: "expired drift",
			},
			{
				Name:         "expiring",
				FromProfile:  "audit",
				ToProfile:    "relaxed",
				WaiverUntil:  "2026-05-29",
				WaiverReason: "soon drift",
			},
		},
	}
	maxWaivers := 0
	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		FailOnExpiredWaiver:        true,
		FailOnWaiverExpiringWithin: 48 * time.Hour,
		MaxWaivers:                 &maxWaivers,
		Now:                        time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC),
	})

	if report.ExpiredWaivers != 1 || report.ExpiringWaivers != 1 || report.Waived != 1 || report.Blocked != 1 {
		t.Fatalf("unexpected waiver summary: %+v", report)
	}
	if !limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report) || !limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report) || !limitClassDigestAssertionBundleDiffSuiteWaiverBudgetGateFailed(report) {
		t.Fatalf("expected waiver gates to fail, got %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteCanFailOnWarningBudget(t *testing.T) {
	maxWarnings := 0
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			Severity:     "warn",
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{MaxWarnings: &maxWarnings})

	if report.Warned != 1 || !limitClassDigestAssertionBundleDiffSuiteWarningBudgetGateFailed(report) || !limitClassDigestAssertionBundleDiffSuiteCaseGateFailed(report, report.Cases[0]) {
		t.Fatalf("expected warning budget failure, got %+v", report)
	}
	if got, want := strings.Join(report.GateFailures, ","), "max_warnings"; got != want {
		t.Fatalf("expected warning budget gate failure %q, got %q", want, got)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteCanFailOnSkippedBudget(t *testing.T) {
	maxSkipped := 0
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:        "selected",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				FromProfile: "audit",
				ToProfile:   "relaxed",
			},
			{
				Name:        "skipped",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"manual"},
				FromProfile: "audit",
				ToProfile:   "manual",
			},
		},
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		IncludeTags:   []string{"prod"},
		FailOnSkipped: true,
		MaxSkipped:    &maxSkipped,
		ValidateOnly:  true,
	})

	if report.Selected != 1 || report.Skipped != 1 || report.Validated != 1 || !report.FailOnSkipped || report.MaxSkipped == nil || *report.MaxSkipped != 0 {
		t.Fatalf("unexpected skipped summary: %+v", report)
	}
	if !limitClassDigestAssertionBundleDiffSuiteSkippedGateFailed(report) || !limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report) {
		t.Fatalf("expected skipped gates to fail, got %+v", report)
	}
	if got, want := strings.Join(report.GateFailures, ","), "fail_on_skipped,max_skipped"; got != want {
		t.Fatalf("expected skipped gate failures %q, got %q", want, got)
	}
	if !limitClassDigestAssertionBundleDiffSuiteCaseGateFailed(report, report.Cases[1]) {
		t.Fatalf("expected skipped case to fail the case gate, got %+v", report.Cases[1])
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteBaselinesKnownBlockedCase(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "prod-bundle-diff",
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}
	response := func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}
	initialReport := runLimitClassDigestAssertionBundleDiffSuite(manifest, response)
	baseline := limitClassDigestAssertionBundleDiffSuiteBaselineFromReportAt(initialReport, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, response, limitClassDigestAssertionBundleDiffSuiteOptions{Baseline: &baseline})

	if report.Baselined != 1 || report.Blocked != 0 || report.BaselineMisses != 0 {
		t.Fatalf("expected known blocked case to be baselined, got %+v", report)
	}
	if report.Cases[0].Status != "baselined" || report.Cases[0].OriginalStatus != "blocked" || !report.Cases[0].BaselineMatched {
		t.Fatalf("unexpected baselined case report: %+v", report.Cases[0])
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteReportsBaselineMissForChangedFinding(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}
	initialReport := runLimitClassDigestAssertionBundleDiffSuite(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	})
	baseline := limitClassDigestAssertionBundleDiffSuiteBaselineFromReportAt(initialReport, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"expectedFromValues"}, []string{"expectedFromValues"}, nil), http.StatusOK, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{Baseline: &baseline})

	if report.Blocked != 1 || report.BaselineMisses != 1 || report.Baselined != 0 {
		t.Fatalf("expected changed finding to miss baseline, got %+v", report)
	}
}

func TestRunLimitClassDigestAssertionBundleDiffSuiteReportsUnusedBaselineCases(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "prod-bundle-diff",
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}
	response := func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	}
	initialReport := runLimitClassDigestAssertionBundleDiffSuite(manifest, response)
	baseline := limitClassDigestAssertionBundleDiffSuiteBaselineFromReportAt(initialReport, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))
	staleManifest := limitClassDigestAssertionBundleDiffSuiteManifest{Name: "prod-bundle-diff"}
	request := func(path string) ([]byte, int, error) {
		t.Fatalf("empty suite should not call API")
		return nil, 0, nil
	}

	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(staleManifest, request, limitClassDigestAssertionBundleDiffSuiteOptions{Baseline: &baseline})

	if !report.BaselineApplied || report.BaselineCases != 1 || report.UnusedBaselineCount != 1 || len(report.UnusedBaselineCases) != 1 {
		t.Fatalf("expected unused baseline case to be reported, got %+v", report)
	}
	if report.UnusedBaselineCases[0].Name != "audit-to-relaxed" || report.UnusedBaselineCases[0].Fingerprint == "" {
		t.Fatalf("unexpected unused baseline case: %+v", report.UnusedBaselineCases[0])
	}
	if limitClassDigestAssertionBundleDiffSuiteUnusedBaselineGateFailed(report) {
		t.Fatalf("unused baseline should be report-only unless the gate is enabled: %+v", report)
	}

	gatedReport := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(staleManifest, request, limitClassDigestAssertionBundleDiffSuiteOptions{
		Baseline:             &baseline,
		FailOnUnusedBaseline: true,
	})
	if !gatedReport.FailOnUnusedBaseline || !limitClassDigestAssertionBundleDiffSuiteUnusedBaselineGateFailed(gatedReport) {
		t.Fatalf("expected unused baseline gate to fail: %+v", gatedReport)
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteMarkdownIncludesTagSummary(t *testing.T) {
	report := limitClassDigestAssertionBundleDiffSuiteReport{
		Name:                   "prod-bundle-diff",
		Total:                  2,
		Selected:               2,
		Passed:                 1,
		Blocked:                1,
		BaselineApplied:        true,
		BaselineCases:          1,
		UnusedBaselineCount:    1,
		UnusedBaselineCases:    []limitClassDigestAssertionBundleDiffSuiteBaselineCase{{Name: "stale-bundle-drift", Status: "blocked", Fingerprint: "abc123"}},
		GateFailures:           []string{"unused_baseline", "blocked"},
		DuplicateCaseCount:     2,
		DuplicateCaseNameCount: 1,
		DuplicateCaseNames:     []string{"duplicate-case"},
		DuplicateCaseNameDetails: []limitClassDigestAssertionBundleDiffSuiteDuplicateName{
			{Name: "duplicate-case", Cases: 2},
		},
		StatusSummary: []limitClassDigestAssertionBundleDiffSuiteStatusSummary{
			{
				Status: "blocked",
				Cases:  1,
			},
			{
				Status: "passed",
				Cases:  1,
			},
		},
		WaiverSummary: []limitClassDigestAssertionBundleDiffSuiteWaiverSummary{
			{
				State:    "none",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		BaselineSummary: []limitClassDigestAssertionBundleDiffSuiteBaselineSummary{
			{
				State:    "miss",
				Cases:    1,
				Selected: 1,
				Blocked:  1,
			},
		},
		ReasonSummary: []limitClassDigestAssertionBundleDiffSuiteReasonSummary{
			{
				Reason:   "blocked:unexpected_changed_fields",
				Cases:    1,
				Selected: 1,
				Blocked:  1,
			},
		},
		OwnerSummary: []limitClassDigestAssertionBundleDiffSuiteOwnerSummary{
			{
				Owner:    "platform",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		TagSummary: []limitClassDigestAssertionBundleDiffSuiteTagSummary{
			{
				Tag:      "agent",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		SeveritySummary: []limitClassDigestAssertionBundleDiffSuiteSeveritySummary{
			{
				Severity: "block",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		SuiteProfileSummary: []limitClassDigestAssertionBundleDiffSuiteProfileSummary{
			{
				Name:     "prod-governance",
				Total:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCaseReport{
			{Name: "passed", Owner: "platform", Tags: []string{"agent"}, SuiteProfiles: []string{"prod-governance"}, Status: "passed", FromProfile: "audit", ToProfile: "relaxed", DiffProfiles: []string{"policy"}},
			{Name: "blocked", Owner: "platform", Tags: []string{"agent"}, SuiteProfiles: []string{"prod-governance"}, Status: "blocked", BlockedReasons: []string{"unexpected_changed_fields"}, FromProfile: "audit", ToProfile: "strict", DiffProfiles: []string{"policy"}},
		},
	}

	markdown := formatLimitClassDigestAssertionBundleDiffSuiteMarkdown(report)
	if !strings.Contains(markdown, "## Tag Summary") {
		t.Fatalf("expected markdown tag summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "- duplicate_case_count: 2") || !strings.Contains(markdown, "- duplicate_case_name_count: 1") || !strings.Contains(markdown, "- duplicate_case_names: duplicate-case") || !strings.Contains(markdown, "- duplicate_case_name_details: duplicate-case=2") {
		t.Fatalf("expected markdown duplicate case name summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "- unused_baseline_count: 1") || !strings.Contains(markdown, "- unused_baseline_cases: stale-bundle-drift(blocked)=abc123") {
		t.Fatalf("expected markdown unused baseline summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "- gate_failures: unused_baseline, blocked") {
		t.Fatalf("expected markdown gate failure summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Status Summary") {
		t.Fatalf("expected markdown status summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| blocked | 1 | 0 | 0 | 0 |") || !strings.Contains(markdown, "| passed | 1 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown status rows, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Waiver Summary") {
		t.Fatalf("expected markdown waiver summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| none | 2 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown none waiver row, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Baseline Summary") {
		t.Fatalf("expected markdown baseline summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| miss | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown miss baseline row, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Reason Summary") {
		t.Fatalf("expected markdown reason summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| blocked:unexpected_changed_fields | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown unexpected-changed-fields reason row, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Owner Summary") {
		t.Fatalf("expected markdown owner summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| platform | 2 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown platform owner row, got %s", markdown)
	}
	if !strings.Contains(markdown, "| agent | 2 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown agent tag row, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Severity Summary") {
		t.Fatalf("expected markdown severity summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| block | 2 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown block severity row, got %s", markdown)
	}
	if !strings.Contains(markdown, "## Suite Profile Summary") {
		t.Fatalf("expected markdown suite profile summary, got %s", markdown)
	}
	if !strings.Contains(markdown, "| prod-governance | 2 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |") {
		t.Fatalf("expected markdown prod-governance suite profile row, got %s", markdown)
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteJUnitAndSARIF(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "prod-bundle-diff",
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:        "audit-to-relaxed",
			FromProfile: "audit",
			ToProfile:   "relaxed",
		}},
	}
	report := runLimitClassDigestAssertionBundleDiffSuite(manifest, func(path string) ([]byte, int, error) {
		return limitClassDigestAssertionBundleDiffSuiteTestResponse([]string{"assertToRules"}, []string{"assertToRules"}, nil), http.StatusOK, nil
	})

	junit, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("format junit returned error: %v", err)
	}
	if !strings.Contains(string(junit), "<failure") || !strings.Contains(string(junit), "limit-class-digest-assertion-bundle-diff-suite-gate") {
		t.Fatalf("expected junit failure output, got %s", junit)
	}

	sarif, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("format sarif returned error: %v", err)
	}
	if !strings.Contains(string(sarif), `"ruleId": "limit-class-digest-assertion-bundle-diff-suite.blocked"`) {
		t.Fatalf("expected sarif blocked rule, got %s", sarif)
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteJUnitAndSARIFIncludeSkippedGateFailures(t *testing.T) {
	maxSkipped := 0
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "selection-gate",
		Defaults: limitClassDigestAssertionBundleDiffSuiteCase{
			DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{
			{
				Name:        "selected",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				FromProfile: "audit",
				ToProfile:   "relaxed",
			},
			{
				Name:        "manual-review",
				Tags:        limitClassDigestAssertionBundleDiffSuiteStringList{"manual"},
				FromProfile: "audit",
				ToProfile:   "manual",
			},
		},
	}
	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{
		IncludeTags:  []string{"prod"},
		MaxSkipped:   &maxSkipped,
		ValidateOnly: true,
	})
	skippedFingerprint := limitClassDigestAssertionBundleDiffSuiteSkippedGateFingerprint(report, report.Cases[1])

	junit, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("format junit returned error: %v", err)
	}
	junitOutput := string(junit)
	for _, expected := range []string{
		`failures="1"`,
		`skipped="0"`,
		`manual-review`,
		`limit-class-digest-assertion-bundle-diff-suite-gate`,
		`reason=include-tag filter`,
	} {
		if !strings.Contains(junitOutput, expected) {
			t.Fatalf("expected skipped-gate JUnit output to contain %q, got %s", expected, junitOutput)
		}
	}
	if strings.Contains(junitOutput, "<skipped") {
		t.Fatalf("expected skipped-gate JUnit output to report a failure instead of a skipped test, got %s", junitOutput)
	}

	sarif, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("format sarif returned error: %v", err)
	}
	sarifOutput := string(sarif)
	for _, expected := range []string{
		`"ruleId": "limit-class-digest-assertion-bundle-diff-suite.skipped"`,
		`"level": "error"`,
		`"status": "skipped"`,
		`"reason": "include-tag filter"`,
		`"skippedGate": "` + skippedFingerprint + `"`,
	} {
		if !strings.Contains(sarifOutput, expected) {
			t.Fatalf("expected skipped-gate SARIF output to contain %q, got %s", expected, sarifOutput)
		}
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteJUnitAndSARIFIncludeSuiteGateFailures(t *testing.T) {
	maxWaivers := 0
	minSuiteProfileCoverage := 80
	report := limitClassDigestAssertionBundleDiffSuiteReport{
		Name:                        "suite-gates",
		Total:                       3,
		Selected:                    1,
		Skipped:                     2,
		Waived:                      1,
		MinSelected:                 2,
		MaxWaivers:                  &maxWaivers,
		FailOnUnusedSuiteProfile:    true,
		UnusedSuiteProfiles:         []string{"staged-profile"},
		FailOnDuplicateCaseName:     true,
		DuplicateCaseNameCount:      1,
		DuplicateCaseNames:          []string{"duplicate-case"},
		MinSuiteProfileCoverage:     &minSuiteProfileCoverage,
		SuiteProfileCoveragePercent: 50,
		GateFailures: []string{
			"min_selected",
			"max_waivers",
			"unused_suite_profile",
			"duplicate_case_name",
			"suite_profile_coverage",
		},
	}
	duplicateFingerprint := limitClassDigestAssertionBundleDiffSuiteSuiteGateFingerprint(report, "duplicate_case_name")

	junit, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("format junit returned error: %v", err)
	}
	junitOutput := string(junit)
	for _, expected := range []string{
		`tests="5"`,
		`failures="5"`,
		`suite-gate/min_selected`,
		`suite-gate/max_waivers`,
		`suite-gate/unused_suite_profile`,
		`suite-gate/duplicate_case_name`,
		`suite-gate/suite_profile_coverage`,
		`unused_suite_profiles=staged-profile`,
		`duplicate_case_names=duplicate-case`,
		`suite_profile_coverage_percent=50.00`,
	} {
		if !strings.Contains(junitOutput, expected) {
			t.Fatalf("expected suite-gate JUnit output to contain %q, got %s", expected, junitOutput)
		}
	}

	sarif, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("format sarif returned error: %v", err)
	}
	sarifOutput := string(sarif)
	for _, expected := range []string{
		`"ruleId": "limit-class-digest-assertion-bundle-diff-suite.gate"`,
		`"gate_failure": "duplicate_case_name"`,
		`"unused_suite_profiles": [`,
		`"staged-profile"`,
		`"duplicate_case_names": [`,
		`"duplicate-case"`,
		`"suite_profile_coverage_percent": 50`,
		`"suiteGate": "` + duplicateFingerprint + `"`,
	} {
		if !strings.Contains(sarifOutput, expected) {
			t.Fatalf("expected suite-gate SARIF output to contain %q, got %s", expected, sarifOutput)
		}
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplainMarkdown(t *testing.T) {
	maxSkipped := 0
	report := limitClassDigestAssertionBundleDiffSuiteReport{
		Name:                     "ci-gate-suite",
		Total:                    2,
		Selected:                 1,
		Skipped:                  1,
		MaxSkipped:               &maxSkipped,
		FailOnUnusedSuiteProfile: true,
		UnusedSuiteProfiles:      []string{"staged-profile"},
		GateFailures:             []string{"max_skipped", "unused_suite_profile"},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCaseReport{
			{Name: "selected", Status: "validated"},
			{Name: "skipped-case", Status: "skipped"},
		},
	}
	explain := limitClassDigestAssertionBundleDiffSuiteExplainGateFailuresFromReport(report)

	data, err := formatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplain(explain, "markdown")
	if err != nil {
		t.Fatalf("expected gate failure explain markdown to format, got %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Limit Class Digest Assertion Bundle Diff Suite Gate Failure Explain: ci-gate-suite",
		"max_skipped",
		"skipped-case",
		"staged-profile",
		"Review include/exclude filters",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected gate failure explain markdown to contain %q, got %s", expected, output)
		}
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteSARIFIncludesProfileCatalogErrors(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "profile-catalog",
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			},
			"stale-agent": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"missing-base"},
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "valid-case",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
		}},
	}
	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})
	staleEntry, ok := limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(report, "stale-agent")
	if !ok {
		t.Fatalf("expected stale-agent catalog entry, got %+v", report.SuiteProfileCatalog)
	}
	expectedFingerprint := limitClassDigestAssertionBundleDiffSuiteProfileCatalogFingerprint(staleEntry)

	sarif, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("format sarif returned error: %v", err)
	}
	output := string(sarif)
	for _, expected := range []string{
		`"ruleId": "limit-class-digest-assertion-bundle-diff-suite.suite-profile"`,
		`"suite_profile": "stale-agent"`,
		`unknown_suite_profile:missing-base`,
		`"kind": "configuration"`,
		`"suiteProfileCatalogError": "` + expectedFingerprint + `"`,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected SARIF profile catalog output to contain %q, got %s", expected, output)
		}
	}
}

func TestFormatLimitClassDigestAssertionBundleDiffSuiteJUnitIncludesProfileCatalogErrors(t *testing.T) {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name: "profile-catalog",
		Profiles: map[string]limitClassDigestAssertionBundleDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         limitClassDigestAssertionBundleDiffSuiteStringList{"prod"},
				DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"policy"},
			},
			"stale-agent": {
				SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"missing-base"},
			},
		},
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{{
			Name:          "valid-case",
			SuiteProfiles: limitClassDigestAssertionBundleDiffSuiteStringList{"prod-agent"},
			FromProfile:   "audit",
			ToProfile:     "relaxed",
		}},
	}
	report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, limitClassDigestAssertionBundleDiffSuiteOptions{ValidateOnly: true})

	junit, err := formatLimitClassDigestAssertionBundleDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("format junit returned error: %v", err)
	}
	output := string(junit)
	for _, expected := range []string{
		`tests="2"`,
		`errors="1"`,
		`suite-profile/stale-agent`,
		`iket.limit_class_digest_assertion_bundle_diff_suite.profile_catalog`,
		`limit-class-digest-assertion-bundle-diff-suite-profile-catalog`,
		`suite_profile_errors=unknown_suite_profile:missing-base`,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected JUnit profile catalog output to contain %q, got %s", expected, output)
		}
	}
}

func limitClassDigestAssertionBundleDiffSuiteTestQuery(t *testing.T, path string) url.Values {
	t.Helper()
	parsed, err := url.Parse(path)
	if err != nil {
		t.Fatalf("failed to parse path %q: %v", path, err)
	}
	return parsed.Query()
}

func limitClassDigestAssertionBundleDiffSuiteTestResponse(changedFields, unexpectedChangedFields []string, failures []limitClassDigestAssertionBundleDiffSuiteAssertionFailure) []byte {
	payload := limitClassDigestAssertionBundleDiffSuiteResponse{Diff: &limitClassDigestAssertionBundleDiffSuiteResponseDiff{}}
	payload.Diff.DiffProfiles = []string{"policy"}
	payload.Diff.Bundles = []string{"core"}
	payload.Diff.Fields = []string{"allowedChangedFields", "assertToRules"}
	payload.Diff.ChangedFields = changedFields
	payload.Diff.UnexpectedChangedFields = unexpectedChangedFields
	payload.Diff.AssertionFailures = failures
	data, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return data
}

func limitClassDigestAssertionBundleDiffSuiteTestBool(value bool) *bool {
	return &value
}

func limitClassDigestAssertionBundleDiffSuiteTestHas(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteTestContainsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteTestContainsSubstring(values []string, expected string) bool {
	for _, value := range values {
		if strings.Contains(value, expected) {
			return true
		}
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteTestGateFailureExplainItem(explain limitClassDigestAssertionBundleDiffSuiteGateFailureExplain, gate string) *limitClassDigestAssertionBundleDiffSuiteGateFailureDetail {
	for i := range explain.GateFailures {
		if explain.GateFailures[i].Gate == gate {
			return &explain.GateFailures[i]
		}
	}
	return nil
}

func resetLimitClassDigestAssertionBundleDiffSuiteFlagsForTest() {
	gatewayLimitClassDigestAssertionBundleDiffSuiteFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags = nil
	gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeTags = nil
	gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeSuiteProfiles = nil
	gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeSuiteProfiles = nil
	gatewayLimitClassDigestAssertionBundleDiffSuiteOwners = nil
	gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected = 0
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWarning = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSkipped = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedSuiteProfile = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings = -1
	gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers = -1
	gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped = -1
	gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage = -1
	gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteOutput = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowInstallCommand = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteListCases = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile = ""
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI = false
	gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI = false
}

func limitClassDigestAssertionBundleDiffSuiteTestProfileCatalogEntry(report limitClassDigestAssertionBundleDiffSuiteReport, name string) (limitClassDigestAssertionBundleDiffSuiteProfileCatalog, bool) {
	for _, entry := range report.SuiteProfileCatalog {
		if entry.Name == name {
			return entry, true
		}
	}
	return limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}, false
}
