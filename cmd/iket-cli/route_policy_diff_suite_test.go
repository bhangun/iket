package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestRoutePolicyDiffSuiteWriteSuiteTemplate(t *testing.T) {
	tests := []struct {
		name      string
		style     string
		expected  []string
		wantCases int
	}{
		{
			name:      "default governed",
			expected:  []string{"name: prod-route-policy-diff", "profiles:", "graphql-agent-policy", "public-bff-adoption"},
			wantCases: 2,
		},
		{
			name:      "minimal",
			style:     "minimal",
			expected:  []string{"name: route-policy-diff", "public-v1-to-v2", "fail_on_change: true"},
			wantCases: 1,
		},
		{
			name:      "governed",
			style:     "governed",
			expected:  []string{"prod-agent", "fail_on_guardrail_change: true", "fail_on_identity_projection_change: true"},
			wantCases: 2,
		},
		{
			name:      "migration",
			style:     "migration",
			expected:  []string{"name: migration-route-policy-diff", "migration-cutover", "target-cutover-gate"},
			wantCases: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile = ""
				gatewayRoutePolicyDiffSuiteTemplateStyle = ""
			})
			path := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
			rootCmd := &cobra.Command{Use: "iket"}
			gatewayCmd := &cobra.Command{Use: "gateway"}
			initRoutePolicyDiffSuiteCmd(gatewayCmd)
			rootCmd.AddCommand(gatewayCmd)
			args := []string{
				"gateway",
				"route-policy-diff-suite",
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
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("failed to read written template: %v", err)
			}
			content := string(data)
			for _, expected := range tt.expected {
				if !strings.Contains(content, expected) {
					t.Fatalf("expected template to contain %q, got %s", expected, content)
				}
			}
			manifest, err := loadRoutePolicyDiffSuiteManifest(path)
			if err != nil {
				t.Fatalf("written template should parse as a route-policy suite manifest: %v", err)
			}
			report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
				t.Fatalf("validate-only should not call API")
				return nil, 0, nil
			}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{ValidateOnly: true})
			if report.Total != tt.wantCases || report.Validated != tt.wantCases || report.Errors != 0 {
				t.Fatalf("unexpected validation report for written template: %+v", report)
			}
		})
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateDefaultAdoption(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
		"name: 'Iket Route Policy Diff Suite'",
		"security-events: write",
		"--file 'route-policy-suite.yaml'",
		"--adoption-ci",
		"--explain-ci-preset adoption",
		"--list-cases",
		"iket-route-policy-cases.md",
		"--explain-gate-failures",
		"iket-route-policy.junit.xml",
		"Publish job summary",
		"$GITHUB_STEP_SUMMARY",
		"github/codeql-action/upload-sarif@v3",
		"Enforce suite gates",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template to contain %q, got %s", expected, output)
		}
	}
	if strings.Contains(output, "--strict-ci") {
		t.Fatalf("default ci workflow template should not use strict preset, got %s", output)
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateStrictWithFile(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-preset",
		"strict",
		"--file",
		"suites/prod-route-policy.yaml",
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
		"Route policy diff suite (strict)",
		"--file 'suites/prod-route-policy.yaml'",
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

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithNames(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-name",
		"Prod agent: route policy",
		"--ci-workflow-run-name",
		"Prod agent @ ${{ github.ref_name }}",
		"--ci-workflow-job-name",
		"Route policy: prod agent's gate",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with names returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"name: 'Prod agent: route policy'",
		"run-name: 'Prod agent @ ${{ github.ref_name }}'",
		"name: 'Route policy: prod agent''s gate'",
		"route-policy-diff-suite:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with names to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithInstallCommand(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithBaseline(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--file",
		"suites/prod route-policy.yaml",
		"--ci-workflow-baseline",
		"baselines/prod route-policy.json",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with baseline returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"--file 'suites/prod route-policy.yaml'",
		"--baseline 'baselines/prod route-policy.json'",
		"--format sarif",
		"--format junit",
		"--explain-gate-failures",
		"--format json",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with baseline to contain %q, got %s", expected, output)
		}
	}
	if strings.Contains(output, "--validate-only \\\n            --adoption-ci \\\n            --baseline") {
		t.Fatalf("validate-only workflow step must not include baseline, got %s", output)
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithSelectors(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-include-tag",
		"agent",
		"--ci-workflow-exclude-tag",
		"manual review",
		"--ci-workflow-owner",
		"platform",
		"--ci-workflow-include-suite-profile",
		"prod-agent",
		"--ci-workflow-exclude-suite-profile",
		"legacy",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with selectors returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"--include-tag 'agent'",
		"--exclude-tag 'manual review'",
		"--owner 'platform'",
		"--include-suite-profile 'prod-agent'",
		"--exclude-suite-profile 'legacy'",
		"--list-cases",
		"--validate-only",
		"--format sarif",
		"--format json",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with selectors to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithArtifactOptions(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-artifact-name",
		"iket route policy prod-agent",
		"--ci-workflow-artifact-retention-days",
		"14",
		"--ci-workflow-artifact-if-no-files-found",
		"error",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with artifact options returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"name: 'iket route policy prod-agent'",
		"retention-days: 14",
		"if-no-files-found: 'error'",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with artifact options to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithTriggerFilters(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-branch",
		"main",
		"--ci-workflow-branch",
		"release/*",
		"--ci-workflow-path",
		"config/**",
		"--ci-workflow-path",
		"suites/route-policy.yaml",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with trigger filters returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"  pull_request:\n    branches:\n      - 'main'\n      - 'release/*'\n    paths:\n      - 'config/**'\n      - 'suites/route-policy.yaml'",
		"  push:\n    branches:\n      - 'main'\n      - 'release/*'\n    paths:\n      - 'config/**'\n      - 'suites/route-policy.yaml'",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with trigger filters to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithManualDispatchAndSchedules(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-manual-dispatch",
		"--ci-workflow-schedule",
		"0 3 * * 1",
		"--ci-workflow-schedule",
		"30 2 * * *",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with manual dispatch and schedules returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"  workflow_dispatch:\n",
		"  schedule:\n    - cron: '0 3 * * 1'\n    - cron: '30 2 * * *'",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with manual dispatch and schedules to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithRunnerAndTimeout(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-runner",
		"self-hosted-linux",
		"--ci-workflow-timeout-minutes",
		"30",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with runner and timeout returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"runs-on: 'self-hosted-linux'",
		"timeout-minutes: 30",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with runner and timeout to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithEnvironment(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-environment",
		"prod route policy",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with environment returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"runs-on: 'ubuntu-latest'",
		"environment: 'prod route policy'",
		"steps:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with environment to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithEnv(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-env",
		"IKET_CONTEXT=prod",
		"--ci-workflow-env",
		"IKET_TOKEN=${{ secrets.IKET_TOKEN }}",
		"--ci-workflow-secret-env",
		"IKET_API_KEY=IKET_API_KEY",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with env returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	expected := "    env:\n      IKET_CONTEXT: 'prod'\n      IKET_TOKEN: '${{ secrets.IKET_TOKEN }}'\n      IKET_API_KEY: '${{ secrets.IKET_API_KEY }}'\n    steps:"
	if !strings.Contains(output, expected) {
		t.Fatalf("expected ci workflow template with env to contain %q, got %s", expected, output)
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateWithConcurrency(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-concurrency-group",
		"${{ github.workflow }}-${{ github.ref }}-prod-agent",
		"--ci-workflow-cancel-in-progress",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with concurrency returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"concurrency:",
		"group: '${{ github.workflow }}-${{ github.ref }}-prod-agent'",
		"cancel-in-progress: true",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with concurrency to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateSkipSARIFUpload(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-skip-sarif-upload",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write ci workflow template with skipped sarif upload returned error: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read written ci workflow template: %v", err)
	}
	output := string(content)
	for _, expected := range []string{
		"contents: read",
		"iket-route-policy.sarif",
		"Run suite SARIF",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected ci workflow template with skipped sarif upload to contain %q, got %s", expected, output)
		}
	}
	for _, unexpected := range []string{
		"security-events: write",
		"github/codeql-action/upload-sarif@v3",
		"Upload SARIF",
	} {
		if strings.Contains(output, unexpected) {
			t.Fatalf("expected ci workflow template with skipped sarif upload to omit %q, got %s", unexpected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsUnknownPreset(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsNegativeArtifactRetention(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-artifact-retention-days",
		"-1",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-artifact-retention-days must be greater than or equal to 0") {
		t.Fatalf("expected artifact retention validation error, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected ci workflow template file after invalid artifact retention: %v", statErr)
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsUnknownArtifactIfNoFilesFound(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-artifact-if-no-files-found",
		"panic",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-artifact-if-no-files-found must be warn, error, or ignore") {
		t.Fatalf("expected artifact if-no-files-found validation error, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected ci workflow template file after invalid artifact if-no-files-found: %v", statErr)
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsInvalidEnv(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		wantError string
	}{
		{
			name:      "missing separator",
			value:     "IKET_CONTEXT",
			wantError: "--ci-workflow-env must be KEY=VALUE",
		},
		{
			name:      "invalid key",
			value:     "9IKET=prod",
			wantError: `--ci-workflow-env key "9IKET" must start with a letter or underscore`,
		},
		{
			name:      "duplicate key",
			value:     "IKET_CONTEXT=stage",
			wantError: `duplicate CI workflow env key "IKET_CONTEXT"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
			t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
			path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
			rootCmd := &cobra.Command{Use: "iket"}
			gatewayCmd := &cobra.Command{Use: "gateway"}
			initRoutePolicyDiffSuiteCmd(gatewayCmd)
			rootCmd.AddCommand(gatewayCmd)
			args := []string{
				"gateway",
				"route-policy-diff-suite",
				"--write-ci-workflow-template",
				path,
				"--ci-workflow-env",
				"IKET_CONTEXT=prod",
			}
			if tt.name == "missing separator" || tt.name == "invalid key" {
				args = args[:len(args)-2]
			}
			args = append(args, "--ci-workflow-env", tt.value)
			rootCmd.SetArgs(args)

			err := rootCmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("expected env validation error %q, got %v", tt.wantError, err)
			}
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Fatalf("unexpected ci workflow template file after invalid env: %v", statErr)
			}
		})
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsInvalidSecretEnv(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		wantError string
	}{
		{
			name:      "missing separator",
			value:     "IKET_TOKEN",
			wantError: "--ci-workflow-secret-env must be KEY=SECRET_NAME",
		},
		{
			name:      "invalid key",
			value:     "9IKET=IKET_TOKEN",
			wantError: `--ci-workflow-secret-env key "9IKET" must start with a letter or underscore`,
		},
		{
			name:      "invalid secret name",
			value:     "IKET_TOKEN=bad-name",
			wantError: `--ci-workflow-secret-env secret name "bad-name" must start with a letter or underscore`,
		},
		{
			name:      "duplicate plain key",
			value:     "IKET_CONTEXT=IKET_TOKEN",
			wantError: `duplicate CI workflow env key "IKET_CONTEXT"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
			t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
			path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
			rootCmd := &cobra.Command{Use: "iket"}
			gatewayCmd := &cobra.Command{Use: "gateway"}
			initRoutePolicyDiffSuiteCmd(gatewayCmd)
			rootCmd.AddCommand(gatewayCmd)
			args := []string{
				"gateway",
				"route-policy-diff-suite",
				"--write-ci-workflow-template",
				path,
			}
			if tt.name == "duplicate plain key" {
				args = append(args, "--ci-workflow-env", "IKET_CONTEXT=prod")
			}
			args = append(args, "--ci-workflow-secret-env", tt.value)
			rootCmd.SetArgs(args)

			err := rootCmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("expected secret env validation error %q, got %v", tt.wantError, err)
			}
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Fatalf("unexpected ci workflow template file after invalid secret env: %v", statErr)
			}
		})
	}
}

func TestRoutePolicyDiffSuiteWriteCIWorkflowTemplateRejectsNegativeTimeout(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	path := filepath.Join(t.TempDir(), "route-policy-suite.yml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--write-ci-workflow-template",
		path,
		"--ci-workflow-timeout-minutes",
		"-1",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-timeout-minutes must be greater than or equal to 0") {
		t.Fatalf("expected timeout validation error, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected ci workflow template file after invalid timeout: %v", statErr)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowSelectorsRequireWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-include-tag",
		"agent",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-include-tag requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow selector requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowArtifactOptionsRequireWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-artifact-name",
		"prod-agent",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-artifact-name requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow artifact option requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFoundRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-artifact-if-no-files-found",
		"error",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-artifact-if-no-files-found requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow artifact if-no-files-found requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowTriggerFiltersRequireWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-path",
		"config/**",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-path requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow trigger filter requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowManualDispatchRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-manual-dispatch",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-manual-dispatch requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow manual dispatch requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowRunnerRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-runner",
		"self-hosted-linux",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-runner requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow runner requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowEnvironmentRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-environment",
		"prod",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-environment requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow environment requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowEnvRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-env",
		"IKET_CONTEXT=prod",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-env requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow env requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowSecretEnvRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-secret-env",
		"IKET_TOKEN=IKET_TOKEN",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-secret-env requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow secret env requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowConcurrencyRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-concurrency-group",
		"prod-agent",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-concurrency-group requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow concurrency requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowSkipSARIFUploadRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-skip-sarif-upload",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-skip-sarif-upload requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow sarif upload option requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowPresetRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-preset",
		"strict",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-preset requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow preset requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowNamesRequireWriteTemplate(t *testing.T) {
	for _, flagName := range []string{"ci-workflow-name", "ci-workflow-run-name", "ci-workflow-job-name"} {
		t.Run(flagName, func(t *testing.T) {
			resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
			t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
			rootCmd := &cobra.Command{Use: "iket"}
			gatewayCmd := &cobra.Command{Use: "gateway"}
			initRoutePolicyDiffSuiteCmd(gatewayCmd)
			rootCmd.AddCommand(gatewayCmd)
			rootCmd.SetArgs([]string{
				"gateway",
				"route-policy-diff-suite",
				"--" + flagName,
				"prod-agent",
			})

			err := rootCmd.Execute()
			expected := fmt.Sprintf("--%s requires --write-ci-workflow-template", flagName)
			if err == nil || !strings.Contains(err.Error(), expected) {
				t.Fatalf("expected ci workflow name requires write template error %q, got %v", expected, err)
			}
		})
	}
}

func TestRoutePolicyDiffSuiteCIWorkflowBaselineRequiresWriteTemplate(t *testing.T) {
	resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest()
	t.Cleanup(resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest)
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--ci-workflow-baseline",
		"baseline.json",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ci-workflow-baseline requires --write-ci-workflow-template") {
		t.Fatalf("expected ci workflow baseline requires write template error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteExplainCIPresetJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteExplainCIPreset = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
	})
	outputPath := filepath.Join(t.TempDir(), "strict-preset.json")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
		t.Fatalf("failed to read ci preset explain output: %v", err)
	}
	var explain routePolicyDiffSuiteCIPresetExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse ci preset explain output: %v\n%s", err, data)
	}
	if explain.Name != "strict" || !explain.HonorsExplicitOverrides || !routePolicyDiffSuiteTestContainsString(explain.MutuallyExclusive, "--adoption-ci") {
		t.Fatalf("unexpected ci preset summary: %+v", explain)
	}
	if !routePolicyDiffSuiteTestCIPresetHasSetting(explain.Defaults, "--max-skipped", 0) || !routePolicyDiffSuiteTestCIPresetHasSetting(explain.Defaults, "--require-suite-profile", true) {
		t.Fatalf("expected strict preset skipped/profile defaults, got %+v", explain.Defaults)
	}
}

func TestRoutePolicyDiffSuiteStrictCIPresetAppliesDefaults(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExcludeTags = nil
		gatewayRoutePolicyDiffSuiteStrictCI = false
		gatewayRoutePolicyDiffSuiteValidateOnly = false
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteMinSelected = 0
		gatewayRoutePolicyDiffSuiteMaxWarnings = -1
		gatewayRoutePolicyDiffSuiteMaxWaivers = -1
		gatewayRoutePolicyDiffSuiteMaxSkipped = -1
		gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage = -1
		gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver = false
		gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin = ""
		gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile = false
		gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline = false
		gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError = false
		gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName = false
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireTag = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "strict-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: strict-ci-suite
profiles:
  prod-agent:
    owner: platform
    tags: [prod, agent]
  staged-agent:
    owner: platform
    tags: [staged]
defaults:
  owner: platform
  tags: [prod]
  suite_profiles: [prod-agent]
cases:
  - name: selected-policy
    from_path: /graphql
    to_path: /graphql-v2
  - name: skipped-policy
    tags: [manual]
    from_path: /manual
    to_path: /manual-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
		t.Fatalf("expected strict-ci gate exit, got %T %v", err, err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read strict-ci report: %v", err)
	}
	var report routePolicyDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse strict-ci report: %v\n%s", err, data)
	}
	if !report.StrictCI || report.AdoptionCI {
		t.Fatalf("expected strict-ci report marker only, got %+v", report)
	}
	if report.MinSelected != 1 || report.MaxWarnings == nil || *report.MaxWarnings != 0 || report.MaxWaivers == nil || *report.MaxWaivers != 0 || report.MaxSkipped == nil || *report.MaxSkipped != 0 {
		t.Fatalf("strict-ci preset did not apply budgets: %+v", report)
	}
	if report.MinSuiteProfileCoverage == nil || *report.MinSuiteProfileCoverage != 100 || !report.FailOnUnusedSuiteProfile || !report.FailOnUnusedBaseline || !report.FailOnSuiteProfileError || !report.FailOnDuplicateCaseName {
		t.Fatalf("strict-ci preset did not apply profile/catalog gates: %+v", report)
	}
	if !report.RequireOwner || !report.RequireTag || !report.RequireSuiteProfile || !report.RequireSuiteProfileOwner || !report.RequireSuiteProfileTag {
		t.Fatalf("strict-ci preset did not apply metadata gates: %+v", report)
	}
	if report.Selected != 1 || report.Skipped != 1 || report.Validated != 1 || len(report.UnusedSuiteProfiles) != 1 {
		t.Fatalf("unexpected strict-ci report summary: %+v", report)
	}
	for _, expected := range []string{"max_skipped", "unused_suite_profile"} {
		if !routePolicyDiffSuiteTestContainsString(report.GateFailures, expected) {
			t.Fatalf("expected strict-ci gate failure %q, got %+v", expected, report.GateFailures)
		}
	}
}

func TestRoutePolicyDiffSuiteExplainGateFailuresJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExcludeTags = nil
		gatewayRoutePolicyDiffSuiteExplainGateFailures = false
		gatewayRoutePolicyDiffSuiteStrictCI = false
		gatewayRoutePolicyDiffSuiteValidateOnly = false
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteMinSelected = 0
		gatewayRoutePolicyDiffSuiteMaxWarnings = -1
		gatewayRoutePolicyDiffSuiteMaxWaivers = -1
		gatewayRoutePolicyDiffSuiteMaxSkipped = -1
		gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage = -1
		gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver = false
		gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin = ""
		gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile = false
		gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline = false
		gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError = false
		gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName = false
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireTag = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "gate-explain.json")
	if err := os.WriteFile(suitePath, []byte(`
name: gate-explain-suite
profiles:
  prod-agent:
    owner: platform
    tags: [prod, agent]
  staged-agent:
    owner: platform
    tags: [staged]
defaults:
  owner: platform
  tags: [prod]
  suite_profiles: [prod-agent]
cases:
  - name: selected-policy
    from_path: /graphql
    to_path: /graphql-v2
  - name: skipped-policy
    tags: [manual]
    from_path: /manual
    to_path: /manual-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
	var explain routePolicyDiffSuiteGateFailureExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse gate explain output: %v\n%s", err, data)
	}
	if explain.Suite != "gate-explain-suite" || !explain.StrictCI || explain.GateFailureCount != 2 {
		t.Fatalf("unexpected gate explain summary: %+v", explain)
	}
	maxSkipped := routePolicyDiffSuiteTestGateFailureExplainItem(explain, "max_skipped")
	if maxSkipped == nil || maxSkipped.Scope != "case" || maxSkipped.Current == nil || *maxSkipped.Current != 1 || maxSkipped.Limit == nil || *maxSkipped.Limit != 0 || !routePolicyDiffSuiteTestContainsString(maxSkipped.Cases, "skipped-policy") {
		t.Fatalf("expected max_skipped explain detail, got %+v", maxSkipped)
	}
	unusedProfile := routePolicyDiffSuiteTestGateFailureExplainItem(explain, "unused_suite_profile")
	if unusedProfile == nil || unusedProfile.Scope != "profile" || !routePolicyDiffSuiteTestContainsString(unusedProfile.Profiles, "staged-agent") || unusedProfile.Remediation == "" {
		t.Fatalf("expected unused suite profile explain detail, got %+v", unusedProfile)
	}
}

func TestRoutePolicyDiffSuiteAdoptionCIPresetHonorsExplicitOverrides(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteAdoptionCI = false
		gatewayRoutePolicyDiffSuiteValidateOnly = false
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteMinSelected = 0
		gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver = false
		gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin = ""
		gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline = false
		gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError = false
		gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName = false
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "adoption-ci-report.json")
	if err := os.WriteFile(suitePath, []byte(`
name: adoption-ci-suite
defaults:
  tags: [prod]
cases:
  - name: duplicated
    from_path: /graphql
    to_path: /graphql-v2
  - name: duplicated
    from_path: /graphql
    to_path: /graphql-v3
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
	var report routePolicyDiffSuiteReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse adoption-ci report: %v\n%s", err, data)
	}
	if !report.AdoptionCI || report.StrictCI || report.RequireOwner || report.FailOnDuplicateCaseName {
		t.Fatalf("expected explicit adoption-ci overrides to win, got %+v", report)
	}
	if report.MinSelected != 1 || !report.RequireTag || !report.FailOnExpiredWaiver || report.FailOnWaiverExpiringWithin != "7d" || !report.FailOnUnusedBaseline || !report.FailOnSuiteProfileError {
		t.Fatalf("adoption-ci preset did not apply expected defaults: %+v", report)
	}
	if report.MaxWarnings != nil || report.MaxWaivers != nil || report.MaxSkipped != nil || report.MinSuiteProfileCoverage != nil || report.FailOnUnusedSuiteProfile || report.RequireSuiteProfile {
		t.Fatalf("adoption-ci preset should leave strict budgets unset, got %+v", report)
	}
}

func TestRoutePolicyDiffSuiteWriteSuiteTemplateRejectsUnknownStyle(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile = ""
		gatewayRoutePolicyDiffSuiteTemplateStyle = ""
	})
	path := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteTemplateStyleRequiresWriteTemplate(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteTemplateStyle = ""
		gatewayRoutePolicyDiffSuiteValidateOnly = false
	})
	path := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(path, []byte(`
name: suite
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteListCasesJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteIncludeTags = nil
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteListCases = false
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(suitePath, []byte(`
name: catalog-suite
defaults:
  from_method: POST
  to_method: POST
  gate_profiles: [strict-agent]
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
  - name: tool-policy
    suite_profiles: [prod-agent]
    tags: [release-2026-05]
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutationV2
  - name: manual-policy
    suite_profiles: [manual-review]
    from_path: /manual
    to_path: /manual-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
	var catalog routePolicyDiffSuiteCaseCatalog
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
	if first.Name != "tool-policy" || !first.Selected || first.Status != "validated" || first.Owner != "platform" || first.Path == "" {
		t.Fatalf("unexpected selected catalog case: %+v", first)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !routePolicyDiffSuiteTestHasTag(first.SuiteProfiles, expectedProfile) {
			t.Fatalf("expected selected case profile %q, got %+v", expectedProfile, first.SuiteProfiles)
		}
	}
	for _, expectedTag := range []string{"prod", "agent", "release-2026-05"} {
		if !routePolicyDiffSuiteTestHasTag(first.Tags, expectedTag) {
			t.Fatalf("expected selected case tag %q, got %+v", expectedTag, first.Tags)
		}
	}
	if first.FromGraphQLOperation != "ToolMutation" || first.ToGraphQLOperation != "ToolMutationV2" || !first.FailOnChange {
		t.Fatalf("expected resolved selector and gate fields, got %+v", first)
	}
	second := catalog.Cases[1]
	if second.Name != "manual-policy" || second.Selected || second.Status != "skipped" || second.Reason != "excluded_by_include_tag_filter" {
		t.Fatalf("unexpected skipped catalog case: %+v", second)
	}
}

func TestRoutePolicyDiffSuiteListCasesMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteListCases = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "cases.md")
	if err := os.WriteFile(suitePath, []byte(`
name: markdown-catalog-suite
defaults:
  from_method: POST
  to_method: POST
  gate_profiles: [strict-agent]
  fail_on_guardrail_change: true
cases:
  - name: tool-policy
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
		"# Iket Route Policy Diff Suite Case Catalog",
		"- suite: markdown-catalog-suite",
		"| tool-policy | true | validated |",
		"POST /graphql#ToolMutation",
		"POST /graphql-v2",
		"strict-agent",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown case catalog to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteListCasesRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteListCases = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteExplainSelectionJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteIncludeTags = nil
		gatewayRoutePolicyDiffSuiteOwners = nil
		gatewayRoutePolicyDiffSuiteExplainSelection = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "selection.json")
	if err := os.WriteFile(suitePath, []byte(`
name: selection-suite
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
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
  - name: manual-policy
    suite_profiles: [manual-review]
    from_path: /manual
    to_path: /manual-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"manual-policy",
		"--format",
		"json",
		"--output",
		outputPath,
		"--include-tag",
		"agent",
		"--require-suite-profile",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain selection returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read selection explain output: %v", err)
	}
	var explain routePolicyDiffSuiteSelectionExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse selection explain output: %v\n%s", err, data)
	}
	if explain.Suite != "selection-suite" || explain.Query != "manual-policy" || explain.Selected || explain.Status != "skipped" || explain.Reason != "excluded_by_include_tag_filter" {
		t.Fatalf("unexpected selection explain summary: %+v", explain)
	}
	if len(explain.Filters.IncludeTags) != 1 || explain.Filters.IncludeTags[0] != "agent" || !explain.Filters.RequireSuiteProfile {
		t.Fatalf("unexpected active selection filters: %+v", explain.Filters)
	}
	if explain.Case.Name != "manual-policy" || explain.Case.Owner != "docs" || !routePolicyDiffSuiteTestHasTag(explain.Case.Tags, "manual") {
		t.Fatalf("unexpected resolved selection case: %+v", explain.Case)
	}
	if len(explain.SuiteProfileCatalog) != 1 || explain.SuiteProfileCatalog[0].Name != "manual-review" {
		t.Fatalf("expected matching manual-review profile catalog entry, got %+v", explain.SuiteProfileCatalog)
	}
}

func TestRoutePolicyDiffSuiteExplainSelectionMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteIncludeTags = nil
		gatewayRoutePolicyDiffSuiteExplainSelection = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "selection.md")
	if err := os.WriteFile(suitePath, []byte(`
name: selection-markdown-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: warn
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"tool-policy",
		"--format",
		"markdown",
		"--output",
		outputPath,
		"--include-tag",
		"agent",
		"--require-owner",
		"--require-suite-profile",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain selection markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read selection explain markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Route Policy Diff Suite Selection Explain: tool-policy",
		"- selected: true",
		"- status: validated",
		"| include_tags | agent |",
		"| require_owner | true |",
		"| require_suite_profile | true |",
		"| owner | platform |",
		"| suite_profiles | base-prod, prod-agent |",
		"## Profile Chain",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown selection explain output to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteExplainSelectionRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainSelection = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-selection",
		"one",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-selection supports --format json or markdown") {
		t.Fatalf("expected explain selection format error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteExplainSuiteProfileJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainSuiteProfile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-explain-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    from_method: POST
    to_method: POST
    gate_profiles: [prod-agent]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutationV2
    fail_on_guardrail_change: true
    fail_on_identity_projection_change: true
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-suite-profile",
		"prod-agent",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-suite-profile-owner",
		"--require-suite-profile-tag",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain suite profile returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile explain output: %v", err)
	}
	var explain routePolicyDiffSuiteProfileExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse profile explain output: %v\n%s", err, data)
	}
	if explain.Suite != "profile-explain-suite" || explain.Query != "prod-agent" || explain.Profile.Name != "prod-agent" {
		t.Fatalf("unexpected profile explain header: %+v", explain)
	}
	if explain.Profile.Owner != "platform" || explain.Profile.Severity != "block" || explain.Profile.FromMethod != "POST" || explain.Profile.ToMethod != "POST" || explain.Profile.RequestPath == "" {
		t.Fatalf("unexpected resolved profile metadata/selectors: %+v", explain.Profile)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !routePolicyDiffSuiteTestHasTag(explain.Profile.ResolvedSuiteProfiles, expectedProfile) {
			t.Fatalf("expected resolved profile %q, got %+v", expectedProfile, explain.Profile.ResolvedSuiteProfiles)
		}
	}
	for _, expectedTag := range []string{"prod", "agent"} {
		if !routePolicyDiffSuiteTestHasTag(explain.Profile.Tags, expectedTag) {
			t.Fatalf("expected resolved profile tag %q, got %+v", expectedTag, explain.Profile.Tags)
		}
	}
	if len(explain.Profile.SuiteProfiles) != 1 || explain.Profile.SuiteProfiles[0] != "base-prod" {
		t.Fatalf("expected direct profile include, got %+v", explain.Profile.SuiteProfiles)
	}
	if !explain.Profile.FailOnGuardrailChange || !explain.Profile.FailOnIdentityProjectionChange || !routePolicyDiffSuiteTestHasTag(explain.Profile.GateProfiles, "prod-agent") {
		t.Fatalf("expected resolved gate fields, got %+v", explain.Profile)
	}
	if len(explain.Profile.Errors) != 0 || len(explain.SuiteProfileCatalog) != 2 {
		t.Fatalf("unexpected profile explain errors or catalog: %+v", explain)
	}
}

func TestRoutePolicyDiffSuiteExplainSuiteProfileMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainSuiteProfile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profile.md")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-markdown-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: warn
    gate_profiles: [strict-agent]
    fail_on_change: true
cases:
  - name: tool-policy
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-suite-profile",
		"prod-agent",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("explain suite profile markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile explain markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Route Policy Diff Suite Profile Explain: prod-agent",
		"| owner | platform |",
		"| tags | prod, agent |",
		"| suite_profiles | base-prod |",
		"| resolved_suite_profiles | base-prod, prod-agent |",
		"| severity | warn |",
		"| gate_profiles | strict-agent |",
		"| fail_on_change | true |",
		"## Profile Chain",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown profile explain output to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteExplainSuiteProfileRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainSuiteProfile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
profiles:
  prod:
    owner: platform
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-suite-profile",
		"prod",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--explain-suite-profile supports --format json or markdown") {
		t.Fatalf("expected explain suite profile format error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteDiffSuiteProfilesJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteDiffSuiteProfiles = nil
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profile-diff.json")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-diff-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    from_method: POST
    to_method: POST
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    gate_profiles: [prod-agent]
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutation
    fail_on_guardrail_change: true
    fail_on_identity_projection_change: true
  prod-agent-v2:
    suite_profiles: [base-prod]
    tags: [agent, v2]
    severity: block
    gate_profiles: [prod-agent-v2]
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v3
    to_graphql_operation: ToolMutationV2
    fail_on_guardrail_change: true
    fail_on_identity_projection_change: true
    fail_on_graphql_operation_change: true
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--diff-suite-profiles",
		"prod-agent,prod-agent-v2",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-suite-profile-owner",
		"--require-suite-profile-tag",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("diff suite profiles returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile diff output: %v", err)
	}
	var diff routePolicyDiffSuiteProfileDiff
	if err := json.Unmarshal(data, &diff); err != nil {
		t.Fatalf("failed to parse profile diff output: %v\n%s", err, data)
	}
	if diff.Suite != "profile-diff-suite" || diff.From.Name != "prod-agent" || diff.To.Name != "prod-agent-v2" || !diff.Changed || diff.ChangeCount == 0 {
		t.Fatalf("unexpected profile diff header: %+v", diff)
	}
	for _, expectedField := range []string{"tags", "gate_profiles", "to_path", "to_graphql_operation", "fail_on_graphql_operation_change", "request_path"} {
		if !routePolicyDiffSuiteTestProfileDiffHasField(diff, expectedField) {
			t.Fatalf("expected profile diff field %q, got %+v", expectedField, diff.Changes)
		}
	}
	if diff.From.Owner != "platform" || diff.To.Owner != "platform" || len(diff.SuiteProfileCatalog) != 3 || len(diff.SuiteProfileErrors) != 0 {
		t.Fatalf("unexpected profile diff resolved metadata/catalog: %+v", diff)
	}
}

func TestRoutePolicyDiffSuiteDiffSuiteProfilesMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteDiffSuiteProfiles = nil
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profile-diff.md")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-diff-markdown-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: warn
    gate_profiles: [strict-agent]
  prod-agent-v2:
    suite_profiles: [base-prod]
    tags: [agent, v2]
    severity: warn
    gate_profiles: [strict-agent]
    fail_on_graphql_operation_change: true
cases:
  - name: tool-policy
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--diff-suite-profiles",
		"prod-agent,prod-agent-v2",
		"--format",
		"markdown",
		"--output",
		outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("diff suite profiles markdown returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile diff markdown: %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Route Policy Diff Suite Profile Diff: prod-agent -> prod-agent-v2",
		"- changed: true",
		"| tags | prod, agent | prod, agent, v2 |",
		"| resolved_suite_profiles | base-prod, prod-agent | base-prod, prod-agent-v2 |",
		"| fail_on_graphql_operation_change | false | true |",
		"## Profile Chain",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown profile diff output to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteDiffSuiteProfilesRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteDiffSuiteProfiles = nil
		gatewayRoutePolicyDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
profiles:
  prod:
    owner: platform
  staged:
    owner: platform
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--diff-suite-profiles",
		"prod,staged",
		"--format",
		"junit",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--diff-suite-profiles supports --format json or markdown") {
		t.Fatalf("expected diff suite profiles format error, got %v", err)
	}
}

func TestRoutePolicyDiffSuiteListSuiteProfilesJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteListSuiteProfiles = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profiles.json")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-catalog-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    from_method: POST
    to_method: POST
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    gate_profiles: [prod-agent]
    fail_on_change: true
  audit-only:
    owner: audit
    tags: [audit]
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--list-suite-profiles",
		"--format",
		"json",
		"--output",
		outputPath,
		"--require-suite-profile-owner",
		"--require-suite-profile-tag",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list suite profiles returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("failed to read profile catalog output: %v", err)
	}
	var catalog routePolicyDiffSuiteProfileCatalogReport
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatalf("failed to parse profile catalog output: %v\n%s", err, data)
	}
	if catalog.Suite != "profile-catalog-suite" || catalog.Total != 3 || catalog.ErrorCount != 0 || catalog.ProfiledSelectedCases != 1 || catalog.UnprofiledSelectedCases != 0 {
		t.Fatalf("unexpected profile catalog summary: %+v", catalog)
	}
	if len(catalog.UnusedSuiteProfiles) != 1 || catalog.UnusedSuiteProfiles[0] != "audit-only" {
		t.Fatalf("expected audit-only unused profile, got %+v", catalog.UnusedSuiteProfiles)
	}
	prodEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(routePolicyDiffSuiteReport{SuiteProfileCatalog: catalog.SuiteProfileCatalog}, "prod-agent")
	if !ok {
		t.Fatalf("expected prod-agent catalog entry, got %+v", catalog.SuiteProfileCatalog)
	}
	if prodEntry.Owner != "platform" || prodEntry.Severity != "block" || !routePolicyDiffSuiteTestHasTag(prodEntry.Tags, "prod") || !routePolicyDiffSuiteTestHasTag(prodEntry.Tags, "agent") || !routePolicyDiffSuiteTestHasTag(prodEntry.ResolvedSuiteProfiles, "base-prod") || !routePolicyDiffSuiteTestHasTag(prodEntry.ResolvedSuiteProfiles, "prod-agent") || prodEntry.CaseCount != 1 || prodEntry.SelectedCaseCount != 1 || len(prodEntry.CaseNames) != 1 || prodEntry.CaseNames[0] != "tool-policy" || len(prodEntry.SelectedCaseNames) != 1 || prodEntry.SelectedCaseNames[0] != "tool-policy" || len(prodEntry.Errors) != 0 {
		t.Fatalf("unexpected prod-agent catalog entry: %+v", prodEntry)
	}
	auditEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(routePolicyDiffSuiteReport{SuiteProfileCatalog: catalog.SuiteProfileCatalog}, "audit-only")
	if !ok || auditEntry.CaseCount != 0 || auditEntry.SelectedCaseCount != 0 || len(auditEntry.CaseNames) != 0 || len(auditEntry.SelectedCaseNames) != 0 {
		t.Fatalf("unexpected unused audit-only catalog entry: entry=%+v ok=%t", auditEntry, ok)
	}
}

func TestRoutePolicyDiffSuiteListSuiteProfilesMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteListSuiteProfiles = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "profiles.md")
	if err := os.WriteFile(suitePath, []byte(`
name: profile-catalog-markdown-suite
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: warn
    gate_profiles: [strict-agent]
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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
		"# Iket Route Policy Diff Suite Profile Catalog",
		"- suite: profile-catalog-markdown-suite",
		"| prod-agent | platform | prod, agent | warn | base-prod | base-prod, prod-agent | 1 | 1 | tool-policy | tool-policy |",
		"| base-prod | platform | prod |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown profile catalog to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteListSuiteProfilesRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteListSuiteProfiles = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
profiles:
  prod:
    owner: platform
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRoutePolicyDiffSuiteWriteEffectiveSuite(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteIncludeTags = nil
		gatewayRoutePolicyDiffSuiteMinSelected = 0
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile = ""
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireTag = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
	})
	tempDir := t.TempDir()
	suitePath := filepath.Join(tempDir, "route-policy-suite.yaml")
	effectivePath := filepath.Join(tempDir, "effective-route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: governed-effective-suite
defaults:
  from_method: POST
  to_method: POST
  from_headers: [x-tenant]
  to_headers: [x-tenant]
  gate_profiles: [strict-agent]
  fail_on_change: true
profiles:
  base-prod:
    owner: platform
    tags: [prod]
    severity: block
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    fail_on_guardrail_change: true
    fail_on_graphql_operation_change: true
  manual-review:
    owner: docs
    tags: [manual]
cases:
  - name: tool-policy
    suite_profiles: [prod-agent]
    tags: [graphql]
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutationV2
    waiver:
      until: "2099-06-30"
      reason: "Temporary adoption window."
      blocked_reasons: [guardrail]
  - name: manual-policy
    suite_profiles: [manual-review]
    from_path: /manual
    to_path: /manual-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--write-effective-suite",
		effectivePath,
		"--include-tag",
		"agent",
		"--require-owner",
		"--require-tag",
		"--require-suite-profile",
		"--min-selected",
		"1",
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("write effective suite returned error: %v", err)
	}
	effectiveManifest, err := loadRoutePolicyDiffSuiteManifest(effectivePath)
	if err != nil {
		t.Fatalf("written effective suite should parse as a route-policy suite manifest: %v", err)
	}
	if effectiveManifest.Name != "governed-effective-suite" || len(effectiveManifest.Profiles) != 0 || len(effectiveManifest.Cases) != 1 {
		t.Fatalf("unexpected effective manifest shape: %+v", effectiveManifest)
	}
	effectiveCase := effectiveManifest.Cases[0]
	if effectiveCase.Name != "tool-policy" || effectiveCase.Owner != "platform" || effectiveCase.Severity != "block" {
		t.Fatalf("unexpected effective case identity: %+v", effectiveCase)
	}
	if len(effectiveCase.SuiteProfiles) != 0 || len(effectiveCase.SuiteProfile) != 0 {
		t.Fatalf("effective suite should be standalone without profile references, got %+v", effectiveCase)
	}
	for _, expectedTag := range []string{"prod", "agent", "graphql"} {
		if !routePolicyDiffSuiteTestHasTag(effectiveCase.Tags, expectedTag) {
			t.Fatalf("expected effective case tag %q, got %+v", expectedTag, effectiveCase.Tags)
		}
	}
	if effectiveCase.FromPath != "/graphql" || effectiveCase.ToPath != "/graphql-v2" || effectiveCase.FromMethod != "POST" || effectiveCase.ToMethod != "POST" || effectiveCase.FromGraphQLOperation != "ToolMutation" || effectiveCase.ToGraphQLOperation != "ToolMutationV2" {
		t.Fatalf("expected resolved selectors in effective case, got %+v", effectiveCase)
	}
	if len(effectiveCase.FromHeaders) != 1 || effectiveCase.FromHeaders[0] != "x-tenant" || len(effectiveCase.ToHeaders) != 1 || effectiveCase.ToHeaders[0] != "x-tenant" {
		t.Fatalf("expected resolved headers in effective case, got %+v", effectiveCase)
	}
	if len(effectiveCase.GateProfiles) != 1 || effectiveCase.GateProfiles[0] != "strict-agent" || !effectiveCase.FailOnChange || !effectiveCase.FailOnGuardrailChange || !effectiveCase.FailOnGraphQLOperationChange {
		t.Fatalf("expected resolved gate fields in effective case, got %+v", effectiveCase)
	}
	if effectiveCase.Waiver.Until != "2099-06-30" || effectiveCase.Waiver.Reason != "Temporary adoption window." || len(effectiveCase.Waiver.BlockedReasons) != 1 || effectiveCase.Waiver.BlockedReasons[0] != "guardrail" {
		t.Fatalf("expected resolved waiver in effective case, got %+v", effectiveCase.Waiver)
	}
	report := runRoutePolicyDiffSuiteAtWithOptions(effectiveManifest, func(path string) ([]byte, int, error) {
		t.Fatalf("effective suite validation should not call API")
		return nil, 0, nil
	}, time.Date(2026, 5, 30, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		ValidateOnly: true,
		RequireOwner: true,
		RequireTag:   true,
		MinSelected:  1,
	})
	if report.Total != 1 || report.Selected != 1 || report.Validated != 1 || report.Errors != 0 {
		t.Fatalf("unexpected validation report for effective suite: %+v", report)
	}
}

func TestRoutePolicyDiffSuiteWriteEffectiveSuiteRejectsEmptySelection(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteIncludeTags = nil
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile = ""
	})
	tempDir := t.TempDir()
	suitePath := filepath.Join(tempDir, "route-policy-suite.yaml")
	effectivePath := filepath.Join(tempDir, "effective-route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: empty-selection-suite
cases:
  - name: prod-route
    tags: [prod]
    from_path: /prod
    to_path: /prod-next
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--write-effective-suite",
		effectivePath,
		"--include-tag",
		"agent",
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--write-effective-suite selected no cases") {
		t.Fatalf("expected empty selection error, got %v", err)
	}
	if _, statErr := os.Stat(effectivePath); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected effective suite file after empty selection: %v", statErr)
	}
}

func TestRoutePolicyDiffSuiteWriteEffectiveSuiteRejectsErrors(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile = ""
	})
	tempDir := t.TempDir()
	suitePath := filepath.Join(tempDir, "route-policy-suite.yaml")
	effectivePath := filepath.Join(tempDir, "effective-route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: invalid-effective-suite
cases:
  - name: missing-selector
    from_path: /only-from
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--write-effective-suite",
		effectivePath,
	})

	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--write-effective-suite cannot write a suite with 1 error(s)") {
		t.Fatalf("expected effective suite error rejection, got %v", err)
	}
	if _, statErr := os.Stat(effectivePath); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected effective suite file after errors: %v", statErr)
	}
}

func TestLoadRoutePolicyDiffSuiteManifestParsesYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suite.yaml")
	content := []byte(`
name: prod-agent
profiles:
  agent-defaults:
    owner: platform
    tags:
      - agent
defaults:
  suite_profiles:
    - agent-defaults
  owner: platform
  tags:
    - prod
  from_method: POST
  to_method: POST
  severity: warn
  fail_on_change: true
  gate_profiles:
    - prod-agent
cases:
  - name: tool-policy
    tags:
      - graphql
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_operation_name: ToolMutation
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("failed to write suite file: %v", err)
	}

	manifest, err := loadRoutePolicyDiffSuiteManifest(path)
	if err != nil {
		t.Fatalf("expected suite manifest to load, got %v", err)
	}
	if manifest.Name != "prod-agent" || len(manifest.Cases) != 1 {
		t.Fatalf("unexpected manifest identity: %+v", manifest)
	}
	if len(manifest.Profiles) != 1 || manifest.Profiles["agent-defaults"].Owner != "platform" {
		t.Fatalf("unexpected manifest profiles: %+v", manifest.Profiles)
	}
	if !manifest.Defaults.FailOnChange || manifest.Defaults.Owner != "platform" || manifest.Defaults.Severity != "warn" || len(manifest.Defaults.Tags) != 1 || manifest.Defaults.Tags[0] != "prod" || len(manifest.Defaults.GateProfiles) != 1 || manifest.Defaults.GateProfiles[0] != "prod-agent" {
		t.Fatalf("unexpected manifest defaults: %+v", manifest.Defaults)
	}
	if len(manifest.Defaults.SuiteProfiles) != 1 || manifest.Defaults.SuiteProfiles[0] != "agent-defaults" {
		t.Fatalf("unexpected manifest default suite profiles: %+v", manifest.Defaults.SuiteProfiles)
	}
	if manifest.Cases[0].FromGraphQLOperation != "ToolMutation" || manifest.Cases[0].ToOperationName != "ToolMutation" || len(manifest.Cases[0].Tags) != 1 || manifest.Cases[0].Tags[0] != "graphql" {
		t.Fatalf("unexpected manifest case operations: %+v", manifest.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteAppliesSuiteProfiles(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Name: "prod-agent",
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         []string{"prod", "agent"},
				Severity:     "warn",
				FromMethod:   "POST",
				ToMethod:     "POST",
				GateProfiles: []string{"prod-agent"},
				FailOnChange: true,
			},
		},
		Defaults: routePolicyDiffSuiteCase{
			SuiteProfiles: []string{"prod-agent"},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "profiled-case",
			Tags:     []string{"graphql"},
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, func(path string) ([]byte, int, error) {
		query := routePolicyDiffSuiteTestQuery(t, path)
		if query.Get("from_method") != "POST" || query.Get("to_method") != "POST" {
			t.Fatalf("expected profiled methods in request, got %s", path)
		}
		if query.Get("gate_profile") != "prod-agent" {
			t.Fatalf("expected profiled gate profile in request, got %s", path)
		}
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 1 || report.Warned != 1 || report.Blocked != 0 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Owner != "platform" || report.Cases[0].Severity != "warn" {
		t.Fatalf("expected profile metadata to apply, got %+v", report.Cases[0])
	}
	if len(report.Cases[0].SuiteProfiles) != 1 || report.Cases[0].SuiteProfiles[0] != "prod-agent" {
		t.Fatalf("expected applied suite profile in report, got %+v", report.Cases[0].SuiteProfiles)
	}
	for _, expectedTag := range []string{"prod", "agent", "graphql"} {
		if !routePolicyDiffSuiteTestHasTag(report.Cases[0].Tags, expectedTag) {
			t.Fatalf("expected tag %q in profiled case, got %+v", expectedTag, report.Cases[0].Tags)
		}
	}
}

func TestRunRoutePolicyDiffSuiteComposesSuiteProfiles(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Name: "prod-agent",
		Profiles: map[string]routePolicyDiffSuiteCase{
			"base-prod": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FromMethod:   "POST",
				ToMethod:     "POST",
				FailOnChange: true,
			},
			"prod-agent": {
				SuiteProfiles: []string{"base-prod"},
				Tags:          []string{"agent"},
				Severity:      "warn",
				GateProfiles:  []string{"prod-agent"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "composed-case",
			SuiteProfiles: []string{"prod-agent"},
			Tags:          []string{"graphql"},
			FromPath:      "/graphql",
			ToPath:        "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, func(path string) ([]byte, int, error) {
		query := routePolicyDiffSuiteTestQuery(t, path)
		if query.Get("from_method") != "POST" || query.Get("to_method") != "POST" {
			t.Fatalf("expected inherited methods in request, got %s", path)
		}
		if query.Get("gate_profile") != "prod-agent" {
			t.Fatalf("expected composed gate profile in request, got %s", path)
		}
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 1 || report.Warned != 1 || report.Errors != 0 {
		t.Fatalf("unexpected composed profile report counts: %+v", report)
	}
	if report.Cases[0].Owner != "platform" || report.Cases[0].Severity != "warn" {
		t.Fatalf("expected inherited owner and local severity, got %+v", report.Cases[0])
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !routePolicyDiffSuiteTestHasTag(report.Cases[0].SuiteProfiles, expectedProfile) {
			t.Fatalf("expected applied suite profile %q, got %+v", expectedProfile, report.Cases[0].SuiteProfiles)
		}
	}
	for _, expectedTag := range []string{"prod", "agent", "graphql"} {
		if !routePolicyDiffSuiteTestHasTag(report.Cases[0].Tags, expectedTag) {
			t.Fatalf("expected tag %q in composed case, got %+v", expectedTag, report.Cases[0].Tags)
		}
	}
}

func TestRunRoutePolicyDiffSuiteValidateOnlySkipsAPIRequests(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Name: "prod-agent",
		Profiles: map[string]routePolicyDiffSuiteCase{
			"base-prod": {
				Owner:      "platform",
				Tags:       []string{"prod"},
				FromMethod: "POST",
				ToMethod:   "POST",
			},
			"prod-agent": {
				SuiteProfiles: []string{"base-prod"},
				Tags:          []string{"agent"},
				GateProfiles:  []string{"prod-agent"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "validated-case",
			SuiteProfiles: []string{"prod-agent"},
			FromPath:      "/graphql",
			ToPath:        "/graphql-v2",
			WaiverUntil:   "2026-06-01T00:00:00Z",
			WaiverReason:  "planned production comparison",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		ValidateOnly:                    true,
		RequireOwner:                    true,
		RequireTag:                      true,
		RequireSuiteProfile:             true,
		FailOnWaiverExpiringWithin:      7 * 24 * time.Hour,
		FailOnWaiverExpiringWithinLabel: "7d",
	})

	if requests != 0 {
		t.Fatalf("expected validate-only suite to skip API requests, got %d", requests)
	}
	if !report.ValidationOnly || report.Total != 1 || report.Selected != 1 || report.Validated != 1 || report.Errors != 0 || report.Passed != 0 || report.Blocked != 0 {
		t.Fatalf("unexpected validate-only suite counts: %+v", report)
	}
	if report.ExpiringWaivers != 1 {
		t.Fatalf("expected validate-only report to flag expiring waiver, got %+v", report)
	}
	if report.Cases[0].Status != "validated" || report.Cases[0].HTTPStatus != 0 || report.Cases[0].Path == "" {
		t.Fatalf("expected validated case without HTTP status and with resolved path, got %+v", report.Cases[0])
	}
	if report.Cases[0].Waiver == nil || !report.Cases[0].WaiverExpiring {
		t.Fatalf("expected validate-only case to preserve waiver expiry metadata, got %+v", report.Cases[0])
	}
	summary, ok := routePolicyDiffSuiteTestProfileSummary(report, "prod-agent")
	if !ok || summary.Validated != 1 {
		t.Fatalf("expected suite profile summary to count validated case, got summary=%+v ok=%t", summary, ok)
	}
	catalogEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(report, "prod-agent")
	if !ok || catalogEntry.Owner != "platform" || !routePolicyDiffSuiteTestHasTag(catalogEntry.Tags, "prod") || !routePolicyDiffSuiteTestHasTag(catalogEntry.Tags, "agent") || !routePolicyDiffSuiteTestHasTag(catalogEntry.SuiteProfiles, "base-prod") || !routePolicyDiffSuiteTestHasTag(catalogEntry.ResolvedSuiteProfiles, "base-prod") || !routePolicyDiffSuiteTestHasTag(catalogEntry.ResolvedSuiteProfiles, "prod-agent") || len(catalogEntry.Errors) != 0 {
		t.Fatalf("expected composed suite profile catalog entry, got entry=%+v ok=%t", catalogEntry, ok)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !routePolicyDiffSuiteTestHasTag(report.Cases[0].SuiteProfiles, expectedProfile) {
			t.Fatalf("expected applied suite profile %q, got %+v", expectedProfile, report.Cases[0].SuiteProfiles)
		}
	}
}

func TestRoutePolicyDiffSuiteExplainCaseJSON(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainCase = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
		gatewayRoutePolicyDiffSuiteRequireOwner = false
		gatewayRoutePolicyDiffSuiteRequireTag = false
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = false
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain.json")
	if err := os.WriteFile(suitePath, []byte(`
name: explain-suite
defaults:
  suite_profiles: [prod-agent]
  from_method: POST
  to_method: POST
  gate_profiles: [strict-agent]
  fail_on_change: true
profiles:
  base-prod:
    owner: platform
    tags: [prod]
  prod-agent:
    suite_profiles: [base-prod]
    tags: [agent]
    severity: block
    fail_on_guardrail_change: true
cases:
  - name: tool-policy
    tags: [release-2026-05]
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutationV2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"tool-policy",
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
	var explain routePolicyDiffSuiteCaseExplain
	if err := json.Unmarshal(data, &explain); err != nil {
		t.Fatalf("failed to parse explain output: %v\n%s", err, data)
	}
	if explain.Suite != "explain-suite" || explain.Query != "tool-policy" {
		t.Fatalf("unexpected explain header: %+v", explain)
	}
	if explain.Case.Status != "validated" || explain.Case.Owner != "platform" || explain.Case.Severity != "block" {
		t.Fatalf("unexpected explained case metadata: %+v", explain.Case)
	}
	for _, expectedProfile := range []string{"base-prod", "prod-agent"} {
		if !routePolicyDiffSuiteTestHasTag(explain.Case.SuiteProfiles, expectedProfile) {
			t.Fatalf("expected resolved suite profile %q, got %+v", expectedProfile, explain.Case.SuiteProfiles)
		}
	}
	for _, expectedTag := range []string{"prod", "agent", "release-2026-05"} {
		if !routePolicyDiffSuiteTestHasTag(explain.Case.Tags, expectedTag) {
			t.Fatalf("expected merged tag %q, got %+v", expectedTag, explain.Case.Tags)
		}
	}
	if explain.Case.FromMethod != "POST" || explain.Case.ToMethod != "POST" || explain.Case.FromPath != "/graphql" || explain.Case.ToPath != "/graphql-v2" {
		t.Fatalf("expected resolved route selectors, got %+v", explain.Case)
	}
	if explain.Case.FromGraphQLOperation != "ToolMutation" || explain.Case.ToGraphQLOperation != "ToolMutationV2" {
		t.Fatalf("expected resolved GraphQL operations, got %+v", explain.Case)
	}
	if !explain.Case.FailOnChange || !explain.Case.FailOnGuardrailChange || !routePolicyDiffSuiteTestHasTag(explain.Case.GateProfiles, "strict-agent") {
		t.Fatalf("expected resolved gate settings, got %+v", explain.Case)
	}
	if explain.Case.Path == "" {
		t.Fatalf("expected explain output to include resolved API path: %+v", explain.Case)
	}
	if len(explain.SuiteProfileCatalog) != 2 {
		t.Fatalf("expected matching profile catalog entries, got %+v", explain.SuiteProfileCatalog)
	}
}

func TestRoutePolicyDiffSuiteExplainCaseMarkdown(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainCase = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
		gatewayRoutePolicyDiffSuiteOutput = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	outputPath := filepath.Join(t.TempDir(), "explain.md")
	if err := os.WriteFile(suitePath, []byte(`
name: markdown-explain-suite
defaults:
  from_method: POST
  to_method: POST
  gate_profiles: [strict-agent]
  fail_on_change: true
cases:
  - name: tool-policy
    from_path: /graphql
    to_path: /graphql-v2
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
		"--file",
		suitePath,
		"--explain-case",
		"tool-policy",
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
		"# Iket Route Policy Diff Suite Case Explain: tool-policy",
		"| from_path | /graphql |",
		"| to_path | /graphql-v2 |",
		"| gate_profiles | strict-agent |",
		"| fail_on_change | true |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown explain output to contain %q, got %s", expected, output)
		}
	}
}

func TestRoutePolicyDiffSuiteExplainCaseRejectsJUnit(t *testing.T) {
	t.Cleanup(func() {
		gatewayRoutePolicyDiffSuiteFile = ""
		gatewayRoutePolicyDiffSuiteExplainCase = ""
		gatewayRoutePolicyDiffSuiteReportFormat = ""
	})
	suitePath := filepath.Join(t.TempDir(), "route-policy-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(`
name: suite
cases:
  - name: one
    from_path: /a
    to_path: /b
`), 0o644); err != nil {
		t.Fatalf("failed to write suite manifest: %v", err)
	}
	rootCmd := &cobra.Command{Use: "iket"}
	gatewayCmd := &cobra.Command{Use: "gateway"}
	initRoutePolicyDiffSuiteCmd(gatewayCmd)
	rootCmd.AddCommand(gatewayCmd)
	rootCmd.SetArgs([]string{
		"gateway",
		"route-policy-diff-suite",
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

func TestRunRoutePolicyDiffSuiteValidateOnlyReportsSelectorErrors(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "missing-target",
			FromPath: "/graphql",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{ValidateOnly: true})

	if requests != 0 {
		t.Fatalf("expected validate-only selector error to skip API requests, got %d", requests)
	}
	if report.Validated != 0 || report.Errors != 1 || report.Cases[0].Status != "error" || !strings.Contains(report.Cases[0].Error, "from_path and to_path are required") {
		t.Fatalf("expected selector validation error, got %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteValidateOnlyReportsUnusedProfileCatalogErrors(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Name: "profile-catalog",
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner: "platform",
				Tags:  []string{"prod"},
			},
			"stale-agent": {
				SuiteProfiles: []string{"missing-base"},
			},
			"loop-a": {
				SuiteProfiles: []string{"loop-b"},
			},
			"loop-b": {
				SuiteProfiles: []string{"loop-a"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "valid-case",
			SuiteProfiles: []string{"prod-agent"},
			FromPath:      "/graphql",
			ToPath:        "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{ValidateOnly: true})

	if requests != 0 {
		t.Fatalf("expected validate-only profile catalog errors to skip API requests, got %d", requests)
	}
	if report.Validated != 1 || report.SuiteProfileErrorCount != len(report.SuiteProfileErrors) || report.SuiteProfileErrorCount < 2 || report.Errors != report.SuiteProfileErrorCount {
		t.Fatalf("unexpected profile catalog validation report: %+v", report)
	}
	if !routePolicyDiffSuiteTestContainsString(report.SuiteProfileErrors, "suite_profile:stale-agent:unknown_suite_profile:missing-base") {
		t.Fatalf("expected unused unknown profile error, got %+v", report.SuiteProfileErrors)
	}
	staleEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(report, "stale-agent")
	if !ok || !routePolicyDiffSuiteTestContainsString(staleEntry.Errors, "unknown_suite_profile:missing-base") {
		t.Fatalf("expected catalog entry error for unused profile, got entry=%+v ok=%t", staleEntry, ok)
	}
	if !routePolicyDiffSuiteTestContainsSubstring(report.SuiteProfileErrors, "cyclic_suite_profile:") {
		t.Fatalf("expected unused cyclic profile error, got %+v", report.SuiteProfileErrors)
	}
}

func TestRunRoutePolicyDiffSuiteFiltersBySuiteProfile(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FailOnChange: true,
			},
			"bff-public": {
				Owner:        "web",
				Tags:         []string{"bff"},
				FailOnChange: true,
			},
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:          "prod-case",
				SuiteProfiles: []string{"prod-agent"},
				FromPath:      "/prod",
				ToPath:        "/prod-v2",
			},
			{
				Name:          "bff-case",
				SuiteProfiles: []string{"bff-public"},
				FromPath:      "/bff",
				ToPath:        "/bff-v2",
			},
		},
	}

	requestedPaths := []string{}
	includeReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requestedPaths = append(requestedPaths, routePolicyDiffSuiteTestQuery(t, path).Get("from_path"))
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		IncludeSuiteProfiles: []string{"prod-agent"},
	})

	if includeReport.Total != 2 || includeReport.Selected != 1 || includeReport.Skipped != 1 || includeReport.Blocked != 1 {
		t.Fatalf("unexpected include-suite-profile report: %+v", includeReport)
	}
	if len(requestedPaths) != 1 || requestedPaths[0] != "/prod" {
		t.Fatalf("unexpected include-suite-profile requests: %+v", requestedPaths)
	}
	if includeReport.Cases[1].Status != "skipped" || includeReport.Cases[1].Reason != "excluded_by_include_suite_profile_filter" {
		t.Fatalf("expected bff case to be skipped by include profile filter, got %+v", includeReport.Cases[1])
	}
	prodSummary, ok := routePolicyDiffSuiteTestProfileSummary(includeReport, "prod-agent")
	if !ok || prodSummary.Total != 1 || prodSummary.Selected != 1 || prodSummary.Blocked != 1 || prodSummary.Skipped != 0 {
		t.Fatalf("unexpected prod-agent profile summary: %+v", prodSummary)
	}
	bffSummary, ok := routePolicyDiffSuiteTestProfileSummary(includeReport, "bff-public")
	if !ok || bffSummary.Total != 1 || bffSummary.Selected != 0 || bffSummary.Blocked != 0 || bffSummary.Skipped != 1 {
		t.Fatalf("unexpected bff-public profile summary: %+v", bffSummary)
	}

	requestedPaths = []string{}
	excludeReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requestedPaths = append(requestedPaths, routePolicyDiffSuiteTestQuery(t, path).Get("from_path"))
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		ExcludeSuiteProfiles: []string{"prod-agent"},
	})

	if excludeReport.Total != 2 || excludeReport.Selected != 1 || excludeReport.Skipped != 1 || excludeReport.Blocked != 1 {
		t.Fatalf("unexpected exclude-suite-profile report: %+v", excludeReport)
	}
	if len(requestedPaths) != 1 || requestedPaths[0] != "/bff" {
		t.Fatalf("unexpected exclude-suite-profile requests: %+v", requestedPaths)
	}
	if excludeReport.Cases[0].Status != "skipped" || excludeReport.Cases[0].Reason != "excluded_by_exclude_suite_profile_filter" {
		t.Fatalf("expected prod case to be skipped by exclude profile filter, got %+v", excludeReport.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteSummarizesSuiteProfiles(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FailOnChange: true,
			},
			"bff-public": {
				Owner:        "web",
				Tags:         []string{"bff"},
				Severity:     "warn",
				FailOnChange: true,
			},
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:          "prod-case",
				SuiteProfiles: []string{"prod-agent"},
				FromPath:      "/prod",
				ToPath:        "/prod-v2",
			},
			{
				Name:          "bff-case",
				SuiteProfiles: []string{"bff-public"},
				FromPath:      "/bff",
				ToPath:        "/bff-v2",
			},
		},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 2 || report.Selected != 2 || report.Blocked != 1 || report.Warned != 1 || len(report.SuiteProfileSummary) != 2 {
		t.Fatalf("unexpected suite profile summary report: %+v", report)
	}
	prodSummary, ok := routePolicyDiffSuiteTestProfileSummary(report, "prod-agent")
	if !ok || prodSummary.Total != 1 || prodSummary.Selected != 1 || prodSummary.Blocked != 1 || prodSummary.Warned != 0 {
		t.Fatalf("unexpected prod-agent profile summary: %+v", prodSummary)
	}
	bffSummary, ok := routePolicyDiffSuiteTestProfileSummary(report, "bff-public")
	if !ok || bffSummary.Total != 1 || bffSummary.Selected != 1 || bffSummary.Blocked != 0 || bffSummary.Warned != 1 {
		t.Fatalf("unexpected bff-public profile summary: %+v", bffSummary)
	}
}

func TestRunRoutePolicyDiffSuiteReportsUnusedSuiteProfiles(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FailOnChange: true,
			},
			"stale-agent": {
				Owner:        "platform",
				Tags:         []string{"legacy"},
				FailOnChange: true,
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "prod-case",
			SuiteProfiles: []string{"prod-agent"},
			FromPath:      "/prod",
			ToPath:        "/prod-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if len(report.DefinedSuiteProfiles) != 2 || !routePolicyDiffSuiteTestHasTag(report.DefinedSuiteProfiles, "prod-agent") || !routePolicyDiffSuiteTestHasTag(report.DefinedSuiteProfiles, "stale-agent") {
		t.Fatalf("unexpected defined suite profiles: %+v", report.DefinedSuiteProfiles)
	}
	if len(report.UnusedSuiteProfiles) != 1 || report.UnusedSuiteProfiles[0] != "stale-agent" {
		t.Fatalf("unexpected unused suite profiles: %+v", report.UnusedSuiteProfiles)
	}
	if routePolicyDiffSuiteUnusedSuiteProfileGateFailed(report) {
		t.Fatalf("unused suite profile gate should be opt-in: %+v", report)
	}

	gatedReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		FailOnUnusedSuiteProfile: true,
	})
	if !gatedReport.FailOnUnusedSuiteProfile || !routePolicyDiffSuiteUnusedSuiteProfileGateFailed(gatedReport) {
		t.Fatalf("expected unused suite profile gate to fail: %+v", gatedReport)
	}
}

func TestBuildRoutePolicyDiffSuiteOwnerSummary(t *testing.T) {
	summaries := buildRoutePolicyDiffSuiteOwnerSummary([]routePolicyDiffSuiteCaseReport{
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

func TestBuildRoutePolicyDiffSuiteTagSummary(t *testing.T) {
	summaries := buildRoutePolicyDiffSuiteTagSummary([]routePolicyDiffSuiteCaseReport{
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

func TestBuildRoutePolicyDiffSuiteStatusSummary(t *testing.T) {
	summaries := buildRoutePolicyDiffSuiteStatusSummary([]routePolicyDiffSuiteCaseReport{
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

func TestBuildRoutePolicyDiffSuiteWaiverSummary(t *testing.T) {
	waiver := &routePolicyDiffSuiteWaiverReport{Until: "2026-06-30"}
	summaries := buildRoutePolicyDiffSuiteWaiverSummary([]routePolicyDiffSuiteCaseReport{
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

func TestBuildRoutePolicyDiffSuiteBaselineSummary(t *testing.T) {
	cases := []routePolicyDiffSuiteCaseReport{
		{Status: "blocked", BaselineFingerprint: "blocked-new"},
		{Status: "warned", BaselineFingerprint: "warn-new", WaiverExpiring: true},
		{Status: "baselined", OriginalStatus: "blocked", BaselineMatched: true, BaselineFingerprint: "known"},
		{Status: "passed"},
		{Status: "skipped"},
	}
	if summaries := buildRoutePolicyDiffSuiteBaselineSummary(cases, false); len(summaries) != 0 {
		t.Fatalf("expected no baseline summary without applied baseline, got %#v", summaries)
	}
	summaries := buildRoutePolicyDiffSuiteBaselineSummary(cases, true)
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

func TestBuildRoutePolicyDiffSuiteReasonSummary(t *testing.T) {
	summaries := buildRoutePolicyDiffSuiteReasonSummary([]routePolicyDiffSuiteCaseReport{
		{Status: "blocked", BlockedReasons: []string{"any", "guardrail"}},
		{Status: "warned", BlockedReasons: []string{"any"}, WaiverExpiring: true},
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
	if got, want := summaries[3].Reason, "blocked:any"; got != want {
		t.Fatalf("expected fourth reason %q, got %q", want, got)
	}
	if summaries[3].Cases != 2 || summaries[3].Selected != 2 || summaries[3].Blocked != 1 || summaries[3].Warned != 1 || summaries[3].ExpiringWaivers != 1 {
		t.Fatalf("unexpected blocked:any summary: %#v", summaries[3])
	}
	if got, want := summaries[4].Reason, "blocked:guardrail"; got != want {
		t.Fatalf("expected fifth reason %q, got %q", want, got)
	}
	if summaries[4].Cases != 1 || summaries[4].Blocked != 1 {
		t.Fatalf("unexpected blocked:guardrail summary: %#v", summaries[4])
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

func TestBuildRoutePolicyDiffSuiteSeveritySummary(t *testing.T) {
	summaries := buildRoutePolicyDiffSuiteSeveritySummary([]routePolicyDiffSuiteCaseReport{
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

func TestRunRoutePolicyDiffSuiteCanFailOnSuiteProfileCatalogErrors(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"base-prod": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FailOnChange: true,
			},
			"prod-agent": {
				SuiteProfiles: []string{"base-prod"},
				Tags:          []string{"agent"},
			},
			"stale-agent": {
				SuiteProfiles: []string{"missing-base"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "prod-case",
			SuiteProfiles: []string{"prod-agent"},
			FromPath:      "/prod",
			ToPath:        "/prod-v2",
		}},
	}

	defaultRequests := 0
	defaultReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		defaultRequests++
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{})
	if defaultRequests != 1 || defaultReport.SuiteProfileErrorCount != 0 || defaultReport.Errors != 0 || routePolicyDiffSuiteSuiteProfileErrorGateFailed(defaultReport) {
		t.Fatalf("suite profile catalog error gate should be opt-in, requests=%d report=%+v", defaultRequests, defaultReport)
	}

	gatedRequests := 0
	gatedReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		gatedRequests++
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		FailOnSuiteProfileError: true,
	})
	if gatedRequests != 1 {
		t.Fatalf("expected normal run with suite profile catalog gate to still call API once, got %d", gatedRequests)
	}
	if !gatedReport.FailOnSuiteProfileError || gatedReport.SuiteProfileErrorCount != 1 || gatedReport.Errors != 1 || !routePolicyDiffSuiteSuiteProfileErrorGateFailed(gatedReport) {
		t.Fatalf("expected suite profile catalog error gate to fail: %+v", gatedReport)
	}
	if !routePolicyDiffSuiteTestContainsString(gatedReport.SuiteProfileErrors, "suite_profile:stale-agent:unknown_suite_profile:missing-base") {
		t.Fatalf("expected stale profile catalog error, got %+v", gatedReport.SuiteProfileErrors)
	}
}

func TestRunRoutePolicyDiffSuiteCanRequireSuiteProfileMetadata(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"base-prod": {
				Owner: "platform",
				Tags:  []string{"prod"},
			},
			"prod-agent": {
				SuiteProfiles: []string{"base-prod"},
				Tags:          []string{"agent"},
			},
			"staged-agent": {},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "prod-case",
			SuiteProfiles: []string{"prod-agent"},
			FromPath:      "/prod",
			ToPath:        "/prod-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return routePolicyDiffSuiteBlockedLocalResponse(path)
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		RequireSuiteProfileOwner: true,
		RequireSuiteProfileTag:   true,
	})

	if requests != 1 {
		t.Fatalf("expected metadata-gated normal run to call API once, got %d", requests)
	}
	if !report.RequireSuiteProfileOwner || !report.RequireSuiteProfileTag || report.SuiteProfileErrorCount != 2 || report.Errors != 2 || !routePolicyDiffSuiteSuiteProfileErrorGateFailed(report) {
		t.Fatalf("expected suite profile metadata gate to fail: %+v", report)
	}
	for _, expected := range []string{
		"suite_profile:staged-agent:owner_required",
		"suite_profile:staged-agent:tag_required",
	} {
		if !routePolicyDiffSuiteTestContainsString(report.SuiteProfileErrors, expected) {
			t.Fatalf("expected suite profile metadata error %q, got %+v", expected, report.SuiteProfileErrors)
		}
	}
	prodEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(report, "prod-agent")
	if !ok || prodEntry.Owner != "platform" || !routePolicyDiffSuiteTestHasTag(prodEntry.Tags, "prod") || !routePolicyDiffSuiteTestHasTag(prodEntry.Tags, "agent") || len(prodEntry.Errors) != 0 {
		t.Fatalf("expected composed prod profile metadata to pass, got entry=%+v ok=%t", prodEntry, ok)
	}
	stagedEntry, ok := routePolicyDiffSuiteTestProfileCatalogEntry(report, "staged-agent")
	if !ok || !routePolicyDiffSuiteTestContainsString(stagedEntry.Errors, "owner_required") || !routePolicyDiffSuiteTestContainsString(stagedEntry.Errors, "tag_required") {
		t.Fatalf("expected staged profile metadata errors, got entry=%+v ok=%t", stagedEntry, ok)
	}
}

func TestRunRoutePolicyDiffSuiteReportsUnprofiledCases(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:         "unprofiled-case",
			FromPath:     "/graphql",
			ToPath:       "/graphql-v2",
			FailOnChange: true,
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 1 || report.Selected != 1 || report.Blocked != 1 || report.Errors != 0 {
		t.Fatalf("unexpected unprofiled case report counts: %+v", report)
	}
	if len(report.UnprofiledCases) != 1 || report.UnprofiledCases[0] != "unprofiled-case" {
		t.Fatalf("expected unprofiled case to be reported, got %+v", report.UnprofiledCases)
	}
	if len(report.SuiteProfileSummary) != 0 {
		t.Fatalf("expected no suite profile summary for unprofiled cases, got %+v", report.SuiteProfileSummary)
	}
}

func TestRunRoutePolicyDiffSuiteCanGateSuiteProfileCoverage(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"prod-agent": {
				Owner:        "platform",
				Tags:         []string{"prod"},
				FailOnChange: true,
			},
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:          "profiled-case",
				SuiteProfiles: []string{"prod-agent"},
				FromPath:      "/profiled",
				ToPath:        "/profiled-v2",
			},
			{
				Name:         "unprofiled-case",
				FromPath:     "/unprofiled",
				ToPath:       "/unprofiled-v2",
				FailOnChange: true,
			},
		},
	}
	minCoverage := 75

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		MinSuiteProfileCoverage: &minCoverage,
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
	if report.MinSuiteProfileCoverage == nil || *report.MinSuiteProfileCoverage != 75 || !routePolicyDiffSuiteProfileCoverageGateFailed(report) {
		t.Fatalf("expected suite profile coverage gate to fail: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteReportsDuplicateCaseNames(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{
			{Name: "duplicate-case", FromPath: "/a", ToPath: "/b"},
			{Name: "Duplicate-Case", FromPath: "/c", ToPath: "/d"},
			{Name: "unique-case", FromPath: "/e", ToPath: "/f"},
		},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{ValidateOnly: true})

	if report.DuplicateCaseCount != 2 || report.DuplicateCaseNameCount != 1 || len(report.DuplicateCaseNames) != 1 || report.DuplicateCaseNames[0] != "duplicate-case" {
		t.Fatalf("expected duplicate case name to be reported, got cases=%d count=%d names=%+v", report.DuplicateCaseCount, report.DuplicateCaseNameCount, report.DuplicateCaseNames)
	}
	if len(report.DuplicateCaseNameDetails) != 1 || report.DuplicateCaseNameDetails[0].Name != "duplicate-case" || report.DuplicateCaseNameDetails[0].Cases != 2 {
		t.Fatalf("expected duplicate case name details with case count, got %+v", report.DuplicateCaseNameDetails)
	}
	if routePolicyDiffSuiteDuplicateCaseNameGateFailed(report) {
		t.Fatalf("duplicate case names should be report-only unless the gate is enabled: %+v", report)
	}

	gatedReport := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		t.Fatalf("validate-only should not call API")
		return nil, 0, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		FailOnDuplicateCaseName: true,
		ValidateOnly:            true,
	})

	if !gatedReport.FailOnDuplicateCaseName || !routePolicyDiffSuiteDuplicateCaseNameGateFailed(gatedReport) {
		t.Fatalf("expected duplicate case name gate to fail: %+v", gatedReport)
	}
}

func TestRunRoutePolicyDiffSuiteRequiresSuiteProfile(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "unprofiled-case",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		RequireSuiteProfile: true,
	})

	if requests != 0 {
		t.Fatalf("expected no API requests for suite profile metadata errors, got %d", requests)
	}
	if report.Total != 1 || report.Selected != 1 || report.Errors != 1 || report.MetadataErrors != 1 || !report.RequireSuiteProfile {
		t.Fatalf("unexpected require-suite-profile report: %+v", report)
	}
	if len(report.Cases[0].MetadataErrors) != 1 || report.Cases[0].MetadataErrors[0] != "suite_profile_required" {
		t.Fatalf("expected suite profile metadata error, got %+v", report.Cases[0])
	}
	if len(report.UnprofiledCases) != 1 || report.UnprofiledCases[0] != "unprofiled-case" {
		t.Fatalf("expected unprofiled case to be reported with metadata error, got %+v", report.UnprofiledCases)
	}
	if len(report.UnprofiledSelectedCaseNames) != 1 || report.UnprofiledSelectedCaseNames[0] != "unprofiled-case" {
		t.Fatalf("expected selected unprofiled metadata error case, got %+v", report.UnprofiledSelectedCaseNames)
	}
}

func TestRunRoutePolicyDiffSuiteReportsUnknownSuiteProfile(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "unknown-profile",
			SuiteProfiles: []string{"missing-profile"},
			FromPath:      "/graphql",
			ToPath:        "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAt(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if requests != 0 {
		t.Fatalf("expected no API requests for profile resolution errors, got %d", requests)
	}
	if report.Total != 1 || report.Selected != 1 || report.Errors != 1 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "error" || !strings.Contains(report.Cases[0].Error, "unknown_suite_profile:missing-profile") {
		t.Fatalf("expected unknown suite profile error, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteReportsCyclicSuiteProfile(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Profiles: map[string]routePolicyDiffSuiteCase{
			"loop-a": {
				SuiteProfiles: []string{"loop-b"},
				Owner:         "platform",
			},
			"loop-b": {
				SuiteProfiles: []string{"loop-a"},
				Tags:          []string{"agent"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:          "cyclic-profile",
			SuiteProfiles: []string{"loop-a"},
			FromPath:      "/graphql",
			ToPath:        "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAt(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if requests != 0 {
		t.Fatalf("expected no API requests for cyclic profile resolution errors, got %d", requests)
	}
	if report.Total != 1 || report.Selected != 1 || report.Errors != 1 {
		t.Fatalf("unexpected cyclic profile report counts: %+v", report)
	}
	if report.Cases[0].Status != "error" || !strings.Contains(report.Cases[0].Error, "cyclic_suite_profile:loop-a->loop-b->loop-a") {
		t.Fatalf("expected cyclic suite profile error, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteBlocksOnLocalGate(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Name: "prod-agent",
		Defaults: routePolicyDiffSuiteCase{
			FromMethod:    "POST",
			ToMethod:      "POST",
			FromBucketKey: "inspect",
			ToBucketKey:   "inspect",
			GateProfiles:  []string{"prod-agent"},
			FailOnChange:  true,
			FromHeader:    []string{"X-Tenant: jahsy"},
			ToHeader:      []string{"X-Tenant: jahsy"},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:                 "missing-operation",
			FromPath:             "/graphql",
			ToPath:               "/graphql",
			FromGraphQLOperation: "MissingMutation",
			ToGraphQLOperation:   "MissingMutation",
		}},
	}

	report := runRoutePolicyDiffSuite(manifest, func(path string) ([]byte, int, error) {
		query := routePolicyDiffSuiteTestQuery(t, path)
		if query.Get("from_path") != "/graphql" || query.Get("to_path") != "/graphql" {
			t.Fatalf("unexpected suite request paths: %s", path)
		}
		if query.Get("from_method") != "POST" || query.Get("to_method") != "POST" {
			t.Fatalf("unexpected suite request methods: %s", path)
		}
		if query.Get("from_bucket_key") != "inspect" || query.Get("to_bucket_key") != "inspect" {
			t.Fatalf("unexpected suite request bucket keys: %s", path)
		}
		if query.Get("from_operation_name") != "MissingMutation" || query.Get("to_operation_name") != "MissingMutation" {
			t.Fatalf("unexpected suite request operations: %s", path)
		}
		if query.Get("gate_profile") != "prod-agent" {
			t.Fatalf("expected gate profile in suite request, got %s", path)
		}
		if query.Get("from_header") != "X-Tenant: jahsy" || query.Get("to_header") != "X-Tenant: jahsy" {
			t.Fatalf("unexpected suite request headers: %s", path)
		}
		return []byte(`{
		  "diff": {
		    "from": {
		      "graphql_operation": "MissingMutation",
		      "graphql_operation_matched": false
		    },
		    "to": {
		      "graphql_operation": "MissingMutation",
		      "graphql_operation_matched": false
		    },
		    "changed_graphql_operation_field_count": 0,
		    "changed_field_count": 0,
		    "changed_identity_projection_field_count": 0
		  }
		}`), http.StatusOK, nil
	})

	if report.Total != 1 || report.Passed != 0 || report.Blocked != 1 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "blocked" || !strings.Contains(report.Cases[0].Reason, "blocked=any") {
		t.Fatalf("unexpected suite case result: %+v", report.Cases[0])
	}
	if report.Cases[0].ChangeSummary.UnmatchedGraphQLOperation != 2 {
		t.Fatalf("expected unmatched operation summary, got %+v", report.Cases[0].ChangeSummary)
	}
	if len(report.Cases[0].BlockedReasons) != 1 || report.Cases[0].BlockedReasons[0] != "any" {
		t.Fatalf("unexpected blocked reasons: %+v", report.Cases[0].BlockedReasons)
	}
}

func TestRunRoutePolicyDiffSuiteReportsServerGateConflict(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:         "prod-profile",
			FromPath:     "/a",
			ToPath:       "/b",
			GateProfiles: []string{"prod-agent"},
		}},
	}

	report := runRoutePolicyDiffSuite(manifest, func(path string) ([]byte, int, error) {
		if query := routePolicyDiffSuiteTestQuery(t, path); query.Get("gate_profile") != "prod-agent" {
			t.Fatalf("expected server gate profile in request, got %s", path)
		}
		return []byte(`{
		  "error": {
		    "message": "route-policy-diff gate failed",
		    "details": {
		      "gate": {
		        "blocked": true,
		        "blocked_reasons": ["guardrail"],
		        "change_summary": {
		          "graphql_operation": 0,
		          "unmatched_graphql_operation": 0,
		          "graphql_operation_catalog": 0,
		          "guardrail": 1,
		          "identity_projection": 0,
		          "preset_catalog": 0
		        }
		      }
		    }
		  }
		}`), http.StatusConflict, nil
	})

	if report.Total != 1 || report.Blocked != 1 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "blocked" || report.Cases[0].ChangeSummary.Guardrail != 1 {
		t.Fatalf("unexpected server gate case report: %+v", report.Cases[0])
	}
	if len(report.Cases[0].BlockedReasons) != 1 || report.Cases[0].BlockedReasons[0] != "guardrail" {
		t.Fatalf("unexpected server gate reasons: %+v", report.Cases[0].BlockedReasons)
	}
}

func TestRunRoutePolicyDiffSuiteWarnsOnWarningSeverity(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			Severity:     "warn",
			FailOnChange: true,
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "adoption-window",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 1 || report.Warned != 1 || report.Blocked != 0 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "warned" || report.Cases[0].Severity != "warn" {
		t.Fatalf("expected warned case report, got %+v", report.Cases[0])
	}
	if len(report.Cases[0].BlockedReasons) != 1 || report.Cases[0].BlockedReasons[0] != "any" {
		t.Fatalf("warning should retain blocked reasons, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteCanFailOnWarningSeverity(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			Severity:     "warn",
			FailOnChange: true,
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "promotion-window",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		FailOnWarning: true,
	})

	if report.Total != 1 || report.Warned != 1 || report.Blocked != 0 || !report.FailOnWarning {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "warned" || report.Cases[0].Severity != "warn" {
		t.Fatalf("expected warned case report, got %+v", report.Cases[0])
	}
	if !routePolicyDiffSuiteWarningGateFailed(report) {
		t.Fatalf("expected warning gate to fail for report: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteCanFailOnWarningBudget(t *testing.T) {
	maxWarnings := 1
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			Severity:     "warn",
			FailOnChange: true,
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:     "first-adoption-window",
				FromPath: "/graphql",
				ToPath:   "/graphql-v2",
			},
			{
				Name:     "second-adoption-window",
				FromPath: "/tools",
				ToPath:   "/tools-v2",
			},
		},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		MaxWarnings: &maxWarnings,
	})

	if report.Total != 2 || report.Warned != 2 || report.Blocked != 0 || report.MaxWarnings == nil || *report.MaxWarnings != 1 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if !routePolicyDiffSuiteWarningBudgetGateFailed(report) {
		t.Fatalf("expected warning budget gate to fail for report: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteRejectsUnknownSeverity(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "bad-severity",
			Severity: "audit",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC))

	if report.Total != 1 || report.Errors != 1 || report.Blocked != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "error" || !strings.Contains(report.Cases[0].Error, "severity must be block or warn") {
		t.Fatalf("expected invalid severity error, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteFiltersCasesByTagsAndOwner(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			Owner: "platform",
			Tags:  []string{"prod"},
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:     "selected",
				Tags:     []string{"agent", "graphql"},
				FromPath: "/graphql",
				ToPath:   "/graphql-v2",
			},
			{
				Name:     "wrong-owner",
				Owner:    "payments",
				Tags:     []string{"agent"},
				FromPath: "/payments",
				ToPath:   "/payments-v2",
			},
			{
				Name:     "missing-tag",
				Tags:     []string{"rest"},
				FromPath: "/rest",
				ToPath:   "/rest-v2",
			},
			{
				Name:     "excluded-tag",
				Tags:     []string{"agent", "manual"},
				FromPath: "/manual",
				ToPath:   "/manual-v2",
			},
		},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		if query := routePolicyDiffSuiteTestQuery(t, path); query.Get("from_path") != "/graphql" || query.Get("to_path") != "/graphql-v2" {
			t.Fatalf("unexpected selected request path: %s", path)
		}
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		IncludeTags: []string{"agent"},
		ExcludeTags: []string{"manual"},
		Owners:      []string{"platform"},
	})

	if requests != 1 {
		t.Fatalf("expected one selected request, got %d", requests)
	}
	if report.Total != 4 || report.Selected != 1 || report.Passed != 1 || report.Skipped != 3 || report.Blocked != 0 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "passed" || report.Cases[0].Owner != "platform" || !routePolicyDiffSuiteTestHasTag(report.Cases[0].Tags, "prod") || !routePolicyDiffSuiteTestHasTag(report.Cases[0].Tags, "agent") {
		t.Fatalf("unexpected selected case metadata: %+v", report.Cases[0])
	}
	expectedReasons := map[string]string{
		"wrong-owner":  "excluded_by_owner_filter",
		"missing-tag":  "excluded_by_include_tag_filter",
		"excluded-tag": "excluded_by_exclude_tag_filter",
	}
	for _, suiteCase := range report.Cases[1:] {
		if suiteCase.Status != "skipped" || suiteCase.Reason != expectedReasons[suiteCase.Name] {
			t.Fatalf("unexpected skipped case report: %+v", suiteCase)
		}
	}
}

func TestRunRoutePolicyDiffSuiteMinSelectedDetectsEmptySelection(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "platform-only",
			Owner:    "platform",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		Owners:      []string{"payments"},
		MinSelected: 1,
	})

	if requests != 0 {
		t.Fatalf("expected no request for empty filtered selection, got %d", requests)
	}
	if report.Total != 1 || report.Selected != 0 || report.Skipped != 1 || report.MinSelected != 1 {
		t.Fatalf("unexpected suite selection counts: %+v", report)
	}
	err := routePolicyDiffSuiteMinSelectedError(report)
	if err == nil || !strings.Contains(err.Error(), "selected 0 case(s)") {
		t.Fatalf("expected min-selected error, got %v", err)
	}
}

func TestRunRoutePolicyDiffSuiteRequiresSelectedCaseMetadata(t *testing.T) {
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "unowned-case",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}
	requests := 0

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, func(path string) ([]byte, int, error) {
		requests++
		return []byte(`{"diff": {}}`), http.StatusOK, nil
	}, time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC), routePolicyDiffSuiteOptions{
		RequireOwner: true,
		RequireTag:   true,
	})

	if requests != 0 {
		t.Fatalf("expected metadata validation to run before API request, got %d request(s)", requests)
	}
	if report.Total != 1 || report.Selected != 1 || report.Errors != 1 || report.MetadataErrors != 2 || !report.RequireOwner || !report.RequireTag {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "error" || report.Cases[0].Error != "suite case metadata validation failed" {
		t.Fatalf("expected metadata error case, got %+v", report.Cases[0])
	}
	if len(report.Cases[0].MetadataErrors) != 2 || report.Cases[0].MetadataErrors[0] != "owner_required" || report.Cases[0].MetadataErrors[1] != "tag_required" {
		t.Fatalf("unexpected metadata errors: %+v", report.Cases[0].MetadataErrors)
	}
}

func TestRunRoutePolicyDiffSuiteWaivesBlockedCaseUntilExpiry(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:                 "temporary-graphql-drift",
			FromPath:             "/graphql",
			ToPath:               "/graphql-v2",
			FailOnChange:         true,
			WaiverUntil:          "2026-06-15T00:00:00Z",
			WaiverReason:         "temporary migration window",
			WaiverBlockedReasons: []string{"any"},
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, now)

	if report.Total != 1 || report.Waived != 1 || report.Blocked != 0 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "waived" || report.Cases[0].Waiver == nil {
		t.Fatalf("expected waived case report, got %+v", report.Cases[0])
	}
	if report.Cases[0].Waiver.Reason != "temporary migration window" || report.Cases[0].Waiver.Until != "2026-06-15T00:00:00Z" {
		t.Fatalf("unexpected waiver report: %+v", report.Cases[0].Waiver)
	}
}

func TestRunRoutePolicyDiffSuiteCanFailOnWaiverBudget(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	maxWaivers := 1
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			FailOnChange: true,
			Waiver: routePolicyDiffSuiteWaiver{
				Until:          "2026-06-15T00:00:00Z",
				Reason:         "temporary migration window",
				BlockedReasons: []string{"any"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{
			{
				Name:     "first-waived-drift",
				FromPath: "/graphql",
				ToPath:   "/graphql-v2",
			},
			{
				Name:     "second-waived-drift",
				FromPath: "/tools",
				ToPath:   "/tools-v2",
			},
		},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, now, routePolicyDiffSuiteOptions{
		MaxWaivers: &maxWaivers,
	})

	if report.Total != 2 || report.Waived != 2 || report.Blocked != 0 || report.MaxWaivers == nil || *report.MaxWaivers != 1 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if !routePolicyDiffSuiteWaiverBudgetGateFailed(report) {
		t.Fatalf("expected waiver budget gate to fail for report: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteCanFailOnWaiverExpiringWithin(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:         "soon-expiring-waiver",
			FromPath:     "/graphql",
			ToPath:       "/graphql-v2",
			FailOnChange: true,
			Waiver: routePolicyDiffSuiteWaiver{
				Until:          "2026-05-28T12:00:00Z",
				Reason:         "short migration window",
				BlockedReasons: []string{"any"},
			},
		}},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, now, routePolicyDiffSuiteOptions{
		FailOnWaiverExpiringWithin:      48 * time.Hour,
		FailOnWaiverExpiringWithinLabel: "48h",
	})

	if report.Total != 1 || report.Waived != 1 || report.Blocked != 0 || report.ExpiringWaivers != 1 || report.FailOnWaiverExpiringWithin != "48h" {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "waived" || !report.Cases[0].WaiverExpiring || report.Cases[0].Waiver == nil {
		t.Fatalf("expected expiring waived case, got %+v", report.Cases[0])
	}
	if report.Cases[0].Waiver.ExpiresAt != "2026-05-28T12:00:00Z" {
		t.Fatalf("unexpected waiver expiry timestamp: %+v", report.Cases[0].Waiver)
	}
	if !routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
		t.Fatalf("expected waiver expiring gate to fail for report: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteBaselinesKnownBlockedCase(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteBaselineTestManifest()
	initialReport := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, now)
	baseline := routePolicyDiffSuiteBaselineFromReportAt(initialReport, now)

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, now, routePolicyDiffSuiteOptions{
		Baseline: &baseline,
	})

	if report.Total != 1 || report.Blocked != 0 || report.Baselined != 1 || report.BaselineMisses != 0 || !report.BaselineApplied || report.BaselineCases != 1 {
		t.Fatalf("unexpected baseline report counts: %+v", report)
	}
	if report.Cases[0].Status != "baselined" || report.Cases[0].OriginalStatus != "blocked" || !report.Cases[0].BaselineMatched || report.Cases[0].BaselineFingerprint == "" {
		t.Fatalf("expected baselined case report, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteReportsBaselineMissForChangedFinding(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteBaselineTestManifest()
	initialReport := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, now)
	baseline := routePolicyDiffSuiteBaselineFromReportAt(initialReport, now)

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteGuardrailConflictResponse, now, routePolicyDiffSuiteOptions{
		Baseline: &baseline,
	})

	if report.Total != 1 || report.Blocked != 1 || report.Baselined != 0 || report.BaselineMisses != 1 || !report.BaselineApplied {
		t.Fatalf("unexpected baseline miss report counts: %+v", report)
	}
	if report.Cases[0].Status != "blocked" || report.Cases[0].BaselineMatched || report.Cases[0].BaselineFingerprint == "" {
		t.Fatalf("expected unbaselined blocked case report, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteReportsUnusedBaselineCases(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	initialReport := runRoutePolicyDiffSuiteAt(routePolicyDiffSuiteBaselineTestManifest(), routePolicyDiffSuiteBlockedLocalResponse, now)
	baseline := routePolicyDiffSuiteBaselineFromReportAt(initialReport, now)
	staleManifest := routePolicyDiffSuiteManifest{Name: "prod-agent"}
	request := func(path string) ([]byte, int, error) {
		t.Fatalf("empty suite should not call API")
		return nil, 0, nil
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(staleManifest, request, now, routePolicyDiffSuiteOptions{Baseline: &baseline})

	if !report.BaselineApplied || report.BaselineCases != 1 || report.UnusedBaselineCount != 1 || len(report.UnusedBaselineCases) != 1 {
		t.Fatalf("expected unused baseline case to be reported, got %+v", report)
	}
	if report.UnusedBaselineCases[0].Name != "known-drift" || report.UnusedBaselineCases[0].Fingerprint == "" {
		t.Fatalf("unexpected unused baseline case: %+v", report.UnusedBaselineCases[0])
	}
	if routePolicyDiffSuiteUnusedBaselineGateFailed(report) {
		t.Fatalf("unused baseline should be report-only unless the gate is enabled: %+v", report)
	}

	gatedReport := runRoutePolicyDiffSuiteAtWithOptions(staleManifest, request, now, routePolicyDiffSuiteOptions{
		Baseline:             &baseline,
		FailOnUnusedBaseline: true,
	})
	if !gatedReport.FailOnUnusedBaseline || !routePolicyDiffSuiteUnusedBaselineGateFailed(gatedReport) {
		t.Fatalf("expected unused baseline gate to fail: %+v", gatedReport)
	}
}

func TestRoutePolicyDiffSuiteBaselineWriteAndLoad(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	report := runRoutePolicyDiffSuiteAt(routePolicyDiffSuiteBaselineTestManifest(), routePolicyDiffSuiteBlockedLocalResponse, now)
	baseline := routePolicyDiffSuiteBaselineFromReportAt(report, now)
	path := filepath.Join(t.TempDir(), "baseline.json")

	if err := writeRoutePolicyDiffSuiteBaseline(path, baseline); err != nil {
		t.Fatalf("expected baseline to write, got %v", err)
	}
	loaded, err := loadRoutePolicyDiffSuiteBaseline(path)
	if err != nil {
		t.Fatalf("expected baseline to load, got %v", err)
	}
	if loaded.Version != 1 || loaded.GeneratedAt != "2026-05-27T12:00:00Z" || len(loaded.Cases) != 1 {
		t.Fatalf("unexpected loaded baseline: %+v", loaded)
	}
	if loaded.Cases[0].Name != "known-drift" || loaded.Cases[0].Status != "blocked" || loaded.Cases[0].Fingerprint == "" {
		t.Fatalf("unexpected loaded baseline case: %+v", loaded.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteDoesNotWaiveExpiredCase(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:         "expired-waiver",
			FromPath:     "/graphql",
			ToPath:       "/graphql-v2",
			FailOnChange: true,
			Waiver: routePolicyDiffSuiteWaiver{
				Until:          "2026-05-01",
				Reason:         "old migration window",
				BlockedReasons: []string{"any"},
			},
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, now)

	if report.Total != 1 || report.Waived != 0 || report.Blocked != 1 || report.ExpiredWaivers != 1 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "blocked" || !report.Cases[0].WaiverExpired {
		t.Fatalf("expected expired waiver to remain blocked, got %+v", report.Cases[0])
	}
}

func TestRunRoutePolicyDiffSuiteCanFailOnExpiredWarningWaiver(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteManifest{
		Defaults: routePolicyDiffSuiteCase{
			Severity:     "warn",
			FailOnChange: true,
			Waiver: routePolicyDiffSuiteWaiver{
				Until:          "2026-05-01",
				Reason:         "old migration window",
				BlockedReasons: []string{"any"},
			},
		},
		Cases: []routePolicyDiffSuiteCase{{
			Name:     "warning-with-expired-waiver",
			FromPath: "/graphql",
			ToPath:   "/graphql-v2",
		}},
	}

	report := runRoutePolicyDiffSuiteAtWithOptions(manifest, routePolicyDiffSuiteBlockedLocalResponse, now, routePolicyDiffSuiteOptions{
		FailOnExpiredWaiver: true,
	})

	if report.Total != 1 || report.Warned != 1 || report.Blocked != 0 || report.ExpiredWaivers != 1 || !report.FailOnExpiredWaiver {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "warned" || !report.Cases[0].WaiverExpired {
		t.Fatalf("expected expired warning waiver to stay visible, got %+v", report.Cases[0])
	}
	if !routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
		t.Fatalf("expected expired waiver gate to fail for report: %+v", report)
	}
}

func TestRunRoutePolicyDiffSuiteDoesNotWaiveUnlistedBlockedReason(t *testing.T) {
	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	manifest := routePolicyDiffSuiteManifest{
		Cases: []routePolicyDiffSuiteCase{{
			Name:                 "wrong-waiver-scope",
			FromPath:             "/graphql",
			ToPath:               "/graphql-v2",
			FailOnChange:         true,
			WaiverUntil:          "2026-06-15T00:00:00Z",
			WaiverReason:         "only waives guardrail drift",
			WaiverBlockedReasons: []string{"guardrail"},
		}},
	}

	report := runRoutePolicyDiffSuiteAt(manifest, routePolicyDiffSuiteBlockedLocalResponse, now)

	if report.Total != 1 || report.Waived != 0 || report.Blocked != 1 || report.Errors != 0 {
		t.Fatalf("unexpected suite report counts: %+v", report)
	}
	if report.Cases[0].Status != "blocked" || report.Cases[0].Waiver == nil {
		t.Fatalf("expected scoped waiver to be visible but not applied, got %+v", report.Cases[0])
	}
}

func TestParseRoutePolicyDiffSuiteWaiverExpiringWithinSupportsDayShorthand(t *testing.T) {
	duration, err := parseRoutePolicyDiffSuiteWaiverExpiringWithin("7d")
	if err != nil {
		t.Fatalf("expected day shorthand to parse, got %v", err)
	}
	if duration != 7*24*time.Hour {
		t.Fatalf("expected 7d to equal 168h, got %s", duration)
	}

	duration, err = parseRoutePolicyDiffSuiteWaiverExpiringWithin("48h")
	if err != nil {
		t.Fatalf("expected Go duration to parse, got %v", err)
	}
	if duration != 48*time.Hour {
		t.Fatalf("expected 48h, got %s", duration)
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsJUnit(t *testing.T) {
	report := routePolicyDiffSuiteTestArtifactReport()

	data, err := formatRoutePolicyDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("expected JUnit report to format, got %v", err)
	}
	var parsed routePolicyDiffSuiteJUnitTestSuites
	if err := xml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("expected valid JUnit XML, got %v\n%s", err, string(data))
	}
	if parsed.Tests != 2 || parsed.Failures != 1 || parsed.Errors != 0 || parsed.Skipped != 0 {
		t.Fatalf("unexpected JUnit counts: %+v", parsed)
	}
	if len(parsed.Suites) != 1 || len(parsed.Suites[0].TestCases) != 2 {
		t.Fatalf("unexpected JUnit suite shape: %+v", parsed)
	}
	if parsed.Suites[0].TestCases[1].Failure == nil || !strings.Contains(parsed.Suites[0].TestCases[1].Failure.Text, "blocked_reasons=any") || !strings.Contains(parsed.Suites[0].TestCases[1].Failure.Text, "suite_profiles=prod-agent") {
		t.Fatalf("expected blocked case failure details, got %+v", parsed.Suites[0].TestCases[1])
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsProfileCatalogErrorsInJUnit(t *testing.T) {
	report := routePolicyDiffSuiteTestArtifactReport()
	report.SuiteProfileErrors = []string{"suite_profile:stale-agent:unknown_suite_profile:missing-base"}
	report.SuiteProfileErrorCount = len(report.SuiteProfileErrors)

	data, err := formatRoutePolicyDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("expected JUnit report to format, got %v", err)
	}
	var parsed routePolicyDiffSuiteJUnitTestSuites
	if err := xml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("expected valid JUnit XML, got %v\n%s", err, string(data))
	}
	if parsed.Tests != 3 || parsed.Failures != 1 || parsed.Errors != 1 {
		t.Fatalf("unexpected JUnit counts with profile catalog error: %+v", parsed)
	}
	var catalogCase *routePolicyDiffSuiteJUnitTestCase
	for i := range parsed.Suites[0].TestCases {
		if parsed.Suites[0].TestCases[i].Name == "suite-profile-catalog/stale-agent" {
			catalogCase = &parsed.Suites[0].TestCases[i]
			break
		}
	}
	if catalogCase == nil || catalogCase.Error == nil || !strings.Contains(catalogCase.Error.Text, "suite_profile=stale-agent") || !strings.Contains(catalogCase.Error.Text, "suite_profile_error_detail=unknown_suite_profile:missing-base") {
		t.Fatalf("expected profile-specific JUnit catalog error, got %+v", parsed.Suites[0].TestCases)
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsSuiteGatesAndSkippedFailuresInJUnit(t *testing.T) {
	report := routePolicyDiffSuiteTestGateArtifactReport()

	data, err := formatRoutePolicyDiffSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("expected JUnit report to format, got %v", err)
	}
	var parsed routePolicyDiffSuiteJUnitTestSuites
	if err := xml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("expected valid JUnit XML, got %v\n%s", err, string(data))
	}
	if parsed.Tests != 3 || parsed.Failures != 2 || parsed.Errors != 0 || parsed.Skipped != 0 {
		t.Fatalf("unexpected JUnit counts with suite gates: %+v", parsed)
	}
	var skippedCase *routePolicyDiffSuiteJUnitTestCase
	var suiteGateCase *routePolicyDiffSuiteJUnitTestCase
	for i := range parsed.Suites[0].TestCases {
		switch parsed.Suites[0].TestCases[i].Name {
		case "skipped-policy":
			skippedCase = &parsed.Suites[0].TestCases[i]
		case "suite-gate/min_selected":
			suiteGateCase = &parsed.Suites[0].TestCases[i]
		}
	}
	if skippedCase == nil || skippedCase.Failure == nil || !strings.Contains(skippedCase.Failure.Text, "reason=excluded_by_include_tag_filter") {
		t.Fatalf("expected skipped case gate failure, got %+v", parsed.Suites[0].TestCases)
	}
	if suiteGateCase == nil || suiteGateCase.Failure == nil || !strings.Contains(suiteGateCase.Failure.Text, "gate_failure=min_selected") || !strings.Contains(suiteGateCase.Failure.Text, "selected 1 case(s), below --min-selected 2") {
		t.Fatalf("expected suite gate failure case, got %+v", parsed.Suites[0].TestCases)
	}
}

func TestFormatRoutePolicyDiffSuiteGateFailureExplainMarkdown(t *testing.T) {
	explain := routePolicyDiffSuiteExplainGateFailuresFromReport(routePolicyDiffSuiteTestGateArtifactReport())

	data, err := formatRoutePolicyDiffSuiteGateFailureExplain(explain, "markdown")
	if err != nil {
		t.Fatalf("expected gate failure explain markdown to format, got %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Route Policy Diff Suite Gate Failure Explain: ci-gate-suite",
		"min_selected",
		"selected 1 case(s), below --min-selected 2",
		"max_skipped",
		"skipped-policy",
		"Review include/exclude filters",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected gate failure explain markdown to contain %q, got %s", expected, output)
		}
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsSARIF(t *testing.T) {
	report := routePolicyDiffSuiteTestArtifactReport()

	data, err := formatRoutePolicyDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("expected SARIF report to format, got %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("expected valid SARIF JSON, got %v\n%s", err, string(data))
	}
	if payload["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %+v", payload["version"])
	}
	runs, ok := payload["runs"].([]interface{})
	if !ok || len(runs) != 1 {
		t.Fatalf("unexpected SARIF runs: %+v", payload["runs"])
	}
	run, ok := runs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected SARIF run: %+v", runs[0])
	}
	results, ok := run["results"].([]interface{})
	if !ok || len(results) != 1 {
		t.Fatalf("unexpected SARIF results: %+v", run["results"])
	}
	result, ok := results[0].(map[string]interface{})
	if !ok || result["ruleId"] != "route-policy-diff-suite.blocked" || result["level"] != "error" {
		t.Fatalf("unexpected SARIF result: %+v", results[0])
	}
	properties, ok := result["properties"].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected SARIF properties: %+v", result["properties"])
	}
	profiles, ok := properties["suite_profiles"].([]interface{})
	if !ok || len(profiles) != 1 || profiles[0] != "prod-agent" {
		t.Fatalf("expected SARIF suite profile property, got %+v", properties["suite_profiles"])
	}
	fingerprints, ok := result["partialFingerprints"].(map[string]interface{})
	fingerprint, hasFingerprint := fingerprints["routePolicyFinding"].(string)
	if !ok || !hasFingerprint || !strings.HasPrefix(fingerprint, "sha256:") {
		t.Fatalf("expected SARIF route policy finding fingerprint, got %+v", result["partialFingerprints"])
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsSuiteGatesAndSkippedFailuresInSARIF(t *testing.T) {
	report := routePolicyDiffSuiteTestGateArtifactReport()

	data, err := formatRoutePolicyDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("expected SARIF report to format, got %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("expected valid SARIF JSON, got %v\n%s", err, string(data))
	}
	runs, ok := payload["runs"].([]interface{})
	if !ok || len(runs) != 1 {
		t.Fatalf("unexpected SARIF runs: %+v", payload["runs"])
	}
	run, ok := runs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected SARIF run: %+v", runs[0])
	}
	results, ok := run["results"].([]interface{})
	if !ok || len(results) != 2 {
		t.Fatalf("unexpected SARIF results: %+v", run["results"])
	}
	var skippedResult map[string]interface{}
	var gateResult map[string]interface{}
	for _, item := range results {
		result, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		switch result["ruleId"] {
		case "route-policy-diff-suite.skipped":
			skippedResult = result
		case "route-policy-diff-suite.gate":
			gateResult = result
		}
	}
	if skippedResult == nil || skippedResult["level"] != "error" {
		t.Fatalf("expected SARIF skipped error result, got %+v", results)
	}
	skippedFingerprints, ok := skippedResult["partialFingerprints"].(map[string]interface{})
	skippedFingerprint, hasSkippedFingerprint := skippedFingerprints["skippedGate"].(string)
	if !ok || !hasSkippedFingerprint || !strings.HasPrefix(skippedFingerprint, "sha256:") {
		t.Fatalf("expected SARIF skipped gate fingerprint, got %+v", skippedResult["partialFingerprints"])
	}
	if gateResult == nil || gateResult["level"] != "error" {
		t.Fatalf("expected SARIF suite gate error result, got %+v", results)
	}
	properties, ok := gateResult["properties"].(map[string]interface{})
	if !ok || properties["gate_failure"] != "min_selected" || properties["selected"] != float64(1) || properties["min_selected"] != float64(2) {
		t.Fatalf("expected suite gate SARIF properties, got %+v", gateResult["properties"])
	}
	fingerprints, ok := gateResult["partialFingerprints"].(map[string]interface{})
	fingerprint, hasFingerprint := fingerprints["suiteGate"].(string)
	if !ok || !hasFingerprint || !strings.HasPrefix(fingerprint, "sha256:") {
		t.Fatalf("expected suite gate SARIF fingerprint, got %+v", gateResult["partialFingerprints"])
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsProfileCatalogErrorsInSARIF(t *testing.T) {
	report := routePolicyDiffSuiteTestArtifactReport()
	report.SuiteProfileErrors = []string{"suite_profile:stale-agent:unknown_suite_profile:missing-base"}
	report.SuiteProfileErrorCount = len(report.SuiteProfileErrors)

	data, err := formatRoutePolicyDiffSuiteReport(report, "sarif")
	if err != nil {
		t.Fatalf("expected SARIF report to format, got %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("expected valid SARIF JSON, got %v\n%s", err, string(data))
	}
	runs, ok := payload["runs"].([]interface{})
	if !ok || len(runs) != 1 {
		t.Fatalf("unexpected SARIF runs: %+v", payload["runs"])
	}
	run, ok := runs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected SARIF run: %+v", runs[0])
	}
	results, ok := run["results"].([]interface{})
	if !ok || len(results) != 2 {
		t.Fatalf("unexpected SARIF results: %+v", run["results"])
	}
	var catalogResult map[string]interface{}
	for _, item := range results {
		result, ok := item.(map[string]interface{})
		if ok && result["ruleId"] == "route-policy-diff-suite.profile-catalog" {
			catalogResult = result
			break
		}
	}
	if catalogResult == nil {
		t.Fatalf("expected SARIF profile-catalog result, got %+v", results)
	}
	fingerprints, ok := catalogResult["partialFingerprints"].(map[string]interface{})
	fingerprint, hasFingerprint := fingerprints["suiteProfileCatalogError"].(string)
	if !ok || !hasFingerprint || !strings.HasPrefix(fingerprint, "sha256:") {
		t.Fatalf("expected SARIF profile catalog fingerprint, got %+v", catalogResult["partialFingerprints"])
	}
	properties, ok := catalogResult["properties"].(map[string]interface{})
	if !ok || properties["suite_profile"] != "stale-agent" || properties["suite_profile_error_detail"] != "unknown_suite_profile:missing-base" {
		t.Fatalf("expected profile-specific SARIF properties, got %+v", catalogResult["properties"])
	}
	locations, ok := catalogResult["locations"].([]interface{})
	if !ok || len(locations) != 1 {
		t.Fatalf("unexpected SARIF locations: %+v", catalogResult["locations"])
	}
	location, ok := locations[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected SARIF location: %+v", locations[0])
	}
	logicalLocations, ok := location["logicalLocations"].([]interface{})
	if !ok || len(logicalLocations) != 1 {
		t.Fatalf("unexpected SARIF logical locations: %+v", location["logicalLocations"])
	}
	logicalLocation, ok := logicalLocations[0].(map[string]interface{})
	if !ok || logicalLocation["name"] != "suite-profile:stale-agent" {
		t.Fatalf("expected profile-specific SARIF location, got %+v", logicalLocations[0])
	}
}

func TestFormatRoutePolicyDiffSuiteReportEmitsMarkdown(t *testing.T) {
	report := routePolicyDiffSuiteTestArtifactReport()
	report.UnprofiledCases = []string{"manual-case"}
	report.BaselineApplied = true
	report.BaselineCases = 1
	report.UnusedBaselineCount = 1
	report.UnusedBaselineCases = []routePolicyDiffSuiteBaselineCase{{Name: "stale-drift", Status: "blocked", Fingerprint: "abc123"}}
	report.DuplicateCaseCount = 2
	report.DuplicateCaseNameCount = 1
	report.DuplicateCaseNames = []string{"duplicate-case"}
	report.DuplicateCaseNameDetails = []routePolicyDiffSuiteDuplicateName{{Name: "duplicate-case", Cases: 2}}

	data, err := formatRoutePolicyDiffSuiteReport(report, "markdown")
	if err != nil {
		t.Fatalf("expected markdown report to format, got %v", err)
	}
	output := string(data)
	for _, expected := range []string{
		"# Iket Route Policy Diff Suite: prod-agent",
		"- blocked: 1",
		"- suite_profile_coverage_percent: 100.00",
		"- unused_baseline_count: 1",
		"- unused_baseline_cases: stale-drift(blocked)=abc123",
		"- unused_suite_profiles: stale-agent",
		"- duplicate_case_count: 2",
		"- duplicate_case_name_count: 1",
		"- duplicate_case_names: duplicate-case",
		"- duplicate_case_name_details: duplicate-case=2",
		"- unprofiled_cases: manual-case",
		"## Status Summary",
		"| blocked | 1 | 0 | 0 | 0 |",
		"| passed | 1 | 0 | 0 | 0 |",
		"## Waiver Summary",
		"| none | 2 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"## Baseline Summary",
		"| miss | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"## Reason Summary",
		"| blocked:any | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| platform | 2 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| agent | 2 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"## Severity Summary",
		"| block | 2 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| prod-agent | 2 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| blocked-change | platform | agent, prod | prod-agent | block | blocked | blocked=any | - |",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected markdown output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestEmitRoutePolicyDiffSuiteReportWritesOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suite-report.md")

	if err := emitRoutePolicyDiffSuiteReport([]byte("suite report"), path); err != nil {
		t.Fatalf("expected report output file to be written, got %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read report output file: %v", err)
	}
	if string(data) != "suite report\n" {
		t.Fatalf("unexpected report output file contents: %q", string(data))
	}
}

func routePolicyDiffSuiteTestQuery(t *testing.T, path string) url.Values {
	t.Helper()
	parsed, err := url.Parse(path)
	if err != nil {
		t.Fatalf("failed to parse path %q: %v", path, err)
	}
	return parsed.Query()
}

func routePolicyDiffSuiteBlockedLocalResponse(path string) ([]byte, int, error) {
	return []byte(`{
	  "diff": {
	    "from": {
	      "graphql_operation": "MissingMutation",
	      "graphql_operation_matched": false
	    },
	    "to": {
	      "graphql_operation": "MissingMutation",
	      "graphql_operation_matched": false
	    },
	    "changed_graphql_operation_field_count": 0,
	    "changed_field_count": 0,
	    "changed_identity_projection_field_count": 0
	  }
	}`), http.StatusOK, nil
}

func routePolicyDiffSuiteGuardrailConflictResponse(path string) ([]byte, int, error) {
	return []byte(`{
	  "error": {
	    "message": "route-policy-diff gate failed",
	    "details": {
	      "gate": {
	        "blocked": true,
	        "blocked_reasons": ["guardrail"],
	        "change_summary": {
	          "graphql_operation": 0,
	          "unmatched_graphql_operation": 0,
	          "graphql_operation_catalog": 0,
	          "guardrail": 1,
	          "identity_projection": 0,
	          "preset_catalog": 0
	        }
	      }
	    }
	  }
	}`), http.StatusConflict, nil
}

func routePolicyDiffSuiteTestHasTag(tags []string, expected string) bool {
	for _, tag := range tags {
		if tag == expected {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteTestContainsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func resetRoutePolicyDiffSuiteCIWorkflowFlagsForTest() {
	gatewayRoutePolicyDiffSuiteFile = ""
	gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile = ""
	gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile = ""
	gatewayRoutePolicyDiffSuiteTemplateStyle = ""
	gatewayRoutePolicyDiffSuiteWriteCIWorkflowTemplateFile = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowPreset = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowName = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowRunName = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowJobName = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowBranches = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowPaths = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowManualDispatch = false
	gatewayRoutePolicyDiffSuiteCIWorkflowSchedules = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowRunner = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowTimeoutMinutes = 0
	gatewayRoutePolicyDiffSuiteCIWorkflowEnvironment = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowEnv = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowSecretEnv = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowInstallCommand = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowBaselineFile = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowArtifactName = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowArtifactRetentionDays = 0
	gatewayRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowConcurrencyGroup = ""
	gatewayRoutePolicyDiffSuiteCIWorkflowCancelInProgress = false
	gatewayRoutePolicyDiffSuiteCIWorkflowSkipSARIFUpload = false
	gatewayRoutePolicyDiffSuiteCIWorkflowIncludeTags = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowExcludeTags = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowOwners = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowIncludeSuiteProfiles = nil
	gatewayRoutePolicyDiffSuiteCIWorkflowExcludeSuiteProfiles = nil
	gatewayRoutePolicyDiffSuiteReportFormat = ""
	gatewayRoutePolicyDiffSuiteOutput = ""
	gatewayRoutePolicyDiffSuiteBaselineFile = ""
	gatewayRoutePolicyDiffSuiteWriteBaselineFile = ""
	gatewayRoutePolicyDiffSuiteExplainCase = ""
	gatewayRoutePolicyDiffSuiteExplainSelection = ""
	gatewayRoutePolicyDiffSuiteExplainSuiteProfile = ""
	gatewayRoutePolicyDiffSuiteExplainCIPreset = ""
	gatewayRoutePolicyDiffSuiteExplainGateFailures = false
	gatewayRoutePolicyDiffSuiteDiffSuiteProfiles = nil
	gatewayRoutePolicyDiffSuiteListCases = false
	gatewayRoutePolicyDiffSuiteListSuiteProfiles = false
	gatewayRoutePolicyDiffSuiteValidateOnly = false
	gatewayRoutePolicyDiffSuiteStrictCI = false
	gatewayRoutePolicyDiffSuiteAdoptionCI = false
}

func routePolicyDiffSuiteTestGateFailureExplainItem(explain routePolicyDiffSuiteGateFailureExplain, gate string) *routePolicyDiffSuiteGateFailureExplainItem {
	for i := range explain.GateFailures {
		if explain.GateFailures[i].Gate == gate {
			return &explain.GateFailures[i]
		}
	}
	return nil
}

func routePolicyDiffSuiteTestContainsSubstring(values []string, expected string) bool {
	for _, value := range values {
		if strings.Contains(value, expected) {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteTestCIPresetHasSetting(settings []routePolicyDiffSuiteCIPresetSet, flag string, value interface{}) bool {
	for _, setting := range settings {
		if setting.Flag == flag && routePolicyDiffSuiteCIPresetValueText(setting.Value) == routePolicyDiffSuiteCIPresetValueText(value) {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteTestProfileDiffHasField(diff routePolicyDiffSuiteProfileDiff, field string) bool {
	for _, change := range diff.Changes {
		if change.Field == field {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteTestProfileSummary(report routePolicyDiffSuiteReport, name string) (routePolicyDiffSuiteProfileSummary, bool) {
	for _, summary := range report.SuiteProfileSummary {
		if summary.Name == name {
			return summary, true
		}
	}
	return routePolicyDiffSuiteProfileSummary{}, false
}

func routePolicyDiffSuiteTestProfileCatalogEntry(report routePolicyDiffSuiteReport, name string) (routePolicyDiffSuiteProfileCatalog, bool) {
	for _, entry := range report.SuiteProfileCatalog {
		if entry.Name == name {
			return entry, true
		}
	}
	return routePolicyDiffSuiteProfileCatalog{}, false
}

func routePolicyDiffSuiteBaselineTestManifest() routePolicyDiffSuiteManifest {
	return routePolicyDiffSuiteManifest{
		Name: "prod-agent",
		Cases: []routePolicyDiffSuiteCase{{
			Name:         "known-drift",
			Owner:        "platform",
			Tags:         []string{"agent"},
			Severity:     "block",
			FromPath:     "/graphql",
			ToPath:       "/graphql-v2",
			FailOnChange: true,
		}},
	}
}

func routePolicyDiffSuiteTestArtifactReport() routePolicyDiffSuiteReport {
	return routePolicyDiffSuiteReport{
		Name:                        "prod-agent",
		Total:                       2,
		Selected:                    2,
		Passed:                      1,
		Blocked:                     1,
		ProfiledSelectedCases:       2,
		SuiteProfileCoveragePercent: 100,
		DefinedSuiteProfiles:        []string{"prod-agent", "stale-agent"},
		UnusedSuiteProfiles:         []string{"stale-agent"},
		StatusSummary: []routePolicyDiffSuiteStatusSummary{
			{
				Status: "blocked",
				Cases:  1,
			},
			{
				Status: "passed",
				Cases:  1,
			},
		},
		WaiverSummary: []routePolicyDiffSuiteWaiverSummary{
			{
				State:    "none",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		BaselineSummary: []routePolicyDiffSuiteBaselineSummary{
			{
				State:    "miss",
				Cases:    1,
				Selected: 1,
				Blocked:  1,
			},
		},
		ReasonSummary: []routePolicyDiffSuiteReasonSummary{
			{
				Reason:   "blocked:any",
				Cases:    1,
				Selected: 1,
				Blocked:  1,
			},
		},
		OwnerSummary: []routePolicyDiffSuiteOwnerSummary{
			{
				Owner:    "platform",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		TagSummary: []routePolicyDiffSuiteTagSummary{
			{
				Tag:      "agent",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
			{
				Tag:      "prod",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		SeveritySummary: []routePolicyDiffSuiteSeveritySummary{
			{
				Severity: "block",
				Cases:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		SuiteProfileSummary: []routePolicyDiffSuiteProfileSummary{
			{
				Name:     "prod-agent",
				Total:    2,
				Selected: 2,
				Passed:   1,
				Blocked:  1,
			},
		},
		Cases: []routePolicyDiffSuiteCaseReport{
			{
				Name:          "healthy-route",
				Owner:         "platform",
				Tags:          []string{"agent", "prod"},
				SuiteProfiles: []string{"prod-agent"},
				Severity:      "block",
				Status:        "passed",
				Path:          "/api/v1/gateway/route-policy/diff?from_path=/a&to_path=/b",
			},
			{
				Name:           "blocked-change",
				Owner:          "platform",
				Tags:           []string{"agent", "prod"},
				SuiteProfiles:  []string{"prod-agent"},
				Severity:       "block",
				Status:         "blocked",
				Path:           "/api/v1/gateway/route-policy/diff?from_path=/graphql&to_path=/graphql-v2",
				Reason:         "blocked=any changed_fields=1",
				BlockedReasons: []string{"any"},
			},
		},
	}
}

func routePolicyDiffSuiteTestGateArtifactReport() routePolicyDiffSuiteReport {
	maxSkipped := 0
	report := routePolicyDiffSuiteReport{
		Name:        "ci-gate-suite",
		Total:       2,
		Selected:    1,
		MinSelected: 2,
		MaxSkipped:  &maxSkipped,
		Validated:   1,
		Skipped:     1,
		Cases: []routePolicyDiffSuiteCaseReport{
			{
				Name:   "selected-policy",
				Owner:  "platform",
				Tags:   []string{"agent"},
				Status: "validated",
				Path:   "/api/v1/gateway/route-policy/diff?from_path=/graphql&to_path=/graphql-v2",
			},
			{
				Name:   "skipped-policy",
				Owner:  "platform",
				Tags:   []string{"manual"},
				Status: "skipped",
				Reason: "excluded_by_include_tag_filter",
			},
		},
	}
	report.GateFailures = routePolicyDiffSuiteGateFailures(report)
	return report
}
