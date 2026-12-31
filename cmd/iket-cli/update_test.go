package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBuildUpdateCommandArgsSupportsInstallerModes(t *testing.T) {
	args := buildUpdateCommandArgs(updateCommandOptions{
		FromSource: true,
		CLIOnly:    true,
	})
	want := []string{"--from-source", "--cli-only"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("buildUpdateCommandArgs() = %#v, want %#v", args, want)
	}
}

func TestResolveInstallerScriptFromFindsRepoScriptInParent(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "install.sh")
	nested := filepath.Join(root, "cmd", "iket-cli")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		t.Fatalf("mkdir script dir: %v", err)
	}
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("mkdir nested dir: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	resolved, err := resolveInstallerScriptFrom(nested)
	if err != nil {
		t.Fatalf("resolveInstallerScriptFrom returned error: %v", err)
	}
	if resolved != scriptPath {
		t.Fatalf("expected installer script %q, got %q", scriptPath, resolved)
	}
}

func TestFormatShellCommandQuotesPathsWithSpaces(t *testing.T) {
	command := formatShellCommand("/bin/bash", "/tmp/with spaces/install.sh", "--cli-only")
	if !strings.Contains(command, "'/tmp/with spaces/install.sh'") {
		t.Fatalf("expected quoted script path, got %q", command)
	}
	if !strings.Contains(command, "--cli-only") {
		t.Fatalf("expected plain flag in command, got %q", command)
	}
}

func TestParseVersionOutputExtractsVersionLine(t *testing.T) {
	output := `
 _ _                 
Version: 1.2.3
Edition: Iket Community
`
	got := parseVersionOutput(output)
	if got != "1.2.3" {
		t.Fatalf("parseVersionOutput() = %q, want %q", got, "1.2.3")
	}
}

func TestCollectUpdateStatusFindsInstallerRepoRoot(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "install.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		t.Fatalf("mkdir script dir: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	report, err := collectUpdateStatus(scriptPath, "/definitely/missing/iket-server")
	if err != nil {
		t.Fatalf("collectUpdateStatus returned error: %v", err)
	}
	if report.InstallerPath != scriptPath {
		t.Fatalf("expected installer path %q, got %q", scriptPath, report.InstallerPath)
	}
	if report.RepoRoot != root {
		t.Fatalf("expected repo root %q, got %q", root, report.RepoRoot)
	}
	if report.CLIVersion == "" {
		t.Fatalf("expected CLI version to be populated")
	}
}

func TestCollectUpdatePlanIncludesTargetsAndMode(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "install.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		t.Fatalf("mkdir script dir: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	report, err := collectUpdatePlan(scriptPath, updateCommandOptions{
		FromSource: true,
		CLIOnly:    true,
	}, "/definitely/missing/iket-server")
	if err != nil {
		t.Fatalf("collectUpdatePlan returned error: %v", err)
	}
	if report.UpdateMode != "source-installer" {
		t.Fatalf("expected source installer mode, got %#v", report)
	}
	if !reflect.DeepEqual(report.Targets, []string{"iket"}) {
		t.Fatalf("expected CLI-only target set, got %#v", report.Targets)
	}
	if !strings.Contains(report.CommandLine, "--from-source") || !strings.Contains(report.CommandLine, "--cli-only") {
		t.Fatalf("expected plan command to include flags, got %q", report.CommandLine)
	}
}

func TestCollectUpdatePlanIncludesServerTargetByDefault(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "install.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0755); err != nil {
		t.Fatalf("mkdir script dir: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	report, err := collectUpdatePlan(scriptPath, updateCommandOptions{}, "/definitely/missing/iket-server")
	if err != nil {
		t.Fatalf("collectUpdatePlan returned error: %v", err)
	}
	if !reflect.DeepEqual(report.Targets, []string{"iket", "iket-server"}) {
		t.Fatalf("expected default target set, got %#v", report.Targets)
	}
	if report.InstallerMode != "prebuilt-release" {
		t.Fatalf("expected prebuilt installer mode, got %#v", report)
	}
}

func TestUpdatePlanReportJSONUsesStableFieldNames(t *testing.T) {
	report := updatePlanReport{
		Status: updateStatusReport{
			CLIPath:    "/tmp/iket",
			CLIVersion: "1.2.3",
		},
		CommandLine:   "/bin/bash /tmp/install.sh",
		UpdateMode:    "release-installer",
		InstallerMode: "prebuilt-release",
		Targets:       []string{"iket", "iket-server"},
	}

	bytes, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal returned error: %v", err)
	}
	encoded := string(bytes)
	for _, expected := range []string{
		`"status"`,
		`"cli_path"`,
		`"cli_version"`,
		`"command"`,
		`"update_mode"`,
		`"installer_mode"`,
		`"targets"`,
	} {
		if !strings.Contains(encoded, expected) {
			t.Fatalf("expected JSON to contain %q, got %s", expected, encoded)
		}
	}
}
