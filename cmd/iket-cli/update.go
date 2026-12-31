package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bhangun/iket/pkg/app"
	"github.com/spf13/cobra"
)

type updateCommandOptions struct {
	ScriptPath   string
	FromSource   bool
	CLIOnly      bool
	PrintCommand bool
	CheckOnly    bool
	JSONOutput   bool
}

func initUpdateCmd(rootCmd *cobra.Command) {
	var options updateCommandOptions

	updateCmd := &cobra.Command{
		Use:   "update",
		Short: "Update the local Iket installation",
		Long: "Run the repo installer to update the local Iket binaries. By default this reuses scripts/install.sh " +
			"in release mode; use --from-source to rebuild from the current checkout instead.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUpdateCommand(options)
		},
	}

	updateCmd.Flags().StringVar(&options.ScriptPath, "script", "", "Optional explicit path to scripts/install.sh")
	updateCmd.Flags().BoolVar(&options.FromSource, "from-source", false, "Rebuild and install from the current source tree instead of downloading a release")
	updateCmd.Flags().BoolVar(&options.CLIOnly, "cli-only", false, "Only update the iket management binary")
	updateCmd.Flags().BoolVar(&options.PrintCommand, "print-command", false, "Print the resolved installer command and exit")
	updateCmd.Flags().BoolVar(&options.CheckOnly, "check-only", false, "Show the update plan and exit without running the installer")
	updateCmd.Flags().BoolVar(&options.JSONOutput, "json", false, "Print structured JSON for --check-only output")

	var statusScriptPath string
	var statusServerBinary string
	var statusJSON bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show local update-related version and installer status",
		RunE: func(cmd *cobra.Command, args []string) error {
			return printUpdateStatus(statusScriptPath, statusServerBinary, statusJSON)
		},
	}
	statusCmd.Flags().StringVar(&statusScriptPath, "script", "", "Optional explicit path to scripts/install.sh")
	statusCmd.Flags().StringVar(&statusServerBinary, "server-binary", "", "Optional explicit path to the iket-server binary")
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "Print the update status as JSON")

	var planOptions updateCommandOptions
	var planServerBinary string
	var planJSON bool
	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Show what iket update would do without running it",
		RunE: func(cmd *cobra.Command, args []string) error {
			return printUpdatePlan(planOptions, planServerBinary, planJSON)
		},
	}
	planCmd.Flags().StringVar(&planOptions.ScriptPath, "script", "", "Optional explicit path to scripts/install.sh")
	planCmd.Flags().BoolVar(&planOptions.FromSource, "from-source", false, "Rebuild and install from the current source tree instead of downloading a release")
	planCmd.Flags().BoolVar(&planOptions.CLIOnly, "cli-only", false, "Only update the iket management binary")
	planCmd.Flags().StringVar(&planServerBinary, "server-binary", "", "Optional explicit path to the iket-server binary")
	planCmd.Flags().BoolVar(&planJSON, "json", false, "Print the update plan as JSON")

	updateCmd.AddCommand(planCmd)
	updateCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(updateCmd)
}

func runUpdateCommand(options updateCommandOptions) error {
	scriptPath, err := resolveInstallerScript(options.ScriptPath)
	if err != nil {
		return err
	}

	args := buildUpdateCommandArgs(options)
	commandLine := formatShellCommand("/bin/bash", append([]string{scriptPath}, args...)...)
	if options.CheckOnly {
		return printResolvedUpdatePlan(scriptPath, options, "", options.JSONOutput)
	}
	if dryRun || options.PrintCommand {
		fmt.Println(commandLine)
		if options.PrintCommand || dryRun {
			return nil
		}
	}
	if options.JSONOutput {
		return executeJSONCommand("update", "/bin/bash", append([]string{scriptPath}, args...)...)
	}

	cmd := exec.Command("/bin/bash", append([]string{scriptPath}, args...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func buildUpdateCommandArgs(options updateCommandOptions) []string {
	args := make([]string, 0, 2)
	if options.FromSource {
		args = append(args, "--from-source")
	}
	if options.CLIOnly {
		args = append(args, "--cli-only")
	}
	return args
}

func resolveInstallerScript(explicitPath string) (string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		return filepath.Abs(expandHomePath(strings.TrimSpace(explicitPath)))
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return resolveInstallerScriptFrom(wd)
}

func resolveInstallerScriptFrom(startDir string) (string, error) {
	current, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(current, "scripts", "install.sh")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "", fmt.Errorf("scripts/install.sh not found from %s; run from the Iket repo or pass --script", startDir)
}

func formatShellCommand(command string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(command))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	if !strings.ContainsAny(value, " \t\n'\"\\$`(){}[]<>|&;*?!#~") {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

type updateStatusReport struct {
	CLIPath       string `json:"cli_path"`
	CLIVersion    string `json:"cli_version"`
	ServerPath    string `json:"server_path,omitempty"`
	ServerVersion string `json:"server_version,omitempty"`
	InstallerPath string `json:"installer_path,omitempty"`
	RepoRoot      string `json:"repo_root,omitempty"`
	RepoVersion   string `json:"repo_version,omitempty"`
}

type updatePlanReport struct {
	Status            updateStatusReport `json:"status"`
	CommandLine       string             `json:"command"`
	UpdateMode        string             `json:"update_mode"`
	InstallerMode     string             `json:"installer_mode"`
	Targets           []string           `json:"targets"`
	CLIMatchesRepo    *bool              `json:"cli_matches_repo,omitempty"`
	ServerMatchesRepo *bool              `json:"server_matches_repo,omitempty"`
}

func printUpdateStatus(scriptPath string, serverBinary string, jsonOutput bool) error {
	report, err := collectUpdateStatus(scriptPath, serverBinary)
	if err != nil {
		return err
	}
	if jsonOutput {
		return printJSON(report)
	}
	fmt.Println("Update status")
	fmt.Printf("  cli_path: %s\n", report.CLIPath)
	fmt.Printf("  cli_version: %s\n", report.CLIVersion)
	if strings.TrimSpace(report.ServerPath) != "" {
		fmt.Printf("  server_binary: %s\n", report.ServerPath)
	}
	if strings.TrimSpace(report.ServerVersion) != "" {
		fmt.Printf("  server_version: %s\n", report.ServerVersion)
	}
	if strings.TrimSpace(report.InstallerPath) != "" {
		fmt.Printf("  installer_script: %s\n", report.InstallerPath)
	}
	if strings.TrimSpace(report.RepoRoot) != "" {
		fmt.Printf("  repo_root: %s\n", report.RepoRoot)
	}
	if strings.TrimSpace(report.RepoVersion) != "" {
		fmt.Printf("  repo_version: %s\n", report.RepoVersion)
	}
	if strings.TrimSpace(report.RepoVersion) != "" {
		fmt.Printf("  cli_matches_repo: %t\n", report.CLIVersion == report.RepoVersion)
		if strings.TrimSpace(report.ServerVersion) != "" {
			fmt.Printf("  server_matches_repo: %t\n", report.ServerVersion == report.RepoVersion)
		}
	}
	return nil
}

func printUpdatePlan(options updateCommandOptions, serverBinary string, jsonOutput bool) error {
	scriptPath, err := resolveInstallerScript(options.ScriptPath)
	if err != nil {
		return err
	}
	return printResolvedUpdatePlan(scriptPath, options, serverBinary, jsonOutput)
}

func printResolvedUpdatePlan(scriptPath string, options updateCommandOptions, serverBinary string, jsonOutput bool) error {
	report, err := collectUpdatePlan(scriptPath, options, serverBinary)
	if err != nil {
		return err
	}
	if jsonOutput {
		return printJSON(report)
	}
	fmt.Println("Update plan")
	fmt.Printf("  mode: %s\n", report.UpdateMode)
	fmt.Printf("  installer_mode: %s\n", report.InstallerMode)
	fmt.Printf("  cli_path: %s\n", report.Status.CLIPath)
	fmt.Printf("  cli_version: %s\n", report.Status.CLIVersion)
	if strings.TrimSpace(report.Status.ServerPath) != "" {
		fmt.Printf("  server_binary: %s\n", report.Status.ServerPath)
	}
	if strings.TrimSpace(report.Status.ServerVersion) != "" {
		fmt.Printf("  server_version: %s\n", report.Status.ServerVersion)
	}
	if strings.TrimSpace(report.Status.InstallerPath) != "" {
		fmt.Printf("  installer_script: %s\n", report.Status.InstallerPath)
	}
	if strings.TrimSpace(report.Status.RepoVersion) != "" {
		fmt.Printf("  repo_version: %s\n", report.Status.RepoVersion)
	}
	if report.CLIMatchesRepo != nil {
		fmt.Printf("  cli_matches_repo: %t\n", *report.CLIMatchesRepo)
	}
	if report.ServerMatchesRepo != nil {
		fmt.Printf("  server_matches_repo: %t\n", *report.ServerMatchesRepo)
	}
	fmt.Printf("  targets: %s\n", strings.Join(report.Targets, ", "))
	fmt.Printf("  command: %s\n", report.CommandLine)
	return nil
}

func collectUpdateStatus(scriptPath string, serverBinary string) (updateStatusReport, error) {
	report := updateStatusReport{
		CLIVersion: app.Version,
	}
	executablePath, err := os.Executable()
	if err != nil {
		return report, err
	}
	report.CLIPath = executablePath

	if resolvedScript, err := resolveInstallerScript(scriptPath); err == nil {
		report.InstallerPath = resolvedScript
		report.RepoRoot = filepath.Dir(filepath.Dir(resolvedScript))
		report.RepoVersion = describeRepoVersion(report.RepoRoot)
	}

	if resolvedServer, err := resolveServerBinary(serverBinary); err == nil {
		report.ServerPath = resolvedServer
		report.ServerVersion = readBinaryVersion(resolvedServer, "--version")
	}

	return report, nil
}

func collectUpdatePlan(scriptPath string, options updateCommandOptions, serverBinary string) (updatePlanReport, error) {
	status, err := collectUpdateStatus(scriptPath, serverBinary)
	if err != nil {
		return updatePlanReport{}, err
	}
	args := buildUpdateCommandArgs(options)
	report := updatePlanReport{
		Status:        status,
		CommandLine:   formatShellCommand("/bin/bash", append([]string{scriptPath}, args...)...),
		Targets:       []string{"iket"},
		UpdateMode:    "release-installer",
		InstallerMode: "prebuilt-release",
	}
	if options.FromSource {
		report.UpdateMode = "source-installer"
		report.InstallerMode = "build-from-source"
	}
	if !options.CLIOnly {
		report.Targets = append(report.Targets, "iket-server")
	}
	if strings.TrimSpace(status.RepoVersion) != "" {
		matches := status.CLIVersion == status.RepoVersion
		report.CLIMatchesRepo = &matches
		if strings.TrimSpace(status.ServerVersion) != "" {
			serverMatches := status.ServerVersion == status.RepoVersion
			report.ServerMatchesRepo = &serverMatches
		}
	}
	return report, nil
}

func describeRepoVersion(repoRoot string) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	cmd := exec.Command("git", "-C", repoRoot, "describe", "--tags", "--always", "--dirty")
	output, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

var versionLinePattern = regexp.MustCompile(`(?m)^Version:\s*([^\s]+)\s*$`)

func readBinaryVersion(binaryPath string, versionArg string) string {
	cmd := exec.Command(binaryPath, versionArg)
	output, err := cmd.CombinedOutput()
	if err != nil && len(output) == 0 {
		return ""
	}
	return parseVersionOutput(string(output))
}

func parseVersionOutput(output string) string {
	matches := versionLinePattern.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}
