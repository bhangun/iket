package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func prepareCLICommand(cmd *cobra.Command, args []string) error {
	if shouldSkipCLIInitialization(cmd) {
		return nil
	}

	var err error
	cliConfig, err = loadCLIConfig()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	ctx := cliConfig.GetCurrentContext()
	if err := confirmStrictModeCommand(cmd, args, ctx); err != nil {
		return err
	}

	apiClient, err = NewAPIClient(
		ctx.ServerURL,
		ctx.SkipVerify,
		ctx.CAFile,
		ctx.CertFile,
		ctx.KeyFile,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize API client: %w", err)
	}

	return nil
}

func shouldSkipCLIInitialization(cmd *cobra.Command) bool {
	topLevel := topLevelCommandName(cmd)
	switch topLevel {
	case "cert", "setup", "context", "enroll", "server", "docker", "simulate", "test", "gen":
		return true
	default:
		return false
	}
}

func confirmStrictModeCommand(cmd *cobra.Command, args []string, ctx Context) error {
	if !ctx.Strict || force {
		return nil
	}

	cmdPath := cmd.CommandPath()
	if !isDangerousCommandPath(cmdPath, args) {
		return nil
	}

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

	return nil
}
