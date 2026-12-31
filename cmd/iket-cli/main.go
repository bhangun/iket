package main

import (
	"fmt"
	"os"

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
	Use:   "iket",
	Short: "Iket Gateway management CLI",
	PersistentPreRunE: prepareCLICommand,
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
		fmt.Println(err)
		os.Exit(1)
	}
}
