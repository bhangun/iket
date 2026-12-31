package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

func newServerDoctorCommand() *cobra.Command {
	var (
		doctorMode       string
		doctorDir        string
		doctorSystemd    string
		doctorContext    string
		doctorURL        string
		doctorSkipDocker bool
	)

	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Inspect deployment scaffold and runtime state",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(doctorDir) == "" {
				doctorDir = "."
			}
			rootDir, err := filepath.Abs(doctorDir)
			if err != nil {
				return err
			}
			selectedMode, err := normalizeServerMode(doctorMode)
			if err != nil {
				return err
			}
			selectedSystemdName := normalizeSystemdName(doctorSystemd, selectedMode)
			layout := newServerScaffoldLayout(rootDir, selectedSystemdName)
			switch selectedMode {
			case "docker":
				return runDockerDoctor(layout, doctorContext, doctorURL, doctorSkipDocker)
			case "host":
				return runHostDoctor(layout, doctorContext, doctorURL)
			default:
				return fmt.Errorf("unsupported server mode: %s", selectedMode)
			}
		},
	}

	doctorCmd.Flags().StringVar(&doctorMode, "mode", "docker", "Deployment mode: docker or host")
	doctorCmd.Flags().StringVar(&doctorDir, "output", ".", "Directory containing the deployment scaffold")
	doctorCmd.Flags().StringVar(&doctorSystemd, "systemd-name", "", "Expected filename for the generated systemd unit")
	doctorCmd.Flags().StringVar(&doctorContext, "context", "", "Optional CLI context name to verify against the running gateway")
	doctorCmd.Flags().StringVar(&doctorURL, "url", "", "Optional target admin URL to verify against the generated server certificate SANs")
	doctorCmd.Flags().BoolVar(&doctorSkipDocker, "skip-docker", false, "Skip docker/docker compose runtime checks")

	return doctorCmd
}
