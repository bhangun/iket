package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

func initServerCmd(rootCmd *cobra.Command) {
	var (
		mode           string
		outputDir      string
		imageName      string
		adminPassword  string
		httpPort       string
		httpsPort      string
		enrollmentPort string
		timezone       string
		withEnv        bool
		withSystemd    bool
		systemdName    string
		forceOverwrite bool
		currentUID     string
		currentGID     string
	)

	serverCmd := &cobra.Command{
		Use:     "server",
		Aliases: []string{"docker"},
		Short:   "Server deployment helpers",
	}

	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a deployment scaffold",
		Long:  "Create a deployment scaffold for Iket in docker or host mode, including config, cert directories, and optional runtime helpers.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return generateServerScaffold(
				outputDir,
				mode,
				systemdName,
				serverScaffoldOptions{
					imageName:      imageName,
					adminPassword:  adminPassword,
				httpPort:       httpPort,
				httpsPort:      httpsPort,
				enrollmentPort: enrollmentPort,
				timezone:       timezone,
				currentUID:     currentUID,
				currentGID:     currentGID,
				withEnv:        withEnv,
				withSystemd:    withSystemd,
				},
				cmd.Flags().Changed("admin-password"),
				forceOverwrite,
			)
		},
	}

	doctorCmd := newServerDoctorCommand()

	initCmd.Flags().StringVar(&mode, "mode", "docker", "Deployment mode: docker or host")
	initCmd.Flags().StringVar(&outputDir, "output", ".", "Directory to write scaffold files")
	initCmd.Flags().StringVar(&imageName, "image", "bhangun/iket:latest", "Prebuilt Iket image to deploy")
	initCmd.Flags().StringVar(&adminPassword, "admin-password", "", "Initial admin basic-auth password (prefer IKET_ADMIN_PASSWORD)")
	initCmd.Flags().StringVar(&httpPort, "http-port", "7100", "Published plain HTTP port")
	initCmd.Flags().StringVar(&httpsPort, "https-port", "8443", "Published mTLS admin port")
	initCmd.Flags().StringVar(&enrollmentPort, "enrollment-port", "9443", "Published enrollment TLS port")
	initCmd.Flags().StringVar(&timezone, "tz", "UTC", "Container timezone")
	initCmd.Flags().StringVar(&currentUID, "uid", fmt.Sprintf("%d", os.Getuid()), "Host UID to run the container as in docker mode")
	initCmd.Flags().StringVar(&currentGID, "gid", fmt.Sprintf("%d", os.Getgid()), "Host GID to run the container as in docker mode")
	initCmd.Flags().BoolVar(&withEnv, "with-env", true, "Generate a .env file for overrides and runtime hints")
	initCmd.Flags().BoolVar(&withSystemd, "with-systemd", false, "Generate a systemd unit for this deployment")
	initCmd.Flags().StringVar(&systemdName, "systemd-name", "", "Filename for the generated systemd unit")
	initCmd.Flags().BoolVar(&forceOverwrite, "force", false, "Overwrite existing scaffold files")

	initServerRunCmd(serverCmd)
	serverCmd.AddCommand(initCmd, doctorCmd)
	rootCmd.AddCommand(serverCmd)
}

func normalizeServerMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "docker":
		return "docker", nil
	case "host":
		return "host", nil
	default:
		return "", fmt.Errorf("unsupported mode %q; expected docker or host", mode)
	}
}

func normalizeSystemdName(systemdName string, mode string) string {
	if strings.TrimSpace(systemdName) != "" {
		return systemdName
	}
	if mode == "host" {
		return "iket.service"
	}
	return "iket-docker.service"
}
