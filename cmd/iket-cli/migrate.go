package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
)

func initMigrateCmd(rootCmd *cobra.Command) {
	var options runCommandOptions
	var printCommand bool
	var checkOnly bool

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Apply local scaffold and storage migrations without starting the gateway",
		Long: "Run iket-server in migrate-only mode so storage schema migrations and scaffold refresh logic happen " +
			"without starting the HTTP listeners.",
		RunE: func(cmd *cobra.Command, args []string) error {
			options.MigrateOnly = true
			if checkOnly {
				return printMigratePlan(options, options.JSONOutput)
			}
			if printCommand {
				return printMigrateCommand(options)
			}
			return runMigrateCommand(options)
		},
	}

	migrateCmd.Flags().StringVar(&options.ConfigPath, "config", "config/config.yaml", "Path to config.yaml")
	migrateCmd.Flags().StringVar(&options.ServicesPath, "services", "config/service.yaml", "Path to service-based config (service.yaml)")
	migrateCmd.Flags().StringVar(&options.StorageMode, "storage", "", "Configuration storage backend override: postgres, sqlite, or file")
	migrateCmd.Flags().StringVar(&options.SQLitePath, "sqlite-path", "", "SQLite database path override")
	migrateCmd.Flags().StringVar(&options.PostgresURL, "postgres-url", "", "PostgreSQL connection URL override")
	migrateCmd.Flags().BoolVar(&options.UseDatabase, "database", false, "Use PostgreSQL for configuration storage instead of file-based config")
	migrateCmd.Flags().StringVar(&options.DatabaseUser, "username", "", "Database username used when --database is enabled")
	migrateCmd.Flags().StringVar(&options.DatabasePass, "password", "", "Database password used when --database is enabled")
	migrateCmd.Flags().StringVar(&options.DatabaseName, "database-name", "", "Database name used when --database is enabled")
	migrateCmd.Flags().StringVar(&options.DatabaseHost, "database-host", "", "Database host used when --database is enabled")
	migrateCmd.Flags().StringVar(&options.DatabasePort, "database-port", "", "Database port used when --database is enabled")
	migrateCmd.Flags().BoolVar(&options.PrintConfig, "print-config", false, "Print the loaded server configuration after migration and exit")
	migrateCmd.Flags().StringVar(&options.ServerBinary, "server-binary", "", "Optional explicit path to the iket-server binary")
	migrateCmd.Flags().BoolVar(&printCommand, "print-command", false, "Print the resolved iket-server migration command and exit")
	migrateCmd.Flags().BoolVar(&checkOnly, "check-only", false, "Show the resolved migration plan and exit without running migrate-only")
	migrateCmd.Flags().BoolVar(&options.JSONOutput, "json", false, "Print structured JSON for --check-only output")

	var statusOptions runCommandOptions
	var printStatusCommand bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect the resolved storage backend and schema migration status",
		RunE: func(cmd *cobra.Command, args []string) error {
			statusOptions.MigrationStatus = true
			if printStatusCommand {
				return printMigrateCommand(statusOptions)
			}
			return runMigrateCommand(statusOptions)
		},
	}

	statusCmd.Flags().StringVar(&statusOptions.ConfigPath, "config", "config/config.yaml", "Path to config.yaml")
	statusCmd.Flags().StringVar(&statusOptions.ServicesPath, "services", "config/service.yaml", "Path to service-based config (service.yaml)")
	statusCmd.Flags().StringVar(&statusOptions.StorageMode, "storage", "", "Configuration storage backend override: postgres, sqlite, or file")
	statusCmd.Flags().StringVar(&statusOptions.SQLitePath, "sqlite-path", "", "SQLite database path override")
	statusCmd.Flags().StringVar(&statusOptions.PostgresURL, "postgres-url", "", "PostgreSQL connection URL override")
	statusCmd.Flags().BoolVar(&statusOptions.UseDatabase, "database", false, "Use PostgreSQL for configuration storage instead of file-based config")
	statusCmd.Flags().StringVar(&statusOptions.DatabaseUser, "username", "", "Database username used when --database is enabled")
	statusCmd.Flags().StringVar(&statusOptions.DatabasePass, "password", "", "Database password used when --database is enabled")
	statusCmd.Flags().StringVar(&statusOptions.DatabaseName, "database-name", "", "Database name used when --database is enabled")
	statusCmd.Flags().StringVar(&statusOptions.DatabaseHost, "database-host", "", "Database host used when --database is enabled")
	statusCmd.Flags().StringVar(&statusOptions.DatabasePort, "database-port", "", "Database port used when --database is enabled")
	statusCmd.Flags().StringVar(&statusOptions.ServerBinary, "server-binary", "", "Optional explicit path to the iket-server binary")
	statusCmd.Flags().BoolVar(&statusOptions.JSONOutput, "json", false, "Print the migration status as JSON")
	statusCmd.Flags().BoolVar(&printStatusCommand, "print-command", false, "Print the resolved iket-server migration status command and exit")

	var planOptions runCommandOptions
	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Show what iket migrate would do without running migrate-only",
		RunE: func(cmd *cobra.Command, args []string) error {
			planOptions.MigrateOnly = true
			return printMigratePlan(planOptions, planOptions.JSONOutput)
		},
	}

	planCmd.Flags().StringVar(&planOptions.ConfigPath, "config", "config/config.yaml", "Path to config.yaml")
	planCmd.Flags().StringVar(&planOptions.ServicesPath, "services", "config/service.yaml", "Path to service-based config (service.yaml)")
	planCmd.Flags().StringVar(&planOptions.StorageMode, "storage", "", "Configuration storage backend override: postgres, sqlite, or file")
	planCmd.Flags().StringVar(&planOptions.SQLitePath, "sqlite-path", "", "SQLite database path override")
	planCmd.Flags().StringVar(&planOptions.PostgresURL, "postgres-url", "", "PostgreSQL connection URL override")
	planCmd.Flags().BoolVar(&planOptions.UseDatabase, "database", false, "Use PostgreSQL for configuration storage instead of file-based config")
	planCmd.Flags().StringVar(&planOptions.DatabaseUser, "username", "", "Database username used when --database is enabled")
	planCmd.Flags().StringVar(&planOptions.DatabasePass, "password", "", "Database password used when --database is enabled")
	planCmd.Flags().StringVar(&planOptions.DatabaseName, "database-name", "", "Database name used when --database is enabled")
	planCmd.Flags().StringVar(&planOptions.DatabaseHost, "database-host", "", "Database host used when --database is enabled")
	planCmd.Flags().StringVar(&planOptions.DatabasePort, "database-port", "", "Database port used when --database is enabled")
	planCmd.Flags().BoolVar(&planOptions.PrintConfig, "print-config", false, "Print the loaded server configuration after migration and exit")
	planCmd.Flags().StringVar(&planOptions.ServerBinary, "server-binary", "", "Optional explicit path to the iket-server binary")
	planCmd.Flags().BoolVar(&planOptions.JSONOutput, "json", false, "Print the migration plan as JSON")

	migrateCmd.AddCommand(planCmd)
	migrateCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(migrateCmd)
}

func runMigrateCommand(options runCommandOptions) error {
	serverBinary, err := resolveServerBinary(options.ServerBinary)
	if err != nil {
		return err
	}
	args := buildServerRunArgs(options)
	if dryRun {
		fmt.Println(formatShellCommand(serverBinary, args...))
		return nil
	}
	if options.JSONOutput {
		return executeJSONCommand("migrate", serverBinary, args...)
	}
	cmd := exec.Command(serverBinary, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func printMigrateCommand(options runCommandOptions) error {
	serverBinary, err := resolveServerBinary(options.ServerBinary)
	if err != nil {
		return err
	}
	args := buildServerRunArgs(options)
	fmt.Println(formatShellCommand(serverBinary, args...))
	return nil
}

type migratePlanReport struct {
	ServerBinary   string   `json:"server_binary"`
	CommandLine    string   `json:"command"`
	ConfigPath     string   `json:"config_path"`
	ServicesPath   string   `json:"services_path"`
	ResolutionMode string   `json:"resolution_mode"`
	Targets        []string `json:"targets"`
	PrintConfig    bool     `json:"print_config"`
}

func printMigratePlan(options runCommandOptions, jsonOutput bool) error {
	report, err := collectMigratePlan(options)
	if err != nil {
		return err
	}
	if jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	fmt.Println("Migration plan")
	fmt.Printf("  server_binary: %s\n", report.ServerBinary)
	fmt.Printf("  config_path: %s\n", report.ConfigPath)
	fmt.Printf("  services_path: %s\n", report.ServicesPath)
	fmt.Printf("  resolution_mode: %s\n", report.ResolutionMode)
	fmt.Printf("  print_config: %t\n", report.PrintConfig)
	fmt.Printf("  targets: %s\n", strings.Join(report.Targets, ", "))
	fmt.Printf("  command: %s\n", report.CommandLine)
	return nil
}

func collectMigratePlan(options runCommandOptions) (migratePlanReport, error) {
	serverBinary, err := resolveServerBinary(options.ServerBinary)
	if err != nil {
		return migratePlanReport{}, err
	}
	args := buildServerRunArgs(options)
	configPath := strings.TrimSpace(options.ConfigPath)
	if configPath == "" {
		configPath = "config/config.yaml"
	}
	servicesPath := strings.TrimSpace(options.ServicesPath)
	if servicesPath == "" {
		servicesPath = "config/service.yaml"
	}
	return migratePlanReport{
		ServerBinary:   serverBinary,
		CommandLine:    formatShellCommand(serverBinary, args...),
		ConfigPath:     configPath,
		ServicesPath:   servicesPath,
		ResolutionMode: inferMigrationResolutionMode(options),
		Targets:        []string{"scaffold", "storage"},
		PrintConfig:    options.PrintConfig,
	}, nil
}

func inferMigrationResolutionMode(options runCommandOptions) string {
	switch {
	case strings.TrimSpace(options.StorageMode) != "" || strings.TrimSpace(options.SQLitePath) != "" || strings.TrimSpace(options.PostgresURL) != "":
		return "explicit-storage-override"
	case options.UseDatabase ||
		strings.TrimSpace(options.DatabaseUser) != "" ||
		strings.TrimSpace(options.DatabasePass) != "" ||
		strings.TrimSpace(options.DatabaseName) != "" ||
		strings.TrimSpace(options.DatabaseHost) != "" ||
		strings.TrimSpace(options.DatabasePort) != "":
		return "explicit-database-flags"
	default:
		return "config-defaults"
	}
}
