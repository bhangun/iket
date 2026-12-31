package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

const generatedDockerComposeTemplate = `version: "3.8"

services:
  postgres:
    image: ${IKET_POSTGRES_IMAGE:-postgres:16-bookworm}
    container_name: %s
    restart: unless-stopped
    environment:
      - POSTGRES_DB=${IKET_DB_NAME:-iket}
      - POSTGRES_USER=${IKET_DB_USER:-iket}
      - POSTGRES_PASSWORD=${IKET_DB_PASSWORD:?Set IKET_DB_PASSWORD in .env or the environment}
    volumes:
      - %s:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${IKET_DB_USER:-iket} -d ${IKET_DB_NAME:-iket}"]
      interval: 10s
      timeout: 5s
      retries: 10

  iket:
    image: ${IKET_IMAGE:-%s}
    container_name: %s
    restart: unless-stopped
    user: "${IKET_UID:-1000}:${IKET_GID:-1000}"
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "${IKET_HTTP_PORT:-%s}:8080"
      - "${IKET_HTTPS_PORT:-%s}:8443"
      - "${IKET_ENROLLMENT_PORT:-%s}:9443"
    environment:
      - TZ=${TZ:-%s}
      - IKET_CERTS_DIR=/app/certs
      - IKET_POSTGRES_URL=postgres://${IKET_DB_USER:-iket}:${IKET_DB_PASSWORD:?Set IKET_DB_PASSWORD in .env or the environment}@postgres:5432/${IKET_DB_NAME:-iket}?sslmode=disable
    command: ["--config", "/app/config/config.yaml", "--services", "/app/config/service.yaml"]
    volumes:
      - ./config:/app/config:ro
      - ./certs:/app/certs:rw
      - ./logs:/app/logs:rw

volumes:
  %s:
`

type dockerWizardAnswers struct {
	OutputDir           string
	DeploymentName      string
	ImageName           string
	AdminPassword       string
	HTTPPort            string
	HTTPSPort           string
	EnrollmentPort      string
	Timezone            string
	UID                 string
	GID                 string
	WithEnv             bool
	WithSystemd         bool
	Overwrite           bool
	SystemdName         string
	ServerNames         []string
	ServerIPs           []string
	EnableBasicAuth     bool
	GovernancePreset    string
	ServiceName         string
	ServiceHost         string
	ServiceBasePath     string
	RoutePath           string
	RouteMethods        []string
	AuthMode            string
	APIKeyHeaderName    string
	APIKeyClientID      string
	APIKeyClientName    string
	APIKeyClientKey     string
	APIKeyClientGroup   string
	APIKeyScopes        []string
	JWTAlgorithm        string
	JWTSecret           string
	JWTPublicKeyFile    string
	OAuth2IntrospectURL string
	OAuth2ClientID      string
	OAuth2ClientSecret  string
	EnableCORS          bool
	CORSOrigins         []string
	EnableRateLimit     bool
	RateLimitRPS        float64
	RateLimitBurst      int
	Services            []generatedServiceAnswers
	OutputMode          string
}

type generatedServiceAnswers struct {
	Name      string
	Host      string
	BasePath  string
	Group     string
	Scopes    []string
	Routes    []generatedRouteAnswers
	AuthMode  string
	AuthLabel string
}

type generatedRouteAnswers struct {
	Path                     string
	Methods                  []string
	Protocol                 string
	RequireAuth              bool
	AuthPlugin               string
	Scopes                   []string
	Timeout                  string
	StripPath                bool
	EnableCORS               bool
	CORSOrigins              []string
	EnableRateLimit          bool
	RateLimitRPS             float64
	RateLimitBurst           int
	EnableConcurrencyLimit   bool
	ConcurrencyMaxInFlight   int
	ConcurrencyQueueTimeout  string
	ConcurrencyMaxQueueDepth int
}

type generatedScaffoldBundle struct {
	RootDir string
	Files   map[string]string
}

type dockerWizardWarning struct {
	Category string
	Message  string
}

type genWizardOptions struct {
	PresetPath          string
	SavePresetPath      string
	AutoApprove         bool
	PresetOverrides     []string
	EnvPrefix           string
	FailOnWarnings      []string
	WarningReport       string
	WarningReportFormat string
	PrintWarningSummary string
}

var supportedDockerWarningCategories = []string{"security", "deployment", "local-dev"}

func initGenCmd(rootCmd *cobra.Command) {
	var (
		dockerMode bool
		hostMode   bool
		options    genWizardOptions
	)

	genCmd := &cobra.Command{
		Use:   "gen",
		Short: "Generate starter deployment scaffolds with a wizard",
		Long:  buildGenCommandLongHelp(),
		RunE: func(cmd *cobra.Command, args []string) error {
			if hostMode {
				return fmt.Errorf("host mode is not implemented yet; use --docker for the Docker wizard")
			}
			if !dockerMode {
				return fmt.Errorf("choose a generator target, for example: iket gen --docker")
			}
			return runDockerGenerationWizard(options)
		},
	}

	genCmd.Flags().BoolVar(&dockerMode, "docker", false, "Generate a Docker deployment scaffold with an interactive wizard")
	genCmd.Flags().BoolVar(&hostMode, "host", false, "Reserved for future host-mode generation")
	genCmd.Flags().StringVar(&options.PresetPath, "preset", "", "Load advanced Docker wizard defaults from a YAML preset file")
	genCmd.Flags().StringVar(&options.SavePresetPath, "save-preset", "", "Save the final advanced Docker wizard answers to a YAML preset file")
	genCmd.Flags().BoolVarP(&options.AutoApprove, "yes", "y", false, "Run non-interactively with a preset-backed advanced configuration")
	genCmd.Flags().StringArrayVar(&options.PresetOverrides, "set", nil, "Override common generator fields inline with key=value, for example --set deployment-name=team-a --set http-port=8080")
	genCmd.Flags().StringVar(&options.EnvPrefix, "from-env", "", "Load generator overrides from environment variables with the given prefix, for example --from-env IKET_GEN_")
	genCmd.Flags().StringArrayVar(&options.FailOnWarnings, "fail-on-warning", nil, "Fail generation when matching warnings are present. Use all or categories: security, deployment, local-dev")
	genCmd.Flags().StringVar(&options.WarningReport, "warning-report", "", "Write a warnings review report to a file before generation continues")
	genCmd.Flags().StringVar(&options.WarningReportFormat, "warning-report-format", "markdown", "Warning report format: markdown or json")
	genCmd.Flags().StringVar(&options.PrintWarningSummary, "print-warning-summary", "", "Print warning data to stdout in markdown or json before generation continues")
	initGenPresetCmd(genCmd)
	rootCmd.AddCommand(genCmd)
}

func initGenPresetCmd(genCmd *cobra.Command) {
	var (
		dockerTemplate bool
		outputPath     string
		stdoutMode     bool
		inspectPath    string
		authMode       string
		emptyServices  bool
		overrides      []string
		envPrefix      string
	)

	presetCmd := &cobra.Command{
		Use:   "preset",
		Short: "Create or inspect generator preset files",
		Long:  buildGenPresetCommandLongHelp(),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(inspectPath) != "" {
				return inspectDockerWizardPreset(inspectPath)
			}
			if !dockerTemplate {
				return fmt.Errorf("choose a preset action, for example: iket gen preset --docker")
			}
			return writeDockerWizardPresetTemplate(outputPath, stdoutMode, authMode, !emptyServices, overrides, envPrefix)
		},
	}

	presetCmd.Flags().BoolVar(&dockerTemplate, "docker", false, "Create a Docker generator preset template")
	presetCmd.Flags().StringVar(&outputPath, "output", "", "Write the preset template to a file")
	presetCmd.Flags().BoolVar(&stdoutMode, "stdout", false, "Print the preset template to stdout")
	presetCmd.Flags().StringVar(&inspectPath, "inspect", "", "Inspect an existing Docker generator preset file")
	presetCmd.Flags().StringVar(&authMode, "auth-mode", "", "Shape the Docker preset template for a specific auth mode: public, apikey, jwt, oauth2")
	presetCmd.Flags().BoolVar(&emptyServices, "empty-services", false, "Generate a cleaner preset without the starter example service and route")
	presetCmd.Flags().StringArrayVar(&overrides, "set", nil, "Override common preset fields inline with key=value, for example --set deployment-name=team-a --set http-port=8080")
	presetCmd.Flags().StringVar(&envPrefix, "from-env", "", "Load preset overrides from environment variables with the given prefix, for example --from-env IKET_PRESET_")
	genCmd.AddCommand(presetCmd)
}

func generateBasicDockerScaffold(outputDir string, outputMode string) error {
	rootDir, err := filepath.Abs(strings.TrimSpace(outputDir))
	if err != nil {
		return err
	}
	layout := newServerScaffoldLayout(rootDir, normalizeSystemdName("", "docker"))
	adminPassword, err := resolveScaffoldAdminPassword("", false)
	if err != nil {
		return err
	}
	databasePassword, err := generateScaffoldSecret()
	if err != nil {
		return fmt.Errorf("generate database password: %w", err)
	}
	bundle, err := buildBasicDockerBundle(layout, adminPassword, databasePassword)
	if err != nil {
		return err
	}
	return emitScaffoldBundle(layout, bundle, normalizeOutputMode(outputMode), false)
}

func writeAdvancedDockerScaffold(answers dockerWizardAnswers) error {
	rootDir, err := filepath.Abs(strings.TrimSpace(answers.OutputDir))
	if err != nil {
		return err
	}
	layout := newServerScaffoldLayout(rootDir, normalizeSystemdName(answers.SystemdName, "docker"))
	bundle, err := buildAdvancedDockerBundle(layout, answers)
	if err != nil {
		return err
	}
	return emitScaffoldBundle(layout, bundle, normalizeOutputMode(answers.OutputMode), answers.Overwrite)
}

func renderGeneratedDockerCompose(answers dockerWizardAnswers) string {
	deploymentName := normalizeDeploymentName(answers.DeploymentName)
	postgresName := deploymentName + "-postgres"
	volumeName := deploymentName + "-postgres-data"
	return fmt.Sprintf(
		generatedDockerComposeTemplate,
		postgresName,
		volumeName,
		answers.ImageName,
		deploymentName,
		answers.HTTPPort,
		answers.HTTPSPort,
		answers.EnrollmentPort,
		answers.Timezone,
		volumeName,
	)
}



func normalizeDeploymentName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "iket"
	}
	replacer := strings.NewReplacer(" ", "-", "_", "-", "/", "-", "\\", "-", ".", "-")
	value = replacer.Replace(value)
	value = strings.Trim(value, "-")
	if value == "" {
		return "iket"
	}
	return value
}
