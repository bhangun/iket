package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/bhangun/iket/pkg/app"
	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	openapiplugin "github.com/bhangun/iket/plugins/openapi"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type openAPIGenerateOptions struct {
	Spec         string
	ConfigPath   string
	ServicesPath string
	OutputPath   string
	Format       string
	Title        string
	Version      string
	Description  string
	ServerURL    string
	EnabledOnly  bool
	Validate     bool
	Lint         bool
}

func defaultOpenAPIGenerateOptions() openAPIGenerateOptions {
	return openAPIGenerateOptions{
		Spec:         "openapi",
		ConfigPath:   "config/config.yaml",
		ServicesPath: "config/service.yaml",
		OutputPath:   "-",
		Format:       "yaml",
		Title:        "Iket Generated API",
		Version:      app.Version,
		Description:  "Generated from active Iket service routes.",
		ServerURL:    "/",
		EnabledOnly:  true,
		Validate:     false,
		Lint:         false,
	}
}

func initOpenAPICmd(rootCmd *cobra.Command) {
	openAPICmd := &cobra.Command{
		Use:   "openapi",
		Short: "Generate OpenAPI documents from Iket configuration",
	}

	openAPICmd.AddCommand(
		newOpenAPIGenerateCommand("generate", "Generate an OpenAPI document from config.yaml and service.yaml", false),
		newOpenAPILintCommand(),
		newOpenAPICoverageCommand(),
		newOpenAPIRouteCheckCommand(),
	)
	rootCmd.AddCommand(openAPICmd)
}

func initGenAPICmd(genCmd *cobra.Command) {
	genCmd.AddCommand(newOpenAPIGenerateCommand("api", "Generate API specification artifacts from Iket configuration", true))
}

func newOpenAPIGenerateCommand(use string, short string, includeSpecFlag bool) *cobra.Command {
	options := defaultOpenAPIGenerateOptions()
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Long:  buildOpenAPIGenerateLongHelp(includeSpecFlag),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpenAPIGenerate(options)
		},
	}
	if includeSpecFlag {
		cmd.Flags().StringVar(&options.Spec, "spec", options.Spec, "API specification type to generate: openapi")
	}
	cmd.Flags().StringVar(&options.ConfigPath, "config", options.ConfigPath, "Path to gateway config.yaml")
	cmd.Flags().StringVar(&options.ServicesPath, "services", options.ServicesPath, "Path to service.yaml")
	cmd.Flags().StringVarP(&options.OutputPath, "output", "o", options.OutputPath, "Output path, or - for stdout")
	cmd.Flags().StringVar(&options.Format, "format", options.Format, "Output format: yaml or json")
	cmd.Flags().StringVar(&options.Title, "title", options.Title, "OpenAPI info.title")
	cmd.Flags().StringVar(&options.Version, "version", options.Version, "OpenAPI info.version")
	cmd.Flags().StringVar(&options.Description, "description", options.Description, "OpenAPI info.description")
	cmd.Flags().StringVar(&options.ServerURL, "server-url", options.ServerURL, "OpenAPI server URL")
	cmd.Flags().BoolVar(&options.EnabledOnly, "enabled-only", options.EnabledOnly, "Include only enabled routes")
	cmd.Flags().BoolVar(&options.Validate, "validate-config", options.Validate, "Run full gateway config validation before generating")
	cmd.Flags().BoolVar(&options.Lint, "lint", options.Lint, "Lint the generated OpenAPI document before writing it")
	return cmd
}

func buildOpenAPIGenerateLongHelp(includeSpecFlag bool) string {
	example := "iket openapi generate"
	if includeSpecFlag {
		example = "iket gen api --spec openapi"
	}
	return "Generate an OpenAPI document from the active routes declared in config.yaml and service.yaml.\n\n" +
		"The generated document describes Iket data-plane routes, not the Iket management API.\n\n" +
		"By default the CLI reads route files without running full gateway validation; add --validate-config for CI gates that should fail on any invalid runtime configuration.\n\n" +
		"Examples:\n" +
		"  " + example + " --config ./config/config.yaml --services ./config/service.yaml --output ./openapi.yaml\n" +
		"  " + example + " --format json --version v1 --server-url https://api.example.com --output ./openapi.json"
}

func runOpenAPIGenerate(options openAPIGenerateOptions) error {
	spec := strings.ToLower(strings.TrimSpace(options.Spec))
	if spec == "" {
		spec = "openapi"
	}
	if spec != "openapi" {
		return fmt.Errorf("unsupported API spec %q; use openapi", options.Spec)
	}

	format := strings.ToLower(strings.TrimSpace(options.Format))
	if format == "" {
		format = "yaml"
	}
	if format != "yaml" && format != "json" {
		return fmt.Errorf("unsupported OpenAPI format %q; use yaml or json", options.Format)
	}

	logger := logging.NewLogger(false)
	defer logger.Sync()

	cfg, err := loadOpenAPIGenerateConfig(options, logger)
	if err != nil {
		return fmt.Errorf("load config for OpenAPI generation: %w", err)
	}

	data, err := openapiplugin.GenerateOpenAPISpec(cfg, openapiplugin.GeneratorOptions{
		Title:       options.Title,
		Version:     options.Version,
		Description: options.Description,
		ServerURL:   options.ServerURL,
		EnabledOnly: options.EnabledOnly,
	})
	if err != nil {
		return err
	}

	if format == "json" {
		data, err = openAPIYAMLToJSON(data)
		if err != nil {
			return err
		}
	}

	if options.Lint {
		if err := lintGeneratedOpenAPI(data); err != nil {
			return err
		}
	}

	outputPath := strings.TrimSpace(options.OutputPath)
	if outputPath == "" || outputPath == "-" {
		_, err := os.Stdout.Write(data)
		if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
			_, err = os.Stdout.Write([]byte("\n"))
		}
		return err
	}
	return os.WriteFile(outputPath, data, 0644)
}

func loadOpenAPIGenerateConfig(options openAPIGenerateOptions, logger *logging.Logger) (*iketconfig.Config, error) {
	configPath := strings.TrimSpace(options.ConfigPath)
	servicesPath := strings.TrimSpace(options.ServicesPath)
	if options.Validate {
		return iketconfig.LoadConfig(configPath, servicesPath, logger)
	}
	return loadOpenAPIRawConfig(configPath, servicesPath)
}

func loadOpenAPIRawConfig(configPath string, servicesPath string) (*iketconfig.Config, error) {
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var cfg iketconfig.Config
	if err := yaml.Unmarshal(configData, &cfg); err != nil {
		return nil, fmt.Errorf("parse config file: %w", err)
	}

	if servicesPath != "" && servicesPath != configPath {
		serviceData, err := os.ReadFile(servicesPath)
		if err != nil {
			return nil, fmt.Errorf("read service config file: %w", err)
		}
		var serviceConfig iketconfig.ServiceConfig
		if err := yaml.Unmarshal(serviceData, &serviceConfig); err != nil {
			return nil, fmt.Errorf("parse service config file: %w", err)
		}
		if len(serviceConfig.Services) > 0 {
			cfg.Services = append(cfg.Services, serviceConfig)
		}
	}

	return &cfg, nil
}

func openAPIYAMLToJSON(data []byte) ([]byte, error) {
	var value interface{}
	if err := yaml.Unmarshal(data, &value); err != nil {
		return nil, fmt.Errorf("parse generated OpenAPI YAML: %w", err)
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode generated OpenAPI JSON: %w", err)
	}
	return append(out, '\n'), nil
}
