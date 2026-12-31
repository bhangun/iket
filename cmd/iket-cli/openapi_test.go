package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestRunOpenAPIGenerateWritesEnabledRouteSpec(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")

	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		Title:        "Orders API",
		Version:      "test",
		ServerURL:    "https://api.example.com",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc map[string]interface{}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse output YAML: %v\n%s", err, string(data))
	}
	if got := doc["openapi"]; got != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %#v", got)
	}
	paths := doc["paths"].(map[string]interface{})
	if _, ok := paths["/api/orders/{id}"]; !ok {
		t.Fatalf("expected enabled route path, got %#v", paths)
	}
	if _, ok := paths["/api/disabled"]; ok {
		t.Fatalf("did not expect disabled route with enabled-only output")
	}
}

func TestRunOpenAPIGenerateWritesJSON(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.json")

	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "json",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse output JSON: %v\n%s", err, string(data))
	}
	if got := doc["openapi"]; got != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %#v", got)
	}
}

func TestRunOpenAPIGenerateWithLintWritesSpec(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")

	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		EnabledOnly:  true,
		Lint:         true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate with lint returned error: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !strings.Contains(string(data), "openapi: 3.1.0") {
		t.Fatalf("expected generated OpenAPI YAML, got:\n%s", string(data))
	}
}

func TestGenAPICommandWritesOpenAPISpec(t *testing.T) {
	t.Skip("gen api subcommand is not registered on andalus/main gen.go")
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")

	rootCmd := &cobra.Command{Use: "iket"}
	initGenCmd(rootCmd)
	rootCmd.SetArgs([]string{
		"gen",
		"api",
		"--spec", "openapi",
		"--config", configPath,
		"--services", servicesPath,
		"--version", "v1",
		"--lint",
		"--output", outputPath,
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("gen api returned error: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc map[string]interface{}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse output YAML: %v\n%s", err, string(data))
	}
	info := doc["info"].(map[string]interface{})
	if info["version"] != "v1" {
		t.Fatalf("expected generated info.version v1, got %#v", info["version"])
	}
}

func TestRunOpenAPIGenerateRejectsUnsupportedSpec(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)

	err := runOpenAPIGenerate(openAPIGenerateOptions{
		Spec:         "asyncapi",
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   filepath.Join(t.TempDir(), "openapi.yaml"),
		Format:       "yaml",
		EnabledOnly:  true,
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported API spec") {
		t.Fatalf("expected unsupported spec error, got %v", err)
	}
}

func TestRunOpenAPIGenerateCanSkipFullGatewayValidation(t *testing.T) {
	configPath, servicesPath := writeOpenAPIInvalidGatewayConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")

	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("expected generation without full validation to succeed, got %v", err)
	}

	err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   filepath.Join(t.TempDir(), "strict-openapi.yaml"),
		Format:       "yaml",
		EnabledOnly:  true,
		Validate:     true,
	})
	if err == nil || !strings.Contains(err.Error(), "mutationPolicy.enabled") {
		t.Fatalf("expected full validation error, got %v", err)
	}
}

func writeOpenAPITestConfig(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    base_path: "/api"
    routes:
      - name: "Get order"
        path: "/orders/{id:[0-9]+}"
        method: GET
        requireAuth: true
        auth_plugin: jwt
        backend:
          - url_pattern: /orders/{id}
      - path: "/disabled"
        method: GET
        enabled: false
        backend:
          - url_pattern: /disabled
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}
	return configPath, servicesPath
}

func writeOpenAPIInvalidGatewayConfig(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
  mutationPolicy:
    enabled: false
    requireNoteForHighImpact: true
storage:
  mode: "file"
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    routes:
      - path: "/orders"
        method: GET
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}
	return configPath, servicesPath
}
