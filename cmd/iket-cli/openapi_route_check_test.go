package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRunOpenAPIRouteCheckAcceptsMatchingRoutes(t *testing.T) {
	sourcePath := writeOpenAPIRouteCheckSource(t, `package api

type ManagementAPI struct{}

func (api *ManagementAPI) RegisterRoutes() {
	v1.HandleFunc("/api/v1/gateway/status", api.getGatewayStatus).Methods("GET")
	v1.HandleFunc("/clients/{key}", api.updateClient).Methods("PATCH", "PUT")
}
`)
	inputPath := writeOpenAPIRouteCheckSpec(t, `openapi: 3.1.0
info:
  title: Management API
  version: test
paths:
  /gateway/status:
    get: {}
  /clients/{key}:
    patch: {}
    put: {}
`)

	var out bytes.Buffer
	if err := runOpenAPIRouteCheck(openAPIRouteCheckOptions{
		InputPath:  inputPath,
		SourcePath: sourcePath,
		BasePrefix: "/api/v1",
	}, &out); err != nil {
		t.Fatalf("runOpenAPIRouteCheck returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "OpenAPI route check OK: 3 source routes, 3 OpenAPI routes") {
		t.Fatalf("expected route check success output, got %q", got)
	}
}

func TestRunOpenAPIRouteCheckReportsDriftJSON(t *testing.T) {
	sourcePath := writeOpenAPIRouteCheckSource(t, `package api

type ManagementAPI struct{}

func (api *ManagementAPI) RegisterRoutes() {
	v1.HandleFunc("/gateway/status", api.getGatewayStatus).Methods("GET")
	v1.HandleFunc("/routes/{id}", api.deleteRoute).Methods("DELETE")
}
`)
	inputPath := writeOpenAPIRouteCheckSpec(t, `openapi: 3.1.0
info:
  title: Management API
  version: test
paths:
  /gateway/status:
    get: {}
  /routes:
    post: {}
`)

	var out bytes.Buffer
	err := runOpenAPIRouteCheck(openAPIRouteCheckOptions{
		InputPath:  inputPath,
		SourcePath: sourcePath,
		Format:     "json",
	}, &out)
	var exitErr cliExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected cliExitError code 1, got %T %v", err, err)
	}

	var report openAPIRouteCheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse JSON route check report: %v\n%s", err, out.String())
	}
	if report.OK {
		t.Fatalf("expected drift report to fail, got %#v", report)
	}
	assertOpenAPIRouteCheckEntry(t, report.MissingInOpenAPI, "DELETE", "/routes/{id}")
	assertOpenAPIRouteCheckEntry(t, report.ExtraInOpenAPI, "POST", "/routes")
}

func TestRunOpenAPIRouteCheckTextOutputFileReportsDrift(t *testing.T) {
	sourcePath := writeOpenAPIRouteCheckSource(t, `package api

type ManagementAPI struct{}

func (api *ManagementAPI) RegisterRoutes() {
	v1.HandleFunc("/gateway/status", api.getGatewayStatus).Methods("GET")
}
`)
	inputPath := writeOpenAPIRouteCheckSpec(t, `openapi: 3.1.0
info:
  title: Management API
  version: test
paths:
  /gateway/edition:
    get: {}
`)
	reportPath := filepath.Join(t.TempDir(), "route-check.txt")

	err := runOpenAPIRouteCheck(openAPIRouteCheckOptions{
		InputPath:  inputPath,
		SourcePath: sourcePath,
		Output:     reportPath,
	}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected route drift error")
	}
	data, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		t.Fatalf("read text route check report: %v", readErr)
	}
	text := string(data)
	for _, expected := range []string{"Missing in OpenAPI:", "- GET /gateway/status", "Extra in OpenAPI:", "- GET /gateway/edition"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected report file to include %q, got:\n%s", expected, text)
		}
	}
}

func TestOpenAPIRouteCheckCommand(t *testing.T) {
	sourcePath := writeOpenAPIRouteCheckSource(t, `package api

type ManagementAPI struct{}

func (api *ManagementAPI) RegisterEnrollmentRoutes() {
	v1.HandleFunc("/enroll", api.enrollClientCertificate).Methods("POST")
}
`)
	inputPath := writeOpenAPIRouteCheckSpec(t, `openapi: 3.1.0
info:
  title: Management API
  version: test
paths:
  /enroll:
    post: {}
`)

	rootCmd := &cobra.Command{Use: "iket"}
	initOpenAPICmd(rootCmd)
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"openapi", "route-check", "--input", inputPath, "--source", sourcePath})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("openapi route-check command returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "OpenAPI route check OK") {
		t.Fatalf("expected route check success output, got %q", got)
	}
}

func assertOpenAPIRouteCheckEntry(t *testing.T, entries []openAPIRouteCheckEntry, method string, pathValue string) {
	t.Helper()
	for _, entry := range entries {
		if entry.Method == method && entry.Path == pathValue {
			return
		}
	}
	t.Fatalf("expected %s %s in entries, got %#v", method, pathValue, entries)
}

func writeOpenAPIRouteCheckSource(t *testing.T, source string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "management_routing.go")
	if err := os.WriteFile(path, []byte(source), 0644); err != nil {
		t.Fatalf("write route source: %v", err)
	}
	return path
}

func writeOpenAPIRouteCheckSpec(t *testing.T, spec string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "management.openapi.yaml")
	if err := os.WriteFile(path, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI spec: %v", err)
	}
	return path
}
