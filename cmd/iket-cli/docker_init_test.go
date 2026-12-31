package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostnameFromURL(t *testing.T) {
	host, err := hostnameFromURL("https://103.16.199.4:8443")
	if err != nil {
		t.Fatalf("hostnameFromURL returned error: %v", err)
	}
	if host != "103.16.199.4" {
		t.Fatalf("expected hostname 103.16.199.4, got %q", host)
	}
}

func TestHostnameFromURLRejectsMissingHost(t *testing.T) {
	if _, err := hostnameFromURL("https://:8443"); err == nil {
		t.Fatalf("expected error for missing hostname")
	}
}

func TestDoctorStatusReportNormalizesLevels(t *testing.T) {
	status := &doctorStatus{}
	status.addOK("config present")
	status.addWarn("tls port closed")
	status.addFail("docker missing")
	status.lines = append(status.lines, "INFO extra context")

	report := status.report("server doctor")
	if report.Command != "server doctor" {
		t.Fatalf("expected command name, got %#v", report)
	}
	if report.OK != 1 || report.Warnings != 1 || report.Failures != 1 || report.Success {
		t.Fatalf("unexpected summary counts: %#v", report)
	}
	wantLevels := []string{"ok", "warn", "fail", "info"}
	for i, want := range wantLevels {
		if report.Checks[i].Level != want {
			t.Fatalf("expected check %d level %q, got %#v", i, want, report.Checks)
		}
	}
}

func TestFinishDoctorJSONPrintsStructuredReport(t *testing.T) {
	status := &doctorStatus{}
	status.addOK("config present")
	status.addWarn("docker skipped")

	output := captureStdout(t, func() {
		if err := finishDoctor(status, "server doctor", true); err != nil {
			t.Fatalf("finishDoctor returned error: %v", err)
		}
	})

	var report doctorReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("json.Unmarshal returned error: %v\noutput=%s", err, output)
	}
	if report.Command != "server doctor" || !report.Success {
		t.Fatalf("expected successful doctor report, got %#v", report)
	}
	if len(report.Checks) != 2 {
		t.Fatalf("expected two checks, got %#v", report)
	}
}

func TestFinishDoctorJSONReturnsFailureAfterPrinting(t *testing.T) {
	status := &doctorStatus{}
	status.addFail("docker missing")

	output := captureStdout(t, func() {
		err := finishDoctor(status, "server doctor", true)
		if err == nil || !strings.Contains(err.Error(), "found 1 failure") {
			t.Fatalf("expected failure result, got %v", err)
		}
	})

	var report doctorReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("json.Unmarshal returned error: %v\noutput=%s", err, output)
	}
	if report.Success || report.Failures != 1 {
		t.Fatalf("expected failing doctor report, got %#v", report)
	}
}

func TestBuildServerInitReportDockerIncludesExpectedFiles(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")

	report := buildServerInitReport(layout, "docker", true, true, false, false)
	if report.Action != "generated" || report.Mode != "docker" || report.RootDir != root {
		t.Fatalf("unexpected report header: %#v", report)
	}
	for _, expected := range []string{layout.configPath, layout.servicesPath, layout.composePath, layout.envPath, layout.systemdPath} {
		found := false
		for _, path := range report.Files {
			if path == expected {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected report files to contain %q, got %#v", expected, report.Files)
		}
	}
	if len(report.NextSteps) == 0 || !strings.Contains(strings.Join(report.NextSteps, "\n"), "docker compose up -d") {
		t.Fatalf("expected docker next steps, got %#v", report.NextSteps)
	}
}

func TestBuildServerInitReportDryRunUsesPreviewAction(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket.service")

	report := buildServerInitReport(layout, "host", false, false, true, true)
	if report.Action != "preview" || !report.DryRun || !report.Force {
		t.Fatalf("unexpected dry-run report: %#v", report)
	}
	for _, path := range report.Files {
		if filepath.Base(path) == "docker-compose.yaml" {
			t.Fatalf("host report should not include compose file, got %#v", report.Files)
		}
	}
}

func TestPrintServerInitPreviewIncludesFilesAndSteps(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	report := buildServerInitReport(layout, "docker", true, false, false, true)

	output := captureStdout(t, func() {
		if err := printServerInitPreview(report); err != nil {
			t.Fatalf("printServerInitPreview returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Iket server init preview",
		"mode: docker",
		layout.composePath,
		layout.configPath,
		"dry-run: true",
		"next steps:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected preview output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestServiceConfigTemplateIncludesIdentityProjectionPresets(t *testing.T) {
	for _, expected := range []string{
		"identityProjectionPresets:",
		"minimal_user:",
		"service_identity:",
		"tenant_only:",
	} {
		if !strings.Contains(serviceConfigTemplate, expected) {
			t.Fatalf("expected serviceConfigTemplate to contain %q, got:\n%s", expected, serviceConfigTemplate)
		}
	}
}

func TestCheckIdentityProvidersVerifiesDiscoveryJWKSAndIntrospection(t *testing.T) {
	discoveryHits := 0
	jwksHits := 0
	introspectionHits := 0

	var issuerServer *httptest.Server
	issuerServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discoveryHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuerServer.URL,
				"jwks_uri": issuerServer.URL + "/jwks",
			})
		case "/jwks":
			jwksHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kid": "k1", "kty": "RSA", "n": "AQAB", "e": "AQAB"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuerServer.Close()

	introspectionServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectionHits++
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST introspection request, got %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "Basic ") {
			t.Fatalf("expected basic auth header, got %q", got)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer introspectionServer.Close()

	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	configYAML := `identity:
  providers:
    main:
      type: oidc
      issuer: "` + issuerServer.URL + `"
      jwks_uri: "` + issuerServer.URL + `/jwks"
      introspection_uri: "` + introspectionServer.URL + `"
      client_id: "doctor-client"
      client_secret_ref: "literal:doctor-secret"
auth:
  strategies:
    main_jwt:
      type: oidc_jwt
      provider: main
    main_oauth2:
      type: oauth2_introspection
      provider: main
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	status := &doctorStatus{}
	checkIdentityProviders(status, configPath, 2*time.Second)

	if discoveryHits != 1 {
		t.Fatalf("expected one discovery hit, got %d", discoveryHits)
	}
	if jwksHits != 1 {
		t.Fatalf("expected one JWKS hit, got %d", jwksHits)
	}
	if introspectionHits != 1 {
		t.Fatalf("expected one introspection hit, got %d", introspectionHits)
	}
	if status.fail != 0 {
		t.Fatalf("expected no identity provider failures, got %#v", status.lines)
	}
	output := strings.Join(status.lines, "\n")
	for _, expected := range []string{
		`identity provider "main" configured`,
		`identity provider "main" secret ref resolved successfully`,
		`identity provider "main" discovery succeeded`,
		`identity provider "main" JWKS reachable`,
		`identity provider "main" introspection endpoint reachable (status 401)`,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected doctor output to contain %q, got:\n%s", expected, output)
		}
	}
}
