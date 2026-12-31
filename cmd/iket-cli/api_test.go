package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestNewAPIClientForContextCarriesIdentityMetadata(t *testing.T) {
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	client, err := NewAPIClientForContext(Context{
		ServerURL:         "https://gateway.example.com:8443",
		InstanceID:        "iket-prod",
		ServerFingerprint: "SHA256:ABCDEF",
	})
	if err != nil {
		t.Fatalf("NewAPIClientForContext returned error: %v", err)
	}
	if client.ExpectedInstanceID != "iket-prod" {
		t.Fatalf("expected instance metadata to be carried, got %q", client.ExpectedInstanceID)
	}
	if client.ExpectedServerFingerprint != "sha256:abcdef" {
		t.Fatalf("expected normalized fingerprint metadata, got %q", client.ExpectedServerFingerprint)
	}
}

func TestNewAPIClientForNamedContextAppliesScopedBasicAuth(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER", "global")
	t.Setenv("IKET_ADMIN_PASSWORD", "global-secret")
	t.Setenv("IKET_ADMIN_USER_PROD_EAST", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_PROD_EAST", "secret")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok {
			t.Fatalf("expected Basic Auth header")
		}
		if user != "admin" || password != "secret" {
			t.Fatalf("unexpected Basic Auth credentials: %q %q", user, password)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	client, err := NewAPIClientForNamedContext("prod-east", Context{ServerURL: server.URL})
	if err != nil {
		t.Fatalf("NewAPIClientForNamedContext returned error: %v", err)
	}
	if _, err := client.Do(http.MethodGet, "/api/v1/gateway/status", nil); err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
}

func TestNewAPIClientForNamedContextRejectsIncompleteBasicAuthEnv(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER_PROD", "admin")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD_PROD")

	_, err := NewAPIClientForNamedContext("prod", Context{ServerURL: "https://gateway.example.com"})
	if err == nil {
		t.Fatalf("expected incomplete Basic Auth env error")
	}
	if !strings.Contains(err.Error(), "IKET_ADMIN_PASSWORD_PROD is missing") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBasicAuthEnvStatusLineReportsScopedConfiguration(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER_REMOTE_PROD", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_REMOTE_PROD", "secret")

	line, err := basicAuthEnvStatusLine("remote-prod")
	if err != nil {
		t.Fatalf("basicAuthEnvStatusLine returned error: %v", err)
	}
	for _, expected := range []string{"configured", "IKET_ADMIN_USER_REMOTE_PROD", "IKET_ADMIN_PASSWORD_REMOTE_PROD", "context-specific"} {
		if !strings.Contains(line, expected) {
			t.Fatalf("expected status line to contain %q, got %q", expected, line)
		}
	}
	if strings.Contains(line, "admin") || strings.Contains(line, "secret") {
		t.Fatalf("status line leaked credential values: %q", line)
	}
}

func TestBasicAuthEnvStatusLineReportsMissingConfigurationWithoutError(t *testing.T) {
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	unsetEnvForTest(t, "IKET_ADMIN_USER_STAGE")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD_STAGE")

	line, err := basicAuthEnvStatusLine("stage")
	if err != nil {
		t.Fatalf("basicAuthEnvStatusLine returned error: %v", err)
	}
	for _, expected := range []string{"not configured", "IKET_ADMIN_USER", "IKET_ADMIN_PASSWORD", "IKET_ADMIN_USER_STAGE", "IKET_ADMIN_PASSWORD_STAGE"} {
		if !strings.Contains(line, expected) {
			t.Fatalf("expected status line to contain %q, got %q", expected, line)
		}
	}
}

func TestBasicAuthEnvStatusLineReportsIncompleteConfiguration(t *testing.T) {
	t.Setenv("IKET_ADMIN_PASSWORD_STAGE", "secret")
	unsetEnvForTest(t, "IKET_ADMIN_USER_STAGE")

	line, err := basicAuthEnvStatusLine("stage")
	if err == nil {
		t.Fatalf("expected incomplete Basic Auth status error")
	}
	if !strings.Contains(line, "incomplete") || !strings.Contains(line, "IKET_ADMIN_USER_STAGE") {
		t.Fatalf("unexpected status line: %q", line)
	}
	if strings.Contains(line, "secret") {
		t.Fatalf("status line leaked credential value: %q", line)
	}
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	oldValue, hadValue := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if hadValue {
			_ = os.Setenv(key, oldValue)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestVerifyAPIClientContextIdentitySkipsLegacyContext(t *testing.T) {
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer server.Close()

	client, err := NewAPIClientForContext(Context{ServerURL: server.URL})
	if err != nil {
		t.Fatalf("NewAPIClientForContext returned error: %v", err)
	}
	if err := verifyAPIClientContextIdentity(Context{}, client); err != nil {
		t.Fatalf("verifyAPIClientContextIdentity returned error: %v", err)
	}
	if called {
		t.Fatalf("expected legacy context verification to skip network status check")
	}
}

func TestVerifyAPIClientContextIdentityRejectsLiveInstanceMismatch(t *testing.T) {
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/gateway/status" {
			t.Fatalf("unexpected status path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"running","instance_id":"iket-other"}`))
	}))
	defer server.Close()

	ctx := Context{ServerURL: server.URL, InstanceID: "iket-prod"}
	client, err := NewAPIClientForContext(ctx)
	if err != nil {
		t.Fatalf("NewAPIClientForContext returned error: %v", err)
	}
	err = verifyAPIClientContextIdentity(ctx, client)
	if err == nil {
		t.Fatalf("expected live instance mismatch")
	}
	if !strings.Contains(err.Error(), "gateway instance_id mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}
