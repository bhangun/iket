package api_client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestBasicAuthCredentialsFromEnvUsesContextSpecificOverride(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER", "global")
	t.Setenv("IKET_ADMIN_PASSWORD", "global-secret")
	t.Setenv("IKET_ADMIN_USER_PROD_EAST", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_PROD_EAST", "secret")

	credentials, status, err := BasicAuthCredentialsFromEnv("prod-east")
	if err != nil {
		t.Fatalf("BasicAuthCredentialsFromEnv returned error: %v", err)
	}
	if credentials.Username != "admin" || credentials.Password != "secret" {
		t.Fatalf("unexpected credentials: %+v", credentials)
	}
	if !status.Configured || !status.ContextSpecific || status.UserKey != "IKET_ADMIN_USER_PROD_EAST" || status.PasswordKey != "IKET_ADMIN_PASSWORD_PROD_EAST" {
		t.Fatalf("unexpected env status: %+v", status)
	}
}

func TestBasicAuthCredentialsFromEnvRejectsIncompleteScopedEnv(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER", "global")
	t.Setenv("IKET_ADMIN_PASSWORD", "global-secret")
	t.Setenv("IKET_ADMIN_USER_PROD", "admin")
	unsetEnvForSDKTest(t, "IKET_ADMIN_PASSWORD_PROD")

	_, status, err := BasicAuthCredentialsFromEnv("prod")
	if err == nil {
		t.Fatalf("expected incomplete scoped Basic Auth env error")
	}
	if !status.MissingPassword || !status.ContextSpecific || !strings.Contains(err.Error(), "IKET_ADMIN_PASSWORD_PROD is missing") {
		t.Fatalf("unexpected status/error: %+v %v", status, err)
	}
}

func TestBasicAuthCredentialsFromEnvRejectsEmptyUser(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER_STAGE", " ")
	t.Setenv("IKET_ADMIN_PASSWORD_STAGE", "secret")

	_, status, err := BasicAuthCredentialsFromEnv("stage")
	if err == nil {
		t.Fatalf("expected empty user Basic Auth env error")
	}
	if !status.EmptyUser || !status.ContextSpecific || !strings.Contains(err.Error(), "IKET_ADMIN_USER_STAGE must not be empty") {
		t.Fatalf("unexpected status/error: %+v %v", status, err)
	}
}

func TestBasicAuthEnvStatusLineReportsScopedConfiguration(t *testing.T) {
	t.Setenv("IKET_ADMIN_USER_REMOTE_PROD", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_REMOTE_PROD", "secret")

	line, err := BasicAuthEnvStatusLine("remote-prod")
	if err != nil {
		t.Fatalf("BasicAuthEnvStatusLine returned error: %v", err)
	}
	for _, expected := range []string{"configured", "IKET_ADMIN_USER_REMOTE_PROD", "IKET_ADMIN_PASSWORD_REMOTE_PROD", "context-specific"} {
		if !strings.Contains(line, expected) {
			t.Fatalf("expected status line to contain %q, got %q", expected, line)
		}
	}
	if strings.Contains(line, "secret") || strings.Contains(line, "admin ") {
		t.Fatalf("status line leaked credential values: %q", line)
	}
}

func TestBasicAuthEnvStatusLineReportsMissingConfigurationWithoutError(t *testing.T) {
	unsetEnvForSDKTest(t, "IKET_ADMIN_USER")
	unsetEnvForSDKTest(t, "IKET_ADMIN_PASSWORD")
	unsetEnvForSDKTest(t, "IKET_ADMIN_USER_STAGE")
	unsetEnvForSDKTest(t, "IKET_ADMIN_PASSWORD_STAGE")

	line, err := BasicAuthEnvStatusLine("stage")
	if err != nil {
		t.Fatalf("BasicAuthEnvStatusLine returned error: %v", err)
	}
	for _, expected := range []string{"not configured", "IKET_ADMIN_USER", "IKET_ADMIN_PASSWORD", "IKET_ADMIN_USER_STAGE", "IKET_ADMIN_PASSWORD_STAGE"} {
		if !strings.Contains(line, expected) {
			t.Fatalf("expected status line to contain %q, got %q", expected, line)
		}
	}
}

func TestBasicAuthEnvStatusLineReportsIncompleteConfiguration(t *testing.T) {
	t.Setenv("IKET_ADMIN_PASSWORD_STAGE", "secret")
	unsetEnvForSDKTest(t, "IKET_ADMIN_USER_STAGE")

	line, err := BasicAuthEnvStatusLine("stage")
	if err == nil {
		t.Fatalf("expected incomplete Basic Auth env error")
	}
	if !strings.Contains(line, "incomplete") || !strings.Contains(line, "IKET_ADMIN_USER_STAGE") {
		t.Fatalf("unexpected status line: %q", line)
	}
	if strings.Contains(line, "secret") {
		t.Fatalf("status line leaked credential value: %q", line)
	}
}

func TestNewVerifiedFromCLIContextWithBasicAuthEnvAppliesCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("IKET_ADMIN_USER_PROD_EAST", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_PROD_EAST", "secret")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "admin" || password != "secret" {
			t.Fatalf("unexpected Basic Auth credentials for %s: ok=%t user=%q password=%q", r.URL.Path, ok, user, password)
		}
		switch r.URL.Path {
		case statusPath:
			if err := json.NewEncoder(w).Encode(GatewayStatus{
				Status:     "ok",
				InstanceID: "iket-prod",
			}); err != nil {
				t.Fatalf("encode status: %v", err)
			}
		case "/api/v1/test":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "prod-east",
		Activate: true,
		Context: CLIContext{
			ServerURL:  server.URL,
			InstanceID: "iket-prod",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	client, err := NewVerifiedFromCLIContextWithBasicAuthEnv(context.Background(), "")
	if err != nil {
		t.Fatalf("NewVerifiedFromCLIContextWithBasicAuthEnv returned error: %v", err)
	}
	body, err := client.DoContext(context.Background(), http.MethodGet, "/api/v1/test", nil)
	if err != nil {
		t.Fatalf("DoContext returned error: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("unexpected response body: %s", string(body))
	}
}

func unsetEnvForSDKTest(t *testing.T, key string) {
	t.Helper()
	old, hadOld := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}
