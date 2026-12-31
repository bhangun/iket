package api_client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDoContextSendsJSONAndReturnsBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/test" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Fatalf("expected Accept application/json, got %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("expected Content-Type application/json, got %q", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if body["hello"] != "world" {
			t.Fatalf("unexpected request body: %+v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	body, err := client.DoContext(context.Background(), http.MethodPost, "api/v1/test", map[string]string{"hello": "world"})
	if err != nil {
		t.Fatalf("DoContext returned error: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("unexpected response body: %s", string(body))
	}
}

func TestDoContextAppliesBasicAuth(t *testing.T) {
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

	client, err := New(Options{
		BaseURL: server.URL,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	client.SetBasicAuth("admin", "secret")

	if _, err := client.DoContext(context.Background(), http.MethodGet, "/api/v1/test", nil); err != nil {
		t.Fatalf("DoContext returned error: %v", err)
	}
}

func TestDoContextReturnsStructuredManagementAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    "enrollment_token_limit_reached",
				"message": "active enrollment token limit reached",
				"details": map[string]any{
					"max_active_allowed": 10,
				},
			},
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	_, err = client.DoContext(context.Background(), http.MethodPost, "/api/v1/enrollment/tokens", map[string]string{"name": "laptop"})
	if err == nil {
		t.Fatalf("expected management API error")
	}
	var apiErr *ManagementAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected ManagementAPIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("unexpected status: %d", apiErr.StatusCode)
	}
	if apiErr.Code != "enrollment_token_limit_reached" {
		t.Fatalf("unexpected code: %q", apiErr.Code)
	}
	if apiErr.Message != "active enrollment token limit reached" {
		t.Fatalf("unexpected message: %q", apiErr.Message)
	}
	if apiErr.Details["max_active_allowed"].(float64) != 10 {
		t.Fatalf("unexpected details: %+v", apiErr.Details)
	}
	if !strings.Contains(err.Error(), "management API error (409): enrollment_token_limit_reached: active enrollment token limit reached") {
		t.Fatalf("unexpected error string: %v", err)
	}
}

func TestDoContextManagementAPIErrorFallsBackToRawBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream unavailable"))
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	_, err = client.DoContext(context.Background(), http.MethodGet, "/api/v1/test", nil)
	if err == nil {
		t.Fatalf("expected management API error")
	}
	var apiErr *ManagementAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected ManagementAPIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusBadGateway || apiErr.Message != "upstream unavailable" {
		t.Fatalf("unexpected API error: %+v", apiErr)
	}
	if apiErr.RawBody != "upstream unavailable" {
		t.Fatalf("expected raw body to be preserved, got %q", apiErr.RawBody)
	}
}

func TestOpenStreamContextReturnsStructuredManagementAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    "unauthorized",
				"message": "invalid credentials",
			},
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	_, err = client.OpenStreamContext(context.Background(), "/api/v1/logs/stream")
	if err == nil {
		t.Fatalf("expected management API error")
	}
	var apiErr *ManagementAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected ManagementAPIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusUnauthorized || apiErr.Code != "unauthorized" || apiErr.Message != "invalid credentials" {
		t.Fatalf("unexpected API error: %+v", apiErr)
	}
}

func TestVerifyIdentityAcceptsExpectedMetadata(t *testing.T) {
	caPEM, fingerprint := testCertificatePEM(t)
	caFile := writeTempFile(t, "ca.crt", caPEM)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != statusPath {
			t.Fatalf("unexpected status path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"running","instance_id":"iket-prod"}`))
	}))
	defer server.Close()

	client, err := New(Options{
		BaseURL:                   server.URL,
		CAFile:                    caFile,
		ExpectedInstanceID:        "iket-prod",
		ExpectedServerFingerprint: strings.ToUpper(fingerprint),
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	if err := client.VerifyIdentity(context.Background()); err != nil {
		t.Fatalf("VerifyIdentity returned error: %v", err)
	}
}

func TestVerifyIdentityRejectsFingerprintMismatch(t *testing.T) {
	caPEM, fingerprint := testCertificatePEM(t)
	caFile := writeTempFile(t, "ca.crt", caPEM)
	badFingerprint := "sha256:" + strings.Repeat("0", sha256.Size*2)
	if badFingerprint == fingerprint {
		t.Fatalf("bad fingerprint unexpectedly matches generated fingerprint")
	}

	client, err := New(Options{
		BaseURL:                   "https://gateway.example.com",
		CAFile:                    caFile,
		ExpectedServerFingerprint: badFingerprint,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	err = client.VerifyIdentity(context.Background())
	if err == nil {
		t.Fatalf("expected fingerprint mismatch")
	}
	if !strings.Contains(err.Error(), "server fingerprint mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyIdentityRejectsExpectedFingerprintWithoutCAFile(t *testing.T) {
	client, err := New(Options{
		BaseURL:                   "https://gateway.example.com",
		ExpectedServerFingerprint: "sha256:" + strings.Repeat("a", sha256.Size*2),
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	err = client.VerifyIdentity(context.Background())
	if err == nil {
		t.Fatalf("expected missing CA file error")
	}
	if !strings.Contains(err.Error(), "requires a CA file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyIdentityRejectsLiveInstanceMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"running","instance_id":"iket-other"}`))
	}))
	defer server.Close()

	client, err := New(Options{
		BaseURL:            server.URL,
		ExpectedInstanceID: "iket-prod",
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	err = client.VerifyIdentity(context.Background())
	if err == nil {
		t.Fatalf("expected instance mismatch")
	}
	if !strings.Contains(err.Error(), "gateway instance_id mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadCLIContextLoadsIdentityMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	config := `
current_context: prod
contexts:
  prod:
    server_url: https://gateway.example.com:8443
    ca_file: ~/certs/ca.crt
    cert_file: ~/certs/client.crt
    key_file: ~/certs/client.key
    instance_id: iket-prod
    server_fingerprint: SHA256:ABCDEF
`
	if err := os.WriteFile(filepath.Join(configDir, "cli-config.yaml"), []byte(config), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, err := LoadCLIContext("")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.InstanceID != "iket-prod" {
		t.Fatalf("unexpected instance id: %q", ctx.InstanceID)
	}
	if ctx.ServerFingerprint != "sha256:abcdef" {
		t.Fatalf("unexpected server fingerprint: %q", ctx.ServerFingerprint)
	}
	if ctx.CAFile != filepath.Join(home, "certs", "ca.crt") {
		t.Fatalf("expected expanded CA path, got %q", ctx.CAFile)
	}
}

func TestCertificatePEMFingerprint(t *testing.T) {
	caPEM, want := testCertificatePEM(t)

	if got := CertificatePEMFingerprint(caPEM); got != want {
		t.Fatalf("expected fingerprint %q, got %q", want, got)
	}
	if got := CertificatePEMFingerprint("not pem"); got != "" {
		t.Fatalf("expected empty fingerprint for invalid PEM, got %q", got)
	}
}

func TestNormalizeServerFingerprint(t *testing.T) {
	got := NormalizeServerFingerprint(" SHA256:AA:BB:CC ")
	if got != "sha256:aabbcc" {
		t.Fatalf("expected normalized fingerprint, got %q", got)
	}
}

func testCertificatePEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Iket Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return string(pemBytes), "sha256:" + hex.EncodeToString(sum[:])
}

func writeTempFile(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return path
}
