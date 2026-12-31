package main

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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/api_client"
	"github.com/spf13/cobra"
)

func TestInferEnrollURL(t *testing.T) {
	got := inferEnrollURL("https://gateway.example.com:8443")
	want := "https://gateway.example.com:9443/api/v1/enroll"
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestLoadEnrollmentBundleFromWrapperFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	data := `{"data":{"token":"abc.def","server_url":"https://example.com:8443","enroll_url":"http://example.com:8080/api/v1/enroll","ca_pem":"PEM","instance_id":"prod-01","server_fingerprint":"sha256:from-bundle"}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	bundle, err := loadEnrollmentBundle("", path, false)
	if err != nil {
		t.Fatalf("loadEnrollmentBundle returned error: %v", err)
	}
	if bundle.Token != "abc.def" {
		t.Fatalf("expected token abc.def, got %q", bundle.Token)
	}
	if bundle.ServerURL != "https://example.com:8443" {
		t.Fatalf("unexpected server URL: %q", bundle.ServerURL)
	}
	if bundle.InstanceID != "prod-01" {
		t.Fatalf("unexpected instance id: %q", bundle.InstanceID)
	}
	if bundle.ServerFingerprint != "sha256:from-bundle" {
		t.Fatalf("unexpected server fingerprint: %q", bundle.ServerFingerprint)
	}
}

func TestLoadEnrollmentBundleFromDirectFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	data := `{"token":"abc.def","server_url":"https://example.com:8443","enroll_url":"http://example.com:8080/api/v1/enroll","instance_id":"prod-01","server_fingerprint":"sha256:from-bundle"}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	bundle, err := loadEnrollmentBundle("", path, false)
	if err != nil {
		t.Fatalf("loadEnrollmentBundle returned error: %v", err)
	}
	if bundle.Token != "abc.def" {
		t.Fatalf("expected token abc.def, got %q", bundle.Token)
	}
	if bundle.EnrollURL != "http://example.com:8080/api/v1/enroll" {
		t.Fatalf("unexpected enroll URL: %q", bundle.EnrollURL)
	}
	if bundle.InstanceID != "prod-01" || bundle.ServerFingerprint != "sha256:from-bundle" {
		t.Fatalf("unexpected identity metadata: %+v", bundle)
	}
}

func TestLoadEnrollmentBundleRejectsMalformedTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	data := `{"token":"abc.def.extra","server_url":"https://example.com:8443","enroll_url":"http://example.com:8080/api/v1/enroll"}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	_, err := loadEnrollmentBundle("", path, false)
	if err == nil {
		t.Fatalf("expected malformed token error")
	}
	if !strings.Contains(err.Error(), "id.secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadEnrollmentBundleAllowsExplicitInsecureFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permission bits are not reliable on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	data := `{"token":"abc.def","enroll_url":"http://example.com:8080/api/v1/enroll"}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod token file: %v", err)
	}

	if _, err := loadEnrollmentBundle("", path, false); err == nil {
		t.Fatalf("expected insecure permissions error")
	}
	bundle, err := loadEnrollmentBundle("", path, true)
	if err != nil {
		t.Fatalf("loadEnrollmentBundle returned error: %v", err)
	}
	if bundle.Token != "abc.def" {
		t.Fatalf("expected token abc.def, got %q", bundle.Token)
	}
}

func TestLoadEnrollmentBundleRejectsSymlinkFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions require elevated privileges on some Windows systems")
	}
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target-token.json")
	if err := os.WriteFile(targetPath, []byte(`{"token":"abc.def","enroll_url":"http://example.com:8080/api/v1/enroll"}`), 0600); err != nil {
		t.Fatalf("write target token file: %v", err)
	}
	linkPath := filepath.Join(dir, "token.json")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("create token symlink: %v", err)
	}

	_, err := loadEnrollmentBundle("", linkPath, false)
	if err == nil {
		t.Fatalf("expected symlink rejection")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadEnrollmentBundleRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.json")
	data := strings.Repeat("x", 1024*1024+1)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	_, err := loadEnrollmentBundle("", path, false)
	if err == nil {
		t.Fatalf("expected oversized token file rejection")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCompleteEnrollmentBundleURLsInfersFromServerURLOverride(t *testing.T) {
	got := completeEnrollmentBundleURLs(enrollmentBundle{
		Token: "abc.def",
	}, "https://gateway.example.com:8443", "")

	if got.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", got.ServerURL)
	}
	if got.EnrollURL != "https://gateway.example.com:9443/api/v1/enroll" {
		t.Fatalf("unexpected inferred enroll URL: %q", got.EnrollURL)
	}
}

func TestCompleteEnrollmentBundleURLsInfersFromBundleServerURL(t *testing.T) {
	got := completeEnrollmentBundleURLs(enrollmentBundle{
		Token:     "abc.def",
		ServerURL: " https://bundle.example.com:8443 ",
	}, "", "")

	if got.ServerURL != "https://bundle.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", got.ServerURL)
	}
	if got.EnrollURL != "https://bundle.example.com:9443/api/v1/enroll" {
		t.Fatalf("unexpected inferred enroll URL: %q", got.EnrollURL)
	}
}

func TestCompleteEnrollmentBundleURLsUsesExplicitEnrollURLOverride(t *testing.T) {
	got := completeEnrollmentBundleURLs(enrollmentBundle{
		Token:     "abc.def",
		ServerURL: "https://bundle.example.com:8443",
		EnrollURL: "https://bundle.example.com:9443/api/v1/enroll",
	}, "", " https://custom.example.com/enroll ")

	if got.ServerURL != "https://bundle.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", got.ServerURL)
	}
	if got.EnrollURL != "https://custom.example.com/enroll" {
		t.Fatalf("unexpected enroll URL override: %q", got.EnrollURL)
	}
}

func TestValidateEnrollmentBundleForUseRejectsMissingServerURL(t *testing.T) {
	err := validateEnrollmentBundleForUse(enrollmentBundle{
		Token:     "abc.def",
		EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
	})
	if err == nil {
		t.Fatalf("expected missing server_url error")
	}
	if !strings.Contains(err.Error(), "server_url") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateEnrollmentBundleForUseRejectsMalformedToken(t *testing.T) {
	err := validateEnrollmentBundleForUse(enrollmentBundle{
		Token:     "abc.def.extra",
		ServerURL: "https://gateway.example.com:8443",
		EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
	})
	if err == nil {
		t.Fatalf("expected malformed token error")
	}
	if !strings.Contains(err.Error(), "id.secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateEnrollmentBundleForUseAcceptsCompletedBundle(t *testing.T) {
	err := validateEnrollmentBundleForUse(enrollmentBundle{
		Token:     "abc.def",
		ServerURL: "https://gateway.example.com:8443",
		EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
	})
	if err != nil {
		t.Fatalf("validateEnrollmentBundleForUse returned error: %v", err)
	}
}

func TestGenerateClientCSR(t *testing.T) {
	keyPEM, csrPEM, err := generateClientCSR("laptop-admin")
	if err != nil {
		t.Fatalf("generateClientCSR returned error: %v", err)
	}
	if !strings.Contains(keyPEM, "RSA PRIVATE KEY") {
		t.Fatalf("expected RSA private key PEM")
	}
	if !strings.Contains(csrPEM, "CERTIFICATE REQUEST") {
		t.Fatalf("expected CSR PEM")
	}
}

func TestFirstNonEmptyString(t *testing.T) {
	got := firstNonEmptyString("", " ", "hello", "world")
	if got != "hello" {
		t.Fatalf("expected hello, got %q", got)
	}
}

func TestEnrollmentTokenBundleOutputPreservesAPIWrapper(t *testing.T) {
	expiresAt := time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC)
	data, err := enrollmentTokenBundleOutput(api_client.EnrollmentTokenBundle{
		ID:                "tok-1",
		Name:              "laptop",
		Token:             "tok-1.secret",
		ExpiresAt:         expiresAt,
		ServerURL:         "https://gw.example.com:8443",
		EnrollURL:         "https://gw.example.com:9443/api/v1/enroll",
		ClientCN:          "laptop-admin",
		CAPEM:             "ca-pem",
		InstanceID:        "iket-prod",
		ServerFingerprint: "sha256:abc123",
	})
	if err != nil {
		t.Fatalf("enrollmentTokenBundleOutput returned error: %v", err)
	}

	var got struct {
		Success bool `json:"success"`
		Data    struct {
			ID                string    `json:"id"`
			Token             string    `json:"token"`
			ExpiresAt         time.Time `json:"expires_at"`
			InstanceID        string    `json:"instance_id"`
			ServerFingerprint string    `json:"server_fingerprint"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if !got.Success {
		t.Fatalf("expected success wrapper")
	}
	if got.Data.ID != "tok-1" || got.Data.Token != "tok-1.secret" {
		t.Fatalf("unexpected token bundle output: %+v", got.Data)
	}
	if !got.Data.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("unexpected expires_at: %s", got.Data.ExpiresAt)
	}
	if got.Data.InstanceID != "iket-prod" || got.Data.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected identity metadata, got %+v", got.Data)
	}
}

func TestWriteEnrollmentTokenOutputFileCreatesStrictFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enroll.json")

	if err := writeEnrollmentTokenOutputFile(path, []byte(`{"token":"tok-1.secret"}`), false); err != nil {
		t.Fatalf("writeEnrollmentTokenOutputFile returned error: %v", err)
	}
	if got := readTestFile(t, path); got != `{"token":"tok-1.secret"}` {
		t.Fatalf("unexpected token output contents: %q", got)
	}
	if runtime.GOOS != "windows" {
		assertTestFileMode(t, path, 0600)
	}
	assertNoEnrollmentTokenOutputTempFiles(t, dir, path)
}

func TestWriteEnrollmentTokenOutputFileRejectsExistingWithoutOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enroll.json")
	if err := os.WriteFile(path, []byte("existing-token"), 0600); err != nil {
		t.Fatalf("write existing token: %v", err)
	}

	err := writeEnrollmentTokenOutputFile(path, []byte("new-token"), false)
	if err == nil {
		t.Fatalf("expected existing output rejection")
	}
	if !strings.Contains(err.Error(), "--out-overwrite") {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := readTestFile(t, path); got != "existing-token" {
		t.Fatalf("existing token was overwritten: %q", got)
	}
	assertNoEnrollmentTokenOutputTempFiles(t, dir, path)
}

func TestWriteEnrollmentTokenOutputFileAllowsExplicitOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enroll.json")
	if err := os.WriteFile(path, []byte("existing-token"), 0600); err != nil {
		t.Fatalf("write existing token: %v", err)
	}

	if err := writeEnrollmentTokenOutputFile(path, []byte("new-token"), true); err != nil {
		t.Fatalf("writeEnrollmentTokenOutputFile returned error: %v", err)
	}
	if got := readTestFile(t, path); got != "new-token" {
		t.Fatalf("unexpected token output contents: %q", got)
	}
	if runtime.GOOS != "windows" {
		assertTestFileMode(t, path, 0600)
	}
	assertNoEnrollmentTokenOutputTempFiles(t, dir, path)
}

func TestCreateTokenRefusesExistingOutputBeforeServerRequest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	unsetEnvForTest(t, "IKET_ADMIN_USER_PROD")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD_PROD")
	unsetEnvForTest(t, "IKET_ADMIN_USER_PROD")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD_PROD")

	outputPath := filepath.Join(t.TempDir(), "enroll.json")
	if err := os.WriteFile(outputPath, []byte("existing-token"), 0600); err != nil {
		t.Fatalf("write existing token output: %v", err)
	}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"token":"tok-1.secret"}}`))
	}))
	defer server.Close()

	if err := saveContextEntry("prod", Context{ServerURL: server.URL}, true); err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}

	rootCmd := &cobra.Command{Use: "iket"}
	initEnrollCmd(rootCmd)
	rootCmd.SetArgs([]string{"enroll", "create-token", "--out", outputPath})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatalf("expected existing output rejection")
	}
	if !strings.Contains(err.Error(), "--out-overwrite") {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("server was called despite local output preflight failure")
	}
	if got := readTestFile(t, outputPath); got != "existing-token" {
		t.Fatalf("existing output was modified: %q", got)
	}
}

func TestCreateTokenOutDoesNotPrintTokenByDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")
	unsetEnvForTest(t, "IKET_ADMIN_USER_PROD")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD_PROD")

	outputPath := filepath.Join(t.TempDir(), "enroll.json")
	server := enrollmentCreateTokenTestServer(t, "tok-1.secret")
	defer server.Close()
	if err := saveContextEntry("prod", Context{ServerURL: server.URL}, true); err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}

	rootCmd := &cobra.Command{Use: "iket"}
	initEnrollCmd(rootCmd)
	rootCmd.SetArgs([]string{"enroll", "create-token", "--out", outputPath})
	var runErr error
	output := captureStdout(t, func() {
		runErr = rootCmd.Execute()
	})
	if runErr != nil {
		t.Fatalf("create-token returned error: %v", runErr)
	}
	if !strings.Contains(output, "Enrollment token saved to "+outputPath) {
		t.Fatalf("expected save confirmation, got %q", output)
	}
	if strings.Contains(output, "tok-1.secret") {
		t.Fatalf("token secret leaked to stdout: %q", output)
	}
	if got := readTestFile(t, outputPath); !strings.Contains(got, "tok-1.secret") {
		t.Fatalf("token output file did not contain secret: %q", got)
	}
}

func TestCreateTokenOutPrintTokenRequiresExplicitFlag(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForTest(t, "IKET_ADMIN_USER")
	unsetEnvForTest(t, "IKET_ADMIN_PASSWORD")

	outputPath := filepath.Join(t.TempDir(), "enroll.json")
	server := enrollmentCreateTokenTestServer(t, "tok-1.secret")
	defer server.Close()
	if err := saveContextEntry("prod", Context{ServerURL: server.URL}, true); err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}

	rootCmd := &cobra.Command{Use: "iket"}
	initEnrollCmd(rootCmd)
	rootCmd.SetArgs([]string{"enroll", "create-token", "--out", outputPath, "--print-token"})
	var runErr error
	output := captureStdout(t, func() {
		runErr = rootCmd.Execute()
	})
	if runErr != nil {
		t.Fatalf("create-token returned error: %v", runErr)
	}
	if !strings.Contains(output, "tok-1.secret") {
		t.Fatalf("expected explicit --print-token to print token bundle, got %q", output)
	}
}

func TestEnrollmentTokenListOutputPreservesTopLevelShape(t *testing.T) {
	data, err := enrollmentTokenListOutput(api_client.EnrollmentTokenList{
		Tokens: []api_client.EnrollmentTokenRecord{
			{
				ID:                "tok-1",
				Name:              "laptop",
				Active:            true,
				InstanceID:        "iket-prod",
				ServerFingerprint: "sha256:abc123",
			},
		},
		InstanceID:        "iket-prod",
		ServerFingerprint: "sha256:abc123",
		ActiveCount:       1,
		MaxActiveAllowed:  10,
	})
	if err != nil {
		t.Fatalf("enrollmentTokenListOutput returned error: %v", err)
	}

	var got struct {
		Tokens []struct {
			ID                string `json:"id"`
			InstanceID        string `json:"instance_id"`
			ServerFingerprint string `json:"server_fingerprint"`
		} `json:"tokens"`
		InstanceID        string `json:"instance_id"`
		ServerFingerprint string `json:"server_fingerprint"`
		ActiveCount       int    `json:"active_count"`
		MaxActiveAllowed  int    `json:"max_active_allowed"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected top-level identity metadata, got %+v", got)
	}
	if got.ActiveCount != 1 || got.MaxActiveAllowed != 10 || len(got.Tokens) != 1 {
		t.Fatalf("unexpected list output: %+v", got)
	}
	if got.Tokens[0].ID != "tok-1" || got.Tokens[0].InstanceID != "iket-prod" || got.Tokens[0].ServerFingerprint != "sha256:abc123" {
		t.Fatalf("unexpected token output: %+v", got.Tokens[0])
	}
}

func TestRevokeEnrollmentTokenOutputPreservesAPIWrapper(t *testing.T) {
	data, err := revokeEnrollmentTokenOutput(api_client.RevokeEnrollmentTokenResponse{
		Success: true,
		Message: "Enrollment token revoked",
		ID:      "tok-1",
		Name:    "laptop",
	})
	if err != nil {
		t.Fatalf("revokeEnrollmentTokenOutput returned error: %v", err)
	}

	var got struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if !got.Success || got.Message != "Enrollment token revoked" {
		t.Fatalf("unexpected revoke wrapper: %+v", got)
	}
	if got.Data.ID != "tok-1" || got.Data.Name != "laptop" {
		t.Fatalf("unexpected revoke data: %+v", got.Data)
	}
}

func TestRedeemEnrollmentUsesSDKEnrollmentClient(t *testing.T) {
	validUntil := time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/v1/enroll" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req api_client.RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.CSRPEM != "csr-pem" || req.ServerURL != "https://gw.example.com:8443" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         req.ServerURL,
				"subject":            "CN=laptop-admin,O=Iket",
				"valid_until":        validUntil,
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		}); err != nil {
			t.Fatalf("encode response: %v", err)
		}
	}))
	defer server.Close()

	got, err := redeemEnrollment(context.Background(), enrollmentBundle{
		Token:     "tok-1.secret",
		EnrollURL: server.URL + "/api/v1/enroll",
		ServerURL: "https://gw.example.com:8443",
	}, "csr-pem")
	if err != nil {
		t.Fatalf("redeemEnrollment returned error: %v", err)
	}
	if got.Response.CertPEM != "cert-pem" || got.Response.CAPEM != "ca-pem" {
		t.Fatalf("unexpected certificates: %+v", got.Response)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected trust metadata, got %+v", got.TrustMetadata)
	}
	if !got.Response.ValidUntil.Equal(validUntil) {
		t.Fatalf("unexpected valid_until: %s", got.Response.ValidUntil)
	}
}

func TestEnrollWithBundleUsesSDKEnrollmentMaterial(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	var issuedCertPEM string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req api_client.RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		csr := parseClientCSR(t, req.CSRPEM)
		if csr.Subject.CommonName != "bundle-admin" {
			t.Fatalf("expected bundle client_cn in CSR, got %q", csr.Subject.CommonName)
		}
		issuedCertPEM = signTestEnrollmentCSR(t, ca, req.CSRPEM, "bundle-admin")
		issuedCert := parseTestEnrollmentCertificate(t, issuedCertPEM)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           issuedCertPEM,
				"ca_pem":             ca.PEM,
				"server_url":         "https://gw.example.com:8443",
				"subject":            "CN=bundle-admin,O=Iket",
				"valid_until":        issuedCert.NotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		}); err != nil {
			t.Fatalf("encode response: %v", err)
		}
	}))
	defer server.Close()

	got, err := enrollWithBundle(context.Background(), enrollmentBundle{
		Token:             "tok-1.secret",
		ServerURL:         "https://gw.example.com:8443",
		EnrollURL:         server.URL + "/api/v1/enroll",
		ClientCN:          "bundle-admin",
		InstanceID:        "iket-prod",
		ServerFingerprint: ca.Fingerprint,
	}, "context-admin")
	if err != nil {
		t.Fatalf("enrollWithBundle returned error: %v", err)
	}
	if !strings.Contains(got.KeyPEM, "RSA PRIVATE KEY") || got.CertPEM != issuedCertPEM || got.CAPEM != ca.PEM {
		t.Fatalf("unexpected enrolled material: %+v", got)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected trust metadata: %+v", got.TrustMetadata)
	}
}

func TestInstallEnrolledCLIContextUsesSDKRegistration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	ctx, err := installEnrolledCLIContext("Remote Prod", enrollmentMaterial{
		CAPEM:   "ca-pem",
		CertPEM: "cert-pem",
		KeyPEM:  "key-pem",
		TrustMetadata: api_client.EnrollmentTrustMetadata{
			InstanceID:        "iket-prod",
			ServerFingerprint: "SHA256:AA:BB:CC",
		},
	}, "https://gateway.example.com:8443", true)
	if err != nil {
		t.Fatalf("installEnrolledCLIContext returned error: %v", err)
	}
	expectedDir := filepath.Join(home, ".iket", "certs", "contexts", "remote-prod")
	if ctx.CAFile != filepath.Join(expectedDir, "ca.crt") {
		t.Fatalf("unexpected CA file: %s", ctx.CAFile)
	}
	if ctx.CertFile != filepath.Join(expectedDir, "client.crt") {
		t.Fatalf("unexpected cert file: %s", ctx.CertFile)
	}
	if ctx.KeyFile != filepath.Join(expectedDir, "client.key") {
		t.Fatalf("unexpected key file: %s", ctx.KeyFile)
	}
	if ctx.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.InstanceID != "iket-prod" || ctx.ServerFingerprint != "sha256:aabbcc" {
		t.Fatalf("unexpected identity metadata: %+v", ctx)
	}
	if got := readTestFile(t, ctx.KeyFile); got != "key-pem" {
		t.Fatalf("unexpected key contents: %q", got)
	}
	if runtime.GOOS != "windows" {
		assertTestFileMode(t, ctx.KeyFile, 0600)
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		t.Fatalf("loadCLIConfig returned error: %v", err)
	}
	if cfg.CurrentContext != "Remote Prod" {
		t.Fatalf("expected active context Remote Prod, got %q", cfg.CurrentContext)
	}
}

func TestEnrollAndInstallCLIContextUsesSDKCombinedFlow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ca := newTestEnrollmentCA(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req api_client.RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "Remote Prod" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		csr := parseClientCSR(t, req.CSRPEM)
		if csr.Subject.CommonName != "bundle-admin" {
			t.Fatalf("expected bundle client_cn in CSR, got %q", csr.Subject.CommonName)
		}
		certPEM := signTestEnrollmentCSR(t, ca, req.CSRPEM, "bundle-admin")
		cert := parseTestEnrollmentCertificate(t, certPEM)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           certPEM,
				"ca_pem":             ca.PEM,
				"server_url":         "https://gw.example.com:8443",
				"subject":            "CN=bundle-admin,O=Iket",
				"valid_until":        cert.NotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		}); err != nil {
			t.Fatalf("encode response: %v", err)
		}
	}))
	defer server.Close()

	ctx, err := enrollAndInstallCLIContext(context.Background(), enrollmentBundle{
		Token:             "tok-1.secret",
		ServerURL:         "https://gw.example.com:8443",
		EnrollURL:         server.URL + "/api/v1/enroll",
		ClientCN:          "bundle-admin",
		InstanceID:        "iket-prod",
		ServerFingerprint: ca.Fingerprint,
	}, "Remote Prod", true, false)
	if err != nil {
		t.Fatalf("enrollAndInstallCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gw.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.InstanceID != "iket-prod" || ctx.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected trust metadata: %+v", ctx)
	}
	if got := readTestFile(t, ctx.KeyFile); !strings.Contains(got, "RSA PRIVATE KEY") {
		t.Fatalf("expected generated private key, got %q", got)
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		t.Fatalf("loadCLIConfig returned error: %v", err)
	}
	if cfg.CurrentContext != "Remote Prod" {
		t.Fatalf("expected enrolled context to be active, got %q", cfg.CurrentContext)
	}
}

func TestEnrollAndInstallCLIContextRejectsExistingWithoutOverwriteBeforeRedeem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := saveContextEntry("Remote Prod", Context{ServerURL: "https://existing.example.com:8443"}, true); err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		t.Fatalf("redeem endpoint should not be called when local context already exists")
	}))
	defer server.Close()

	_, err := enrollAndInstallCLIContext(context.Background(), enrollmentBundle{
		Token:     "tok-1.secret",
		ServerURL: "https://gw.example.com:8443",
		EnrollURL: server.URL + "/api/v1/enroll",
	}, "Remote Prod", true, false)
	if err == nil {
		t.Fatalf("expected existing context rejection")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("redeem endpoint was called despite local preflight failure")
	}
}

func TestEnrollAndInstallCLIContextAllowsExistingWithOverwrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := saveContextEntry("Remote Prod", Context{ServerURL: "https://existing.example.com:8443"}, true); err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}

	ca := newTestEnrollmentCA(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req api_client.RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "Remote Prod" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		certPEM := signTestEnrollmentCSR(t, ca, req.CSRPEM, "Remote Prod")
		cert := parseTestEnrollmentCertificate(t, certPEM)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           certPEM,
				"ca_pem":             ca.PEM,
				"server_url":         "https://gw.example.com:8443",
				"subject":            "CN=Remote Prod,O=Iket",
				"valid_until":        cert.NotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		}); err != nil {
			t.Fatalf("encode response: %v", err)
		}
	}))
	defer server.Close()

	ctx, err := enrollAndInstallCLIContext(context.Background(), enrollmentBundle{
		Token:             "tok-1.secret",
		ServerURL:         "https://gw.example.com:8443",
		EnrollURL:         server.URL + "/api/v1/enroll",
		InstanceID:        "iket-prod",
		ServerFingerprint: ca.Fingerprint,
	}, "Remote Prod", true, true)
	if err != nil {
		t.Fatalf("enrollAndInstallCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gw.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.InstanceID != "iket-prod" || ctx.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected trust metadata: %+v", ctx)
	}
}

func TestEnrollmentServerFingerprintRejectsResponseBundleMismatch(t *testing.T) {
	got, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{ServerFingerprint: " sha256:from-response "},
		enrollmentBundle{ServerFingerprint: "sha256:from-bundle"},
	)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if got != "" {
		t.Fatalf("expected empty fingerprint on mismatch, got %q", got)
	}
}

func TestEnrollmentServerFingerprintUsesResponseMetadata(t *testing.T) {
	got, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{ServerFingerprint: " sha256:from-response "},
		enrollmentBundle{},
	)
	if err != nil {
		t.Fatalf("enrollmentServerFingerprint returned error: %v", err)
	}
	if got != "sha256:from-response" {
		t.Fatalf("expected response fingerprint, got %q", got)
	}
}

func TestEnrollmentServerFingerprintFallsBackToCAPEM(t *testing.T) {
	caPEM, want := testCertificatePEM(t)

	got, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{CAPEM: caPEM},
		enrollmentBundle{},
	)
	if err != nil {
		t.Fatalf("enrollmentServerFingerprint returned error: %v", err)
	}
	if got != want {
		t.Fatalf("expected CA fingerprint %q, got %q", want, got)
	}
}

func TestEnrollmentServerFingerprintFallsBackToBundleCAPEM(t *testing.T) {
	caPEM, want := testCertificatePEM(t)

	got, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{},
		enrollmentBundle{CAPEM: caPEM},
	)
	if err != nil {
		t.Fatalf("enrollmentServerFingerprint returned error: %v", err)
	}
	if got != want {
		t.Fatalf("expected bundle CA fingerprint %q, got %q", want, got)
	}
}

func TestEnrollmentServerFingerprintAcceptsMatchingDeclaredFingerprint(t *testing.T) {
	caPEM, want := testCertificatePEM(t)
	uppercaseFingerprint := "SHA256:" + strings.ToUpper(strings.TrimPrefix(want, "sha256:"))

	got, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{
			CAPEM:             caPEM,
			ServerFingerprint: uppercaseFingerprint,
		},
		enrollmentBundle{},
	)
	if err != nil {
		t.Fatalf("enrollmentServerFingerprint returned error: %v", err)
	}
	if got != want {
		t.Fatalf("expected normalized fingerprint %q, got %q", want, got)
	}
}

func TestEnrollmentServerFingerprintRejectsResponseCAMismatch(t *testing.T) {
	caPEM, want := testCertificatePEM(t)
	badFingerprint := "sha256:" + strings.Repeat("0", sha256.Size*2)
	if badFingerprint == want {
		t.Fatalf("test setup produced matching bad fingerprint")
	}

	_, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{
			CAPEM:             caPEM,
			ServerFingerprint: badFingerprint,
		},
		enrollmentBundle{},
	)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEnrollmentServerFingerprintRejectsBundleCAMismatch(t *testing.T) {
	caPEM, want := testCertificatePEM(t)
	badFingerprint := "sha256:" + strings.Repeat("f", sha256.Size*2)
	if badFingerprint == want {
		t.Fatalf("test setup produced matching bad fingerprint")
	}

	_, err := enrollmentServerFingerprint(
		enrollmentRedeemResponse{},
		enrollmentBundle{
			CAPEM:             caPEM,
			ServerFingerprint: badFingerprint,
		},
	)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEnrollmentInstanceIDUsesResponseMetadata(t *testing.T) {
	got, err := enrollmentInstanceID(
		enrollmentRedeemResponse{InstanceID: "iket-prod"},
		enrollmentBundle{},
	)
	if err != nil {
		t.Fatalf("enrollmentInstanceID returned error: %v", err)
	}
	if got != "iket-prod" {
		t.Fatalf("expected response instance id, got %q", got)
	}
}

func TestEnrollmentInstanceIDFallsBackToBundle(t *testing.T) {
	got, err := enrollmentInstanceID(
		enrollmentRedeemResponse{},
		enrollmentBundle{InstanceID: "iket-prod"},
	)
	if err != nil {
		t.Fatalf("enrollmentInstanceID returned error: %v", err)
	}
	if got != "iket-prod" {
		t.Fatalf("expected bundle instance id, got %q", got)
	}
}

func TestEnrollmentInstanceIDRejectsMismatch(t *testing.T) {
	_, err := enrollmentInstanceID(
		enrollmentRedeemResponse{InstanceID: "iket-staging"},
		enrollmentBundle{InstanceID: "iket-prod"},
	)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "instance_id does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func assertNoEnrollmentTokenOutputTempFiles(t *testing.T, dir, path string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "."+filepath.Base(path)+".tmp-*"))
	if err != nil {
		t.Fatalf("glob token output temp files: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("expected no token output temp files, found %+v", matches)
	}
}

func enrollmentCreateTokenTestServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	expiresAt := time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/v1/enrollment/tokens" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req api_client.CreateEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode create token request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"id":                 "tok-1",
				"name":               req.Name,
				"token":              token,
				"expires_at":         expiresAt,
				"server_url":         req.ServerURL,
				"enroll_url":         req.EnrollURL,
				"client_cn":          req.ClientCN,
				"ca_pem":             "ca-pem",
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		}); err != nil {
			t.Fatalf("encode create token response: %v", err)
		}
	}))
}

func parseClientCSR(t *testing.T, csrPEM string) *x509.CertificateRequest {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatalf("expected CSR PEM block")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("expected CERTIFICATE REQUEST block, got %q", block.Type)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	return csr
}

type testEnrollmentCA struct {
	Key         *rsa.PrivateKey
	Cert        *x509.Certificate
	PEM         string
	Fingerprint string
}

func newTestEnrollmentCA(t *testing.T) testEnrollmentCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate enrollment CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "iket-test-enrollment-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create enrollment CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse enrollment CA certificate: %v", err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return testEnrollmentCA{
		Key:         key,
		Cert:        cert,
		PEM:         caPEM,
		Fingerprint: api_client.CertificatePEMFingerprint(caPEM),
	}
}

func signTestEnrollmentCSR(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string) string {
	t.Helper()
	csr := parseClientCSR(t, csrPEM)
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature failed: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Iket"}},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("create enrollment certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func parseTestEnrollmentCertificate(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatalf("expected certificate PEM block")
	}
	if block.Type != "CERTIFICATE" {
		t.Fatalf("expected CERTIFICATE block, got %q", block.Type)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func testCertificatePEM(t *testing.T) (string, string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "iket-test-ca",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return string(certPEM), "sha256:" + hex.EncodeToString(sum[:])
}
