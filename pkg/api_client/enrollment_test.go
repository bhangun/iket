package api_client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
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
)

func TestCreateEnrollmentTokenTypedResponseCarriesIdentityMetadata(t *testing.T) {
	expiresAt := time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentTokensPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req CreateEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Name != "laptop" || req.TTLMinutes != 30 || req.ClientCN != "laptop-admin" {
			t.Fatalf("unexpected request: %+v", req)
		}
		if req.ServerURL != "https://gw.example.com:8443" || req.EnrollURL != "https://gw.example.com:9443/api/v1/enroll" {
			t.Fatalf("unexpected enrollment URLs: %+v", req)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"id":                 "tok-1",
				"name":               "laptop",
				"token":              "tok-1.secret",
				"expires_at":         expiresAt,
				"server_url":         req.ServerURL,
				"enroll_url":         req.EnrollURL,
				"client_cn":          req.ClientCN,
				"ca_pem":             "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	got, err := client.CreateEnrollmentToken(context.Background(), CreateEnrollmentTokenRequest{
		Name:       "laptop",
		TTLMinutes: 30,
		ServerURL:  "https://gw.example.com:8443",
		EnrollURL:  "https://gw.example.com:9443/api/v1/enroll",
		ClientCN:   "laptop-admin",
	})
	if err != nil {
		t.Fatalf("CreateEnrollmentToken returned error: %v", err)
	}
	if got.ID != "tok-1" || got.Token != "tok-1.secret" {
		t.Fatalf("unexpected token bundle: %+v", got)
	}
	if !got.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("unexpected expires_at: %s", got.ExpiresAt)
	}
	if got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected identity metadata, got %+v", got)
	}
}

func TestCreateEnrollmentTokenRejectsMalformedServerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"id":         "tok-1",
				"name":       "laptop",
				"token":      "tok-1.secret.extra",
				"expires_at": time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC),
			},
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	_, err = client.CreateEnrollmentToken(context.Background(), CreateEnrollmentTokenRequest{Name: "laptop"})
	if err == nil {
		t.Fatalf("expected malformed token error")
	}
	if !strings.Contains(err.Error(), "id.secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInferEnrollmentURL(t *testing.T) {
	tests := []struct {
		name      string
		serverURL string
		want      string
	}{
		{
			name:      "management URL",
			serverURL: "https://gateway.example.com:8443",
			want:      "https://gateway.example.com:9443/api/v1/enroll",
		},
		{
			name:      "IPv6 URL",
			serverURL: "https://[::1]:8443",
			want:      "https://[::1]:9443/api/v1/enroll",
		},
		{
			name:      "invalid URL fallback",
			serverURL: "",
			want:      "https://localhost:9443/api/v1/enroll",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := InferEnrollmentURL(tt.serverURL); got != tt.want {
				t.Fatalf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestCompleteEnrollmentTokenBundleURLs(t *testing.T) {
	tests := []struct {
		name              string
		bundle            EnrollmentTokenBundle
		serverURLOverride string
		enrollURLOverride string
		wantServerURL     string
		wantEnrollURL     string
	}{
		{
			name: "infers enroll URL from bundle server URL",
			bundle: EnrollmentTokenBundle{
				ServerURL: " https://gateway.example.com:8443 ",
			},
			wantServerURL: "https://gateway.example.com:8443",
			wantEnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
		},
		{
			name:              "infers enroll URL from server URL override",
			serverURLOverride: "https://override.example.com:8443",
			wantServerURL:     "https://override.example.com:8443",
			wantEnrollURL:     "https://override.example.com:9443/api/v1/enroll",
		},
		{
			name: "uses explicit enroll URL override",
			bundle: EnrollmentTokenBundle{
				ServerURL: "https://gateway.example.com:8443",
				EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
			},
			enrollURLOverride: " https://custom.example.com/enroll ",
			wantServerURL:     "https://gateway.example.com:8443",
			wantEnrollURL:     "https://custom.example.com/enroll",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := completeEnrollmentTokenBundleURLs(tt.bundle, tt.serverURLOverride, tt.enrollURLOverride)
			if got.ServerURL != tt.wantServerURL || got.EnrollURL != tt.wantEnrollURL {
				t.Fatalf("unexpected URLs: server=%q enroll=%q", got.ServerURL, got.EnrollURL)
			}
		})
	}
}

func TestParseEnrollmentTokenBundleAcceptsWrappedResponse(t *testing.T) {
	expiresAt := time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC)
	data, err := json.Marshal(map[string]any{
		"success": true,
		"data": map[string]any{
			"id":                 "tok-1",
			"name":               "laptop",
			"token":              " tok-1.secret ",
			"expires_at":         expiresAt,
			"server_url":         " https://gw.example.com:8443 ",
			"enroll_url":         " https://gw.example.com:9443/api/v1/enroll ",
			"client_cn":          " laptop-admin ",
			"ca_pem":             "ca-pem",
			"instance_id":        " iket-prod ",
			"server_fingerprint": " sha256:abc123 ",
		},
	})
	if err != nil {
		t.Fatalf("marshal token bundle: %v", err)
	}

	got, err := ParseEnrollmentTokenBundle(data)
	if err != nil {
		t.Fatalf("ParseEnrollmentTokenBundle returned error: %v", err)
	}
	if got.Token != "tok-1.secret" || got.ServerURL != "https://gw.example.com:8443" || got.EnrollURL != "https://gw.example.com:9443/api/v1/enroll" {
		t.Fatalf("unexpected token bundle URLs: %+v", got)
	}
	if got.ClientCN != "laptop-admin" || got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected trimmed metadata, got %+v", got)
	}
	if got.CAPEM != "ca-pem" {
		t.Fatalf("expected ca_pem to be preserved, got %q", got.CAPEM)
	}
	if !got.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("unexpected expires_at: %s", got.ExpiresAt)
	}
}

func TestParseEnrollmentTokenBundleAcceptsDirectBundle(t *testing.T) {
	got, err := ParseEnrollmentTokenBundle([]byte(`{
		"token":"tok-1.secret",
		"server_url":"https://gw.example.com:8443",
		"enroll_url":"https://gw.example.com:9443/api/v1/enroll",
		"instance_id":"iket-prod",
		"server_fingerprint":"sha256:abc123"
	}`))
	if err != nil {
		t.Fatalf("ParseEnrollmentTokenBundle returned error: %v", err)
	}
	if got.Token != "tok-1.secret" || got.ServerURL != "https://gw.example.com:8443" {
		t.Fatalf("unexpected direct bundle: %+v", got)
	}
	if got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected identity metadata, got %+v", got)
	}
}

func TestParseEnrollmentTokenBundleRejectsMissingToken(t *testing.T) {
	_, err := ParseEnrollmentTokenBundle([]byte(`{"data":{"server_url":"https://gw.example.com:8443"}}`))
	if err == nil {
		t.Fatalf("expected missing token error")
	}
	if !strings.Contains(err.Error(), "missing token") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseEnrollmentTokenBundleRejectsMalformedToken(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{name: "missing separator", token: "tok-secret"},
		{name: "extra separator", token: "tok-1.secret.extra"},
		{name: "space in secret", token: "tok-1.sec ret"},
		{name: "path separator", token: "tok/1.secret"},
		{name: "punctuation", token: "tok-1.secret!"},
		{name: "oversized id", token: strings.Repeat("a", maxEnrollmentTokenComponentLength+1) + ".secret"},
		{name: "oversized secret", token: "tok-1." + strings.Repeat("a", maxEnrollmentTokenComponentLength+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"token": tt.token,
				},
			})
			if err != nil {
				t.Fatalf("marshal token bundle: %v", err)
			}

			_, err = ParseEnrollmentTokenBundle(data)
			if err == nil {
				t.Fatalf("expected malformed token error")
			}
			if !strings.Contains(err.Error(), "id.secret") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseEnrollmentTokenBundleRejectsFailedWrapper(t *testing.T) {
	_, err := ParseEnrollmentTokenBundle([]byte(`{"success":false,"error":{"message":"token expired"},"data":{"token":"tok-1.secret"}}`))
	if err == nil {
		t.Fatalf("expected failed wrapper error")
	}
	if !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadEnrollmentTokenBundle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enrollment-token.json")
	if err := os.WriteFile(path, []byte(`{"token":"tok-1.secret","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`), 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}

	got, err := ReadEnrollmentTokenBundle(path)
	if err != nil {
		t.Fatalf("ReadEnrollmentTokenBundle returned error: %v", err)
	}
	if got.Token != "tok-1.secret" || got.EnrollURL != "https://gw.example.com:9443/api/v1/enroll" {
		t.Fatalf("unexpected token bundle: %+v", got)
	}
}

func TestReadEnrollmentTokenBundleRejectsInsecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permission bits are not reliable on Windows")
	}
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	if err := os.WriteFile(path, []byte(`{"token":"tok-1.secret","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`), 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod token bundle: %v", err)
	}

	_, err := ReadEnrollmentTokenBundle(path)
	if err == nil {
		t.Fatalf("expected insecure permission error")
	}
	if !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadEnrollmentTokenBundleRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions require elevated privileges on some Windows systems")
	}
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target-token.json")
	if err := os.WriteFile(targetPath, []byte(`{"token":"tok-1.secret","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`), 0600); err != nil {
		t.Fatalf("write target token bundle: %v", err)
	}
	linkPath := filepath.Join(dir, "enrollment-token.json")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("create token bundle symlink: %v", err)
	}

	_, err := ReadEnrollmentTokenBundle(linkPath)
	if err == nil {
		t.Fatalf("expected symlink rejection")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = ReadEnrollmentTokenBundleWithOptions(linkPath, ReadEnrollmentTokenBundleOptions{
		AllowInsecureFilePermissions: true,
	})
	if err == nil {
		t.Fatalf("expected symlink rejection with insecure permissions allowed")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("unexpected error with insecure permissions allowed: %v", err)
	}
}

func TestReadEnrollmentTokenBundleRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	data := strings.Repeat("x", int(maxEnrollmentTokenBundleFileBytes)+1)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}

	_, err := ReadEnrollmentTokenBundle(path)
	if err == nil {
		t.Fatalf("expected oversized token bundle rejection")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadEnrollmentTokenBundleAllowsExplicitInsecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permission bits are not reliable on Windows")
	}
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	if err := os.WriteFile(path, []byte(`{"token":"tok-1.secret","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`), 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod token bundle: %v", err)
	}

	got, err := ReadEnrollmentTokenBundleWithOptions(path, ReadEnrollmentTokenBundleOptions{
		AllowInsecureFilePermissions: true,
	})
	if err != nil {
		t.Fatalf("ReadEnrollmentTokenBundleWithOptions returned error: %v", err)
	}
	if got.Token != "tok-1.secret" {
		t.Fatalf("unexpected token bundle: %+v", got)
	}
}

func TestGenerateEnrollmentCSRUsesDefaults(t *testing.T) {
	got, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	if !strings.Contains(got.KeyPEM, "RSA PRIVATE KEY") {
		t.Fatalf("expected RSA private key PEM")
	}
	csr := parseEnrollmentCSR(t, got.CSRPEM)
	if csr.Subject.CommonName != "iket" {
		t.Fatalf("expected default common name iket, got %q", csr.Subject.CommonName)
	}
	if len(csr.Subject.Organization) != 1 || csr.Subject.Organization[0] != "Iket" {
		t.Fatalf("expected default organization Iket, got %+v", csr.Subject.Organization)
	}
}

func TestGenerateEnrollmentCSRUsesCustomSubjectAndKeySize(t *testing.T) {
	got, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{
		CommonName:   " laptop-admin ",
		Organization: []string{" Iket ", "", "Platform"},
		RSABits:      2048,
	})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	csr := parseEnrollmentCSR(t, got.CSRPEM)
	if csr.Subject.CommonName != "laptop-admin" {
		t.Fatalf("expected custom common name, got %q", csr.Subject.CommonName)
	}
	if strings.Join(csr.Subject.Organization, ",") != "Iket,Platform" {
		t.Fatalf("expected trimmed organizations, got %+v", csr.Subject.Organization)
	}
}

func TestGenerateEnrollmentCSRRejectsWeakRSAKeySize(t *testing.T) {
	_, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{RSABits: 1024})
	if err == nil {
		t.Fatalf("expected weak key size error")
	}
	if !strings.Contains(err.Error(), "at least 2048") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveEnrollmentTrustMetadataUsesResponseMetadata(t *testing.T) {
	got, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{}, EnrollmentRedeemResponse{
		InstanceID:        " iket-prod ",
		ServerFingerprint: " SHA256:ABC123 ",
	})
	if err != nil {
		t.Fatalf("ResolveEnrollmentTrustMetadata returned error: %v", err)
	}
	if got.InstanceID != "iket-prod" {
		t.Fatalf("expected response instance id, got %q", got.InstanceID)
	}
	if got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected normalized fingerprint, got %q", got.ServerFingerprint)
	}
}

func TestResolveEnrollmentTrustMetadataFallsBackToBundleCAPEM(t *testing.T) {
	caPEM, want := testCertificatePEM(t)

	got, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{
		InstanceID: "iket-prod",
		CAPEM:      caPEM,
	}, EnrollmentRedeemResponse{})
	if err != nil {
		t.Fatalf("ResolveEnrollmentTrustMetadata returned error: %v", err)
	}
	if got.InstanceID != "iket-prod" {
		t.Fatalf("expected bundle instance id, got %q", got.InstanceID)
	}
	if got.ServerFingerprint != want {
		t.Fatalf("expected CA fingerprint %q, got %q", want, got.ServerFingerprint)
	}
}

func TestResolveEnrollmentTrustMetadataRejectsFingerprintMismatch(t *testing.T) {
	caPEM, want := testCertificatePEM(t)
	badFingerprint := "sha256:" + strings.Repeat("0", sha256.Size*2)
	if badFingerprint == want {
		t.Fatalf("test setup produced matching bad fingerprint")
	}

	_, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{
		ServerFingerprint: badFingerprint,
	}, EnrollmentRedeemResponse{
		CAPEM: caPEM,
	})
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveEnrollmentTrustMetadataRejectsInstanceIDMismatch(t *testing.T) {
	_, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{
		InstanceID: "iket-prod",
	}, EnrollmentRedeemResponse{
		InstanceID: "iket-staging",
	})
	if err == nil {
		t.Fatalf("expected instance mismatch error")
	}
	if !strings.Contains(err.Error(), "instance_id does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveEnrollmentTrustMetadataRejectsServerURLMismatch(t *testing.T) {
	_, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{
		ServerURL: "https://gw.example.com:8443",
	}, EnrollmentRedeemResponse{
		ServerURL: "https://evil.example.com:8443",
	})
	if err == nil {
		t.Fatalf("expected server_url mismatch error")
	}
	if !strings.Contains(err.Error(), "server_url does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveEnrollmentTrustMetadataAcceptsEquivalentServerURL(t *testing.T) {
	_, err := ResolveEnrollmentTrustMetadata(EnrollmentTokenBundle{
		ServerURL: " https://gw.example.com:8443 ",
	}, EnrollmentRedeemResponse{
		ServerURL: "https://gw.example.com:8443/",
	})
	if err != nil {
		t.Fatalf("ResolveEnrollmentTrustMetadata returned error: %v", err)
	}
}

func TestListEnrollmentTokensTypedResponseCarriesIdentityMetadata(t *testing.T) {
	createdAt := time.Date(2026, time.June, 2, 10, 0, 0, 0, time.UTC)
	expiresAt := createdAt.Add(15 * time.Minute)
	usedAt := createdAt.Add(5 * time.Minute)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("expected GET, got %s", r.Method)
		}
		if r.URL.Path != enrollmentTokensPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		writeJSON(t, w, map[string]any{
			"tokens": []map[string]any{
				{
					"id":                 "tok-1",
					"name":               "laptop",
					"created_at":         createdAt,
					"expires_at":         expiresAt,
					"used_at":            usedAt,
					"server_url":         "https://gw.example.com:8443",
					"enroll_url":         "https://gw.example.com:9443/api/v1/enroll",
					"client_cn":          "laptop-admin",
					"active":             true,
					"instance_id":        "iket-prod",
					"server_fingerprint": "sha256:abc123",
				},
			},
			"instance_id":        "iket-prod",
			"server_fingerprint": "sha256:abc123",
			"active_count":       1,
			"max_active_allowed": 10,
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	got, err := client.ListEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListEnrollmentTokens returned error: %v", err)
	}
	if got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected top-level identity metadata, got %+v", got)
	}
	if got.ActiveCount != 1 || got.MaxActiveAllowed != 10 {
		t.Fatalf("unexpected token counts: %+v", got)
	}
	if len(got.Tokens) != 1 {
		t.Fatalf("expected one token, got %+v", got.Tokens)
	}
	token := got.Tokens[0]
	if token.ID != "tok-1" || !token.Active {
		t.Fatalf("unexpected token record: %+v", token)
	}
	if token.InstanceID != "iket-prod" || token.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected token identity metadata, got %+v", token)
	}
	if !token.CreatedAt.Equal(createdAt) || !token.ExpiresAt.Equal(expiresAt) || !token.UsedAt.Equal(usedAt) {
		t.Fatalf("unexpected token timestamps: %+v", token)
	}
}

func TestRevokeEnrollmentTokenEscapesTokenID(t *testing.T) {
	var requestURI string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI = r.RequestURI
		if r.Method != http.MethodDelete {
			t.Fatalf("expected DELETE, got %s", r.Method)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"message": "Enrollment token revoked",
			"data": map[string]any{
				"id":   "tok/one two",
				"name": "laptop",
			},
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	got, err := client.RevokeEnrollmentToken(context.Background(), "tok/one two")
	if err != nil {
		t.Fatalf("RevokeEnrollmentToken returned error: %v", err)
	}
	if !strings.HasSuffix(requestURI, "/api/v1/enrollment/tokens/tok%2Fone%20two") {
		t.Fatalf("expected escaped token id in request URI, got %q", requestURI)
	}
	if !got.Success || got.ID != "tok/one two" || got.Name != "laptop" {
		t.Fatalf("unexpected revoke response: %+v", got)
	}
}

func TestRedeemEnrollmentTokenAtUsesProvidedEnrollURL(t *testing.T) {
	validUntil := time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/custom/enroll" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.CSRPEM != "csr-pem" || req.ServerURL != "https://gw.example.com:8443" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		writeJSON(t, w, map[string]any{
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
		})
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: "https://unused.example.com"})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	got, err := client.RedeemEnrollmentTokenAt(context.Background(), server.URL+"/custom/enroll", RedeemEnrollmentTokenRequest{
		Token:     "tok-1.secret",
		CSRPEM:    "csr-pem",
		ServerURL: "https://gw.example.com:8443",
	})
	if err != nil {
		t.Fatalf("RedeemEnrollmentTokenAt returned error: %v", err)
	}
	if got.CertPEM != "cert-pem" || got.CAPEM != "ca-pem" {
		t.Fatalf("unexpected certificates: %+v", got)
	}
	if !got.ValidUntil.Equal(validUntil) {
		t.Fatalf("unexpected valid_until: %s", got.ValidUntil)
	}
	if got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("expected identity metadata, got %+v", got)
	}
}

func TestRedeemEnrollmentTokenAtRejectsMalformedTokenBeforeRequest(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		t.Fatalf("server should not be called for malformed enrollment token")
	}))
	defer server.Close()

	client, err := New(Options{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	_, err = client.RedeemEnrollmentTokenAt(context.Background(), server.URL+"/custom/enroll", RedeemEnrollmentTokenRequest{
		Token:  "tok-1.secret.extra",
		CSRPEM: "csr-pem",
	})
	if err == nil {
		t.Fatalf("expected malformed token error")
	}
	if called {
		t.Fatalf("server was called despite malformed enrollment token")
	}
	if !strings.Contains(err.Error(), "id.secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRedeemEnrollmentTokenBundleRedeemsAndVerifiesTrustMetadata(t *testing.T) {
	validUntil := time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "dashboard-admin" || req.CSRPEM != "csr-pem" || req.ServerURL != "https://gw.example.com:8443" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         req.ServerURL,
				"subject":            "CN=dashboard-admin,O=Iket",
				"valid_until":        validUntil,
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()

	got, err := RedeemEnrollmentTokenBundle(context.Background(), RedeemEnrollmentTokenBundleRequest{
		Bundle: EnrollmentTokenBundle{
			Token:             " tok-1.secret ",
			ServerURL:         "https://gw.example.com:8443",
			EnrollURL:         server.URL + enrollmentRedeemPath,
			InstanceID:        "iket-prod",
			ServerFingerprint: "sha256:abc123",
		},
		Name:   "dashboard-admin",
		CSRPEM: "csr-pem",
	})
	if err != nil {
		t.Fatalf("RedeemEnrollmentTokenBundle returned error: %v", err)
	}
	if got.Response.CertPEM != "cert-pem" || got.Response.CAPEM != "ca-pem" {
		t.Fatalf("unexpected certificates: %+v", got.Response)
	}
	if !got.Response.ValidUntil.Equal(validUntil) {
		t.Fatalf("unexpected valid_until: %s", got.Response.ValidUntil)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("unexpected trust metadata: %+v", got.TrustMetadata)
	}
}

func TestRedeemEnrollmentTokenBundleUsesRequestURLOverrides(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.CSRPEM != "csr-pem" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		if req.ServerURL != "https://override.example.com:8443" {
			t.Fatalf("expected server URL override, got %q", req.ServerURL)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         req.ServerURL,
				"subject":            "CN=file-admin,O=Iket",
				"valid_until":        time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC),
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()

	got, err := RedeemEnrollmentTokenBundle(context.Background(), RedeemEnrollmentTokenBundleRequest{
		Bundle: EnrollmentTokenBundle{
			Token: "tok-1.secret",
		},
		ServerURL: "https://override.example.com:8443",
		EnrollURL: server.URL + enrollmentRedeemPath,
		CSRPEM:    "csr-pem",
	})
	if err != nil {
		t.Fatalf("RedeemEnrollmentTokenBundle returned error: %v", err)
	}
	if got.Response.ServerURL != "https://override.example.com:8443" {
		t.Fatalf("unexpected response server URL: %q", got.Response.ServerURL)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("unexpected trust metadata: %+v", got.TrustMetadata)
	}
}

func TestRedeemEnrollmentTokenBundleRejectsLocalTrustMismatchBeforeRequest(t *testing.T) {
	caPEM, want := testCertificatePEM(t)
	badFingerprint := "sha256:" + strings.Repeat("0", sha256.Size*2)
	if badFingerprint == want {
		t.Fatalf("test setup produced matching bad fingerprint")
	}
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		t.Fatalf("server should not be called for local trust mismatch")
	}))
	defer server.Close()

	_, err := RedeemEnrollmentTokenBundle(context.Background(), RedeemEnrollmentTokenBundleRequest{
		Bundle: EnrollmentTokenBundle{
			Token:             "tok-1.secret",
			EnrollURL:         server.URL + enrollmentRedeemPath,
			CAPEM:             caPEM,
			ServerFingerprint: badFingerprint,
		},
		CSRPEM: "csr-pem",
	})
	if err == nil {
		t.Fatalf("expected local trust mismatch")
	}
	if called {
		t.Fatalf("server was called despite local trust mismatch")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRedeemEnrollmentTokenBundleRejectsResponseServerURLMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.ServerURL != "https://gw.example.com:8443" {
			t.Fatalf("unexpected server URL: %q", req.ServerURL)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         "https://evil.example.com:8443",
				"subject":            "CN=file-admin,O=Iket",
				"valid_until":        time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC),
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()

	_, err := RedeemEnrollmentTokenBundle(context.Background(), RedeemEnrollmentTokenBundleRequest{
		Bundle: EnrollmentTokenBundle{
			Token:             "tok-1.secret",
			ServerURL:         "https://gw.example.com:8443",
			EnrollURL:         server.URL + enrollmentRedeemPath,
			InstanceID:        "iket-prod",
			ServerFingerprint: "sha256:abc123",
		},
		CSRPEM: "csr-pem",
	})
	if err == nil {
		t.Fatalf("expected server_url mismatch error")
	}
	if !strings.Contains(err.Error(), "server_url does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRedeemEnrollmentTokenBundleFromFileReadsBundleAndOverridesServerURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "file-admin" || req.CSRPEM != "csr-pem" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		if req.ServerURL != "https://override.example.com:8443" {
			t.Fatalf("expected server URL override, got %q", req.ServerURL)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         req.ServerURL,
				"subject":            "CN=file-admin,O=Iket",
				"valid_until":        time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC),
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "enrollment-token.json")
	data, err := json.Marshal(map[string]any{
		"success": true,
		"data": map[string]any{
			"token":              "tok-1.secret",
			"server_url":         "https://bundle.example.com:8443",
			"enroll_url":         server.URL + enrollmentRedeemPath,
			"instance_id":        "iket-prod",
			"server_fingerprint": "sha256:abc123",
		},
	})
	if err != nil {
		t.Fatalf("marshal token bundle: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}

	got, err := RedeemEnrollmentTokenBundleFromFile(context.Background(), RedeemEnrollmentTokenBundleFromFileRequest{
		Path:      path,
		ServerURL: "https://override.example.com:8443",
		Name:      "file-admin",
		CSRPEM:    "csr-pem",
	})
	if err != nil {
		t.Fatalf("RedeemEnrollmentTokenBundleFromFile returned error: %v", err)
	}
	if got.Response.ServerURL != "https://override.example.com:8443" {
		t.Fatalf("unexpected response server URL: %q", got.Response.ServerURL)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("unexpected trust metadata: %+v", got.TrustMetadata)
	}
}

func TestEnrollFromTokenBundleFileGeneratesKeyCSRAndReturnsMaterial(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	var issuedCertPEM string
	var issuedCertNotAfter time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "material-admin" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		csr := parseEnrollmentCSR(t, req.CSRPEM)
		if csr.Subject.CommonName != "bundle-admin" {
			t.Fatalf("expected bundle client_cn in CSR, got %q", csr.Subject.CommonName)
		}
		issuedCertPEM = signTestEnrollmentCSR(t, ca, req.CSRPEM, "bundle-admin")
		issuedCert := parseTestEnrollmentCertificate(t, issuedCertPEM)
		issuedCertNotAfter = issuedCert.NotAfter
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           issuedCertPEM,
				"ca_pem":             ca.PEM,
				"server_url":         "https://gw.example.com:8443",
				"subject":            "CN=bundle-admin,O=Iket",
				"valid_until":        issuedCertNotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		})
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	data, err := json.Marshal(map[string]any{
		"data": map[string]any{
			"token":              "tok-1.secret",
			"server_url":         "https://gw.example.com:8443",
			"enroll_url":         server.URL + enrollmentRedeemPath,
			"client_cn":          "bundle-admin",
			"instance_id":        "iket-prod",
			"server_fingerprint": ca.Fingerprint,
		},
	})
	if err != nil {
		t.Fatalf("marshal token bundle: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}

	got, err := EnrollFromTokenBundleFile(context.Background(), EnrollFromTokenBundleFileRequest{
		Path:    path,
		Name:    "material-admin",
		RSABits: 2048,
	})
	if err != nil {
		t.Fatalf("EnrollFromTokenBundleFile returned error: %v", err)
	}
	if !strings.Contains(got.KeyPEM, "RSA PRIVATE KEY") || !strings.Contains(got.CSRPEM, "CERTIFICATE REQUEST") {
		t.Fatalf("expected generated key and CSR PEM")
	}
	if got.CertPEM != issuedCertPEM || got.CAPEM != ca.PEM {
		t.Fatalf("unexpected certificate material: %+v", got)
	}
	if got.ServerURL != "https://gw.example.com:8443" || got.Subject != "CN=bundle-admin,O=Iket" || !got.ValidUntil.Equal(issuedCertNotAfter) {
		t.Fatalf("unexpected enrollment material metadata: %+v", got)
	}
	if got.TrustMetadata.InstanceID != "iket-prod" || got.TrustMetadata.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected trust metadata: %+v", got.TrustMetadata)
	}
}

func TestVerifyEnrolledClientCertificateRejectsKeyMismatch(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "expected-admin", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	otherCSR, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "other-admin", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR other returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, otherCSR.CSRPEM, "other-admin")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected key mismatch error")
	}
	if !strings.Contains(err.Error(), "public key does not match generated private key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsUntrustedCA(t *testing.T) {
	signingCA := newTestEnrollmentCA(t)
	responseCA := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, signingCA, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   responseCA.PEM,
	})
	if err == nil {
		t.Fatalf("expected CA verification error")
	}
	if !strings.Contains(err.Error(), "verify enrollment response cert_pem against ca_pem") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsExtraCertPEMBlock(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM + "\n" + ca.PEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected extra cert_pem block rejection")
	}
	if !strings.Contains(err.Error(), "cert_pem must contain exactly one certificate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsExtraCAPEMBlock(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM + "\n" + ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected extra ca_pem block rejection")
	}
	if !strings.Contains(err.Error(), "ca_pem must contain exactly one certificate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsNonCACAPEM(t *testing.T) {
	responseCA := newTestEnrollmentCAWithProfile(t, false, x509.KeyUsageDigitalSignature)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, responseCA, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   responseCA.PEM,
	})
	if err == nil {
		t.Fatalf("expected non-CA ca_pem rejection")
	}
	if !strings.Contains(err.Error(), "ca_pem must be a CA certificate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsCAPEMWithoutCertSign(t *testing.T) {
	responseCA := newTestEnrollmentCAWithProfile(t, true, x509.KeyUsageDigitalSignature)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, responseCA, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   responseCA.PEM,
	})
	if err == nil {
		t.Fatalf("expected ca_pem key usage rejection")
	}
	if !strings.Contains(err.Error(), "ca_pem must be allowed to sign certificates") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsExpiredCAPEM(t *testing.T) {
	responseCA := newTestEnrollmentCAWithProfileAndValidity(
		t,
		true,
		x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature,
		time.Now().Add(-2*time.Hour),
		time.Now().Add(-time.Hour),
	)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, responseCA, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   responseCA.PEM,
	})
	if err == nil {
		t.Fatalf("expected expired ca_pem rejection")
	}
	if !strings.Contains(err.Error(), "ca_pem is expired") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsNotYetValidCAPEM(t *testing.T) {
	responseCA := newTestEnrollmentCAWithProfileAndValidity(
		t,
		true,
		x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature,
		time.Now().Add(time.Hour),
		time.Now().Add(2*time.Hour),
	)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, responseCA, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   responseCA.PEM,
	})
	if err == nil {
		t.Fatalf("expected not-yet-valid ca_pem rejection")
	}
	if !strings.Contains(err.Error(), "ca_pem is not valid yet") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsExpiredCertificate(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithValidity(t, ca, csr.CSRPEM, "remote-prod", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected expired certificate error")
	}
	if !strings.Contains(err.Error(), "verify enrollment response cert_pem against ca_pem") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsCACertificate(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithProfile(t, ca, csr.CSRPEM, "remote-prod", true, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageCertSign)

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected CA certificate rejection")
	}
	if !strings.Contains(err.Error(), "not a CA certificate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsCertificateSigningKeyUsage(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithProfile(t, ca, csr.CSRPEM, "remote-prod", false, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageCertSign)

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected certificate signing key usage rejection")
	}
	if !strings.Contains(err.Error(), "must not be allowed to sign certificates") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsMissingDigitalSignatureKeyUsage(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithProfile(t, ca, csr.CSRPEM, "remote-prod", false, x509.KeyUsageKeyEncipherment)

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected missing digital signature key usage rejection")
	}
	if !strings.Contains(err.Error(), "client authentication handshakes") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsMissingClientAuthEKU(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithExtendedKeyUsage(t, ca, csr.CSRPEM, "remote-prod", nil)

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected missing clientAuth EKU rejection")
	}
	if !strings.Contains(err.Error(), "client authentication extended key usage") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsServerOnlyEKU(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSRWithExtendedKeyUsage(t, ca, csr.CSRPEM, "remote-prod", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
	})
	if err == nil {
		t.Fatalf("expected server-only EKU rejection")
	}
	if !strings.Contains(err.Error(), "client authentication extended key usage") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsSubjectMismatch(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, csr.CSRPEM, "remote-prod")

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM: certPEM,
		CAPEM:   ca.PEM,
		Subject: "CN=other-admin,O=Iket",
	})
	if err == nil {
		t.Fatalf("expected subject mismatch error")
	}
	if !strings.Contains(err.Error(), "subject does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyEnrolledClientCertificateRejectsValidUntilMismatch(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, csr.CSRPEM, "remote-prod")
	cert := parseTestEnrollmentCertificate(t, certPEM)

	_, err = verifyEnrolledClientCertificate(csr, EnrollmentRedeemResponse{
		CertPEM:    certPEM,
		CAPEM:      ca.PEM,
		Subject:    cert.Subject.String(),
		ValidUntil: cert.NotAfter.Add(time.Hour),
	})
	if err == nil {
		t.Fatalf("expected valid_until mismatch error")
	}
	if !strings.Contains(err.Error(), "valid_until does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEnrolledClientMaterialNormalizesVerifiedResponseMetadata(t *testing.T) {
	ca := newTestEnrollmentCA(t)
	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{CommonName: "remote-prod", RSABits: 2048})
	if err != nil {
		t.Fatalf("GenerateEnrollmentCSR returned error: %v", err)
	}
	certPEM := signTestEnrollmentCSR(t, ca, csr.CSRPEM, "remote-prod")
	cert := parseTestEnrollmentCertificate(t, certPEM)

	got := enrolledClientMaterial(csr, RedeemEnrollmentTokenBundleResult{
		Response: EnrollmentRedeemResponse{
			CertPEM:   certPEM,
			CAPEM:     ca.PEM,
			ServerURL: "https://gw.example.com:8443",
		},
		TrustMetadata: EnrollmentTrustMetadata{
			InstanceID:        "iket-prod",
			ServerFingerprint: ca.Fingerprint,
		},
	}, EnrollmentTokenBundle{
		ServerURL: "https://bundle.example.com:8443",
	}, cert)

	if got.Subject != cert.Subject.String() || !got.ValidUntil.Equal(cert.NotAfter) {
		t.Fatalf("expected certificate-derived material metadata, got %+v", got)
	}
	if got.Response.Subject != cert.Subject.String() || !got.Response.ValidUntil.Equal(cert.NotAfter) {
		t.Fatalf("expected normalized embedded response metadata, got %+v", got.Response)
	}
	if got.Response.ServerURL != "https://gw.example.com:8443" {
		t.Fatalf("unexpected response server URL: %q", got.Response.ServerURL)
	}
	if got.ServerURL != "https://bundle.example.com:8443" {
		t.Fatalf("expected bundle server URL to remain authoritative, got %q", got.ServerURL)
	}
}

func TestEnrollAndInstallCLIContextFromTokenBundleFileRedeemsPersistsAndRegisters(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ca := newTestEnrollmentCA(t)
	var issuedCertPEM string
	var issuedCertNotAfter time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "remote-prod" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		if req.ServerURL != "https://override.example.com:8443" {
			t.Fatalf("expected server URL override, got %q", req.ServerURL)
		}
		csr := parseEnrollmentCSR(t, req.CSRPEM)
		if csr.Subject.CommonName != "bundle-admin" {
			t.Fatalf("expected bundle client_cn in CSR, got %q", csr.Subject.CommonName)
		}
		issuedCertPEM = signTestEnrollmentCSR(t, ca, req.CSRPEM, "bundle-admin")
		issuedCert := parseTestEnrollmentCertificate(t, issuedCertPEM)
		issuedCertNotAfter = issuedCert.NotAfter
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           issuedCertPEM,
				"ca_pem":             ca.PEM,
				"server_url":         req.ServerURL,
				"subject":            "CN=bundle-admin,O=Iket",
				"valid_until":        issuedCertNotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		})
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	data, err := json.Marshal(map[string]any{
		"success": true,
		"data": map[string]any{
			"token":              "tok-1.secret",
			"server_url":         "https://bundle.example.com:8443",
			"enroll_url":         server.URL + enrollmentRedeemPath,
			"client_cn":          "bundle-admin",
			"instance_id":        "iket-prod",
			"server_fingerprint": ca.Fingerprint,
		},
	})
	if err != nil {
		t.Fatalf("marshal token bundle: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write token bundle: %v", err)
	}

	got, err := EnrollAndInstallCLIContextFromTokenBundleFile(context.Background(), EnrollAndInstallCLIContextFromTokenBundleFileRequest{
		Path:      path,
		Name:      "remote-prod",
		ServerURL: "https://override.example.com:8443",
		Activate:  true,
		Overwrite: true,
		RSABits:   2048,
	})
	if err != nil {
		t.Fatalf("EnrollAndInstallCLIContextFromTokenBundleFile returned error: %v", err)
	}
	if got.Material.Subject != "CN=bundle-admin,O=Iket" || !got.Material.ValidUntil.Equal(issuedCertNotAfter) {
		t.Fatalf("unexpected enrolled material metadata: %+v", got.Material)
	}
	if got.Name != "remote-prod" || got.Context.ServerURL != "https://override.example.com:8443" {
		t.Fatalf("unexpected installed context: %+v", got)
	}
	if got.Context.InstanceID != "iket-prod" || got.Context.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected installed trust metadata: %+v", got.Context)
	}
	assertFileContents(t, got.Files.KeyFile, got.Material.KeyPEM)
	assertFileContents(t, got.Files.CertFile, issuedCertPEM)
	assertFileContents(t, got.Files.CAFile, ca.PEM)
	if runtime.GOOS != "windows" {
		assertFileMode(t, got.Files.KeyFile, 0600)
		assertFileMode(t, got.ConfigPath, 0600)
	}

	loaded, err := LoadCLIContext("remote-prod")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if loaded.ServerURL != "https://override.example.com:8443" || loaded.KeyFile != got.Files.KeyFile {
		t.Fatalf("unexpected loaded context: %+v", loaded)
	}
}

func TestEnrollAndInstallCLIContextUsesEnrollURLOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ca := newTestEnrollmentCA(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.Name != "remote-prod" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		if req.ServerURL != "https://gateway.example.com:8443" {
			t.Fatalf("unexpected server URL: %q", req.ServerURL)
		}
		certPEM := signTestEnrollmentCSR(t, ca, req.CSRPEM, "remote-prod")
		cert := parseTestEnrollmentCertificate(t, certPEM)
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           certPEM,
				"ca_pem":             ca.PEM,
				"server_url":         req.ServerURL,
				"subject":            "CN=remote-prod,O=Iket",
				"valid_until":        cert.NotAfter,
				"instance_id":        "iket-prod",
				"server_fingerprint": ca.Fingerprint,
			},
		})
	}))
	defer server.Close()

	got, err := EnrollAndInstallCLIContext(context.Background(), EnrollAndInstallCLIContextRequest{
		Bundle: EnrollmentTokenBundle{
			Token:             "tok-1.secret",
			ServerURL:         "https://gateway.example.com:8443",
			ServerFingerprint: ca.Fingerprint,
		},
		Name:      "remote-prod",
		EnrollURL: server.URL + enrollmentRedeemPath,
		Overwrite: true,
		RSABits:   2048,
	})
	if err != nil {
		t.Fatalf("EnrollAndInstallCLIContext returned error: %v", err)
	}
	if got.Context.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected context server URL: %q", got.Context.ServerURL)
	}
	if got.Context.InstanceID != "iket-prod" || got.Context.ServerFingerprint != ca.Fingerprint {
		t.Fatalf("unexpected trust metadata: %+v", got.Context)
	}
}

func TestEnrollAndInstallCLIContextRejectsExistingContextBeforeRedeem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "remote-prod",
		Context: CLIContext{
			ServerURL: "https://existing.example.com:8443",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		t.Fatalf("redeem endpoint should not be called when local context already exists")
	}))
	defer server.Close()

	_, err := EnrollAndInstallCLIContext(context.Background(), EnrollAndInstallCLIContextRequest{
		Bundle: EnrollmentTokenBundle{
			Token:     "tok-1.secret",
			ServerURL: "https://gateway.example.com:8443",
			EnrollURL: server.URL + enrollmentRedeemPath,
		},
		Name: "remote-prod",
	})
	if err == nil {
		t.Fatalf("expected existing context error")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("redeem endpoint was called despite local preflight failure")
	}
}

func TestEnrollAndInstallCLIContextRejectsMissingServerURLBeforeRedeem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		t.Fatalf("redeem endpoint should not be called when server_url is missing")
	}))
	defer server.Close()

	_, err := EnrollAndInstallCLIContext(context.Background(), EnrollAndInstallCLIContextRequest{
		Bundle: EnrollmentTokenBundle{
			Token:     "tok-1.secret",
			EnrollURL: server.URL + enrollmentRedeemPath,
		},
		Name:      "remote-prod",
		Overwrite: true,
	})
	if err == nil {
		t.Fatalf("expected missing server_url error")
	}
	if !strings.Contains(err.Error(), "server_url") {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("redeem endpoint was called despite local preflight failure")
	}
}

func TestWriteEnrolledClientMaterialWritesStrictPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "material")
	written, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Dir: dir,
		Material: EnrolledClientMaterial{
			CAPEM:   "ca-pem",
			CertPEM: "cert-pem",
			KeyPEM:  "key-pem",
		},
	})
	if err != nil {
		t.Fatalf("WriteEnrolledClientMaterial returned error: %v", err)
	}
	if written.Dir != dir {
		t.Fatalf("unexpected material dir: %s", written.Dir)
	}
	assertFileContents(t, written.CAFile, "ca-pem")
	assertFileContents(t, written.CertFile, "cert-pem")
	assertFileContents(t, written.KeyFile, "key-pem")
	assertNoTempFiles(t, written.Dir)

	if runtime.GOOS == "windows" {
		return
	}
	assertFileMode(t, written.Dir, 0700)
	assertFileMode(t, written.CAFile, 0644)
	assertFileMode(t, written.CertFile, 0644)
	assertFileMode(t, written.KeyFile, 0600)
}

func TestWriteEnrolledClientMaterialRejectsSymlinkDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions require elevated privileges on some Windows systems")
	}
	root := t.TempDir()
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatalf("mkdir target dir: %v", err)
	}
	linkDir := filepath.Join(root, "material-link")
	if err := os.Symlink(targetDir, linkDir); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	_, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Dir: linkDir,
		Material: EnrolledClientMaterial{
			CAPEM:   "ca-pem",
			CertPEM: "cert-pem",
			KeyPEM:  "key-pem",
		},
	})
	if err == nil {
		t.Fatalf("expected symlink directory rejection")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWriteEnrolledClientMaterialRejectsOverwriteByDefault(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "client.key"), []byte("old-key"), 0600); err != nil {
		t.Fatalf("write existing key: %v", err)
	}

	_, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Dir: dir,
		Material: EnrolledClientMaterial{
			CAPEM:   "ca-pem",
			CertPEM: "cert-pem",
			KeyPEM:  "new-key",
		},
	})
	if err == nil {
		t.Fatalf("expected overwrite rejection")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
	assertFileContents(t, filepath.Join(dir, "client.key"), "old-key")
}

func TestWriteEnrolledClientMaterialAllowsExplicitOverwrite(t *testing.T) {
	dir := t.TempDir()
	for name, contents := range map[string]string{
		"ca.crt":     "old-ca",
		"client.crt": "old-cert",
		"client.key": "old-key",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	written, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Dir:       dir,
		Overwrite: true,
		Material: EnrolledClientMaterial{
			CAPEM:   "new-ca",
			CertPEM: "new-cert",
			KeyPEM:  "new-key",
		},
	})
	if err != nil {
		t.Fatalf("WriteEnrolledClientMaterial returned error: %v", err)
	}
	assertFileContents(t, written.CAFile, "new-ca")
	assertFileContents(t, written.CertFile, "new-cert")
	assertFileContents(t, written.KeyFile, "new-key")
	if runtime.GOOS != "windows" {
		assertFileMode(t, written.KeyFile, 0600)
	}
}

func TestWriteEnrolledClientMaterialRejectsPathFileName(t *testing.T) {
	_, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Dir:         t.TempDir(),
		KeyFileName: "../client.key",
		Material: EnrolledClientMaterial{
			CAPEM:   "ca-pem",
			CertPEM: "cert-pem",
			KeyPEM:  "key-pem",
		},
	})
	if err == nil {
		t.Fatalf("expected path file name rejection")
	}
	if !strings.Contains(err.Error(), "must not include a path") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRedeemEnrollmentTokenRequiresTokenAndCSR(t *testing.T) {
	client, err := New(Options{BaseURL: "https://gw.example.com"})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	if _, err := client.RedeemEnrollmentToken(context.Background(), RedeemEnrollmentTokenRequest{CSRPEM: "csr-pem"}); err == nil {
		t.Fatalf("expected missing token error")
	}
	if _, err := client.RedeemEnrollmentToken(context.Background(), RedeemEnrollmentTokenRequest{Token: "tok-1.secret"}); err == nil {
		t.Fatalf("expected missing csr_pem error")
	}
}

func TestNewEnrollmentClientRedeemsWithBundleCA(t *testing.T) {
	validUntil := time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enrollmentRedeemPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		var req RedeemEnrollmentTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if req.Token != "tok-1.secret" || req.CSRPEM != "csr-pem" {
			t.Fatalf("unexpected redeem request: %+v", req)
		}
		writeJSON(t, w, map[string]any{
			"success": true,
			"data": map[string]any{
				"cert_pem":           "cert-pem",
				"ca_pem":             "ca-pem",
				"server_url":         "https://gw.example.com:8443",
				"subject":            "CN=laptop-admin,O=Iket",
				"valid_until":        validUntil,
				"instance_id":        "iket-prod",
				"server_fingerprint": "sha256:abc123",
			},
		})
	}))
	defer server.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))

	client, err := NewEnrollmentClient(EnrollmentClientOptions{
		EnrollURL: server.URL + enrollmentRedeemPath,
		CAPEM:     caPEM,
	})
	if err != nil {
		t.Fatalf("NewEnrollmentClient returned error: %v", err)
	}

	got, err := client.RedeemEnrollmentTokenAt(context.Background(), server.URL+enrollmentRedeemPath, RedeemEnrollmentTokenRequest{
		Token:  "tok-1.secret",
		CSRPEM: "csr-pem",
	})
	if err != nil {
		t.Fatalf("RedeemEnrollmentTokenAt returned error: %v", err)
	}
	if got.CertPEM != "cert-pem" || got.InstanceID != "iket-prod" || got.ServerFingerprint != "sha256:abc123" {
		t.Fatalf("unexpected redeem response: %+v", got)
	}
	if !got.ValidUntil.Equal(validUntil) {
		t.Fatalf("unexpected valid_until: %s", got.ValidUntil)
	}
}

func TestNewEnrollmentClientRejectsInvalidTrustInputs(t *testing.T) {
	if _, err := NewEnrollmentClient(EnrollmentClientOptions{}); err == nil {
		t.Fatalf("expected missing enroll URL error")
	}
	if _, err := NewEnrollmentClient(EnrollmentClientOptions{EnrollURL: "/api/v1/enroll"}); err == nil {
		t.Fatalf("expected relative enroll URL error")
	}
	if _, err := NewEnrollmentClient(EnrollmentClientOptions{EnrollURL: "ftp://gw.example.com/api/v1/enroll"}); err == nil {
		t.Fatalf("expected unsupported scheme error")
	}
	if _, err := NewEnrollmentClient(EnrollmentClientOptions{
		EnrollURL: "https://gw.example.com/api/v1/enroll",
		CAPEM:     "not pem",
	}); err == nil {
		t.Fatalf("expected invalid ca_pem error")
	}
}

func parseEnrollmentCSR(t *testing.T, csrPEM string) *x509.CertificateRequest {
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
	return newTestEnrollmentCAWithProfile(t, true, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature)
}

func newTestEnrollmentCAWithProfile(t *testing.T, isCA bool, keyUsage x509.KeyUsage) testEnrollmentCA {
	t.Helper()
	return newTestEnrollmentCAWithProfileAndValidity(t, isCA, keyUsage, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func newTestEnrollmentCAWithProfileAndValidity(t *testing.T, isCA bool, keyUsage x509.KeyUsage, notBefore time.Time, notAfter time.Time) testEnrollmentCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Iket Test Enrollment CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		KeyUsage:              keyUsage,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return testEnrollmentCA{
		Key:         key,
		Cert:        cert,
		PEM:         caPEM,
		Fingerprint: certificatePEMFingerprint(caPEM),
	}
}

func signTestEnrollmentCSR(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string) string {
	t.Helper()
	return signTestEnrollmentCSRWithValidity(t, ca, csrPEM, commonName, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

func signTestEnrollmentCSRWithValidity(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string, notBefore time.Time, notAfter time.Time) string {
	t.Helper()
	return signTestEnrollmentCSRWithProfileAndValidity(
		t,
		ca,
		csrPEM,
		commonName,
		false,
		x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,
		notBefore,
		notAfter,
	)
}

func signTestEnrollmentCSRWithProfile(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string, isCA bool, keyUsage x509.KeyUsage) string {
	t.Helper()
	return signTestEnrollmentCSRWithProfileAndValidity(t, ca, csrPEM, commonName, isCA, keyUsage, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

func signTestEnrollmentCSRWithProfileAndValidity(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string, isCA bool, keyUsage x509.KeyUsage, notBefore time.Time, notAfter time.Time) string {
	t.Helper()
	return signTestEnrollmentCSRWithProfileValidityAndExtendedKeyUsage(
		t,
		ca,
		csrPEM,
		commonName,
		isCA,
		keyUsage,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore,
		notAfter,
	)
}

func signTestEnrollmentCSRWithExtendedKeyUsage(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string, extKeyUsage []x509.ExtKeyUsage) string {
	t.Helper()
	return signTestEnrollmentCSRWithProfileValidityAndExtendedKeyUsage(
		t,
		ca,
		csrPEM,
		commonName,
		false,
		x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,
		extKeyUsage,
		time.Now().Add(-time.Minute),
		time.Now().Add(time.Hour),
	)
}

func signTestEnrollmentCSRWithProfileValidityAndExtendedKeyUsage(t *testing.T, ca testEnrollmentCA, csrPEM string, commonName string, isCA bool, keyUsage x509.KeyUsage, extKeyUsage []x509.ExtKeyUsage, notBefore time.Time, notAfter time.Time) string {
	t.Helper()
	csr := parseEnrollmentCSR(t, csrPEM)
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature failed: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Iket"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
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

func writeJSON(t *testing.T, w http.ResponseWriter, payload any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode response: %v", err)
	}
}

func assertFileContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("unexpected contents for %s: %q", path, string(data))
	}
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("unexpected mode for %s: got %04o, want %04o", path, got, want)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("unexpected temporary file left behind: %s", entry.Name())
		}
	}
}
