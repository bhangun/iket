package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/authcontext"
	jwtlib "github.com/golang-jwt/jwt/v4"
)

func TestJWTPluginPublishesTypedRolesContext(t *testing.T) {
	plugin := &JWTPlugin{}
	if err := plugin.Initialize(map[string]interface{}{
		"enabled": true,
		"secret":  "secret",
	}); err != nil {
		t.Fatalf("failed to initialize jwt plugin: %v", err)
	}
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, Claims{
		UserID:   "user-a",
		Username: "alice",
		Email:    "alice@example.test",
		Roles:    []string{"admin", "reader"},
		Custom:   map[string]string{"tenant": "tenant-a"},
		RegisteredClaims: jwtlib.RegisteredClaims{
			Issuer:    "issuer-a",
			Subject:   "subject-a",
			Audience:  jwtlib.ClaimStrings{"audience-a"},
			ExpiresAt: jwtlib.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwtlib.NewNumericDate(time.Now().Add(-time.Minute)),
		},
	})
	tokenString, err := token.SignedString([]byte("secret"))
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	resp := httptest.NewRecorder()
	plugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		roles, ok := authcontext.Roles(r.Context())
		if !ok || !reflect.DeepEqual(roles, []string{"admin", "reader"}) {
			t.Fatalf("expected typed roles, got %+v ok=%v", roles, ok)
		}
		if got := r.Context().Value("roles"); !reflect.DeepEqual(got, []string{"admin", "reader"}) {
			t.Fatalf("expected legacy roles, got %+v", got)
		}
		principal, ok := authcontext.PrincipalFromContext(r.Context())
		if !ok {
			t.Fatalf("expected typed principal")
		}
		if principal.Source != "jwt" || principal.Subject != "subject-a" || principal.UserID != "user-a" {
			t.Fatalf("unexpected typed principal identity: %+v", principal)
		}
		if principal.Username != "alice" || principal.Email != "alice@example.test" {
			t.Fatalf("unexpected typed principal profile: %+v", principal)
		}
		if principal.Issuer != "issuer-a" || !reflect.DeepEqual(principal.Audience, []string{"audience-a"}) {
			t.Fatalf("unexpected typed principal issuer/audience: %+v", principal)
		}
		if principal.ExpiresAt == nil || principal.IssuedAt == nil {
			t.Fatalf("expected typed principal token timestamps, got %+v", principal)
		}
		if !reflect.DeepEqual(principal.Custom, map[string]string{"tenant": "tenant-a"}) {
			t.Fatalf("unexpected typed principal custom claims: %+v", principal.Custom)
		}
		claims, ok := plugin.GetClaimsFromContext(r.Context())
		if !ok || claims.UserID != "user-a" {
			t.Fatalf("expected jwt claims to remain available, got %+v ok=%v", claims, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected request to pass, got %d: %s", resp.Code, resp.Body.String())
	}
}

func TestJWTPluginSupportsSecretRef(t *testing.T) {
	t.Setenv("IKET_TEST_JWT_SECRET", "secret-from-env")

	plugin := &JWTPlugin{}
	if err := plugin.Initialize(map[string]interface{}{
		"enabled":    true,
		"secret_ref": "env:IKET_TEST_JWT_SECRET",
	}); err != nil {
		t.Fatalf("failed to initialize jwt plugin: %v", err)
	}
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, Claims{
		UserID: "user-a",
		RegisteredClaims: jwtlib.RegisteredClaims{
			Subject:   "subject-a",
			ExpiresAt: jwtlib.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	tokenString, err := token.SignedString([]byte("secret-from-env"))
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	resp := httptest.NewRecorder()
	plugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected request to pass, got %d: %s", resp.Code, resp.Body.String())
	}
}

func TestJWTPluginSupportsPublicKeyRef(t *testing.T) {
	tmpDir := t.TempDir()
	publicKeyPath := filepath.Join(tmpDir, "jwt-public.pem")
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate rsa key: %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if err := os.WriteFile(publicKeyPath, publicPEM, 0o600); err != nil {
		t.Fatalf("failed to write public key pem: %v", err)
	}

	plugin := &JWTPlugin{}
	if err := plugin.Initialize(map[string]interface{}{
		"enabled":        true,
		"public_key_ref": "file:" + publicKeyPath,
	}); err != nil {
		t.Fatalf("failed to initialize jwt plugin: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, Claims{
		UserID: "user-a",
		RegisteredClaims: jwtlib.RegisteredClaims{
			Subject:   "subject-a",
			ExpiresAt: jwtlib.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tokenString)
	resp := httptest.NewRecorder()
	plugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected request to pass, got %d: %s", resp.Code, resp.Body.String())
	}
}
