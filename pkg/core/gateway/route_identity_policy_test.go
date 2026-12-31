package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/golang-jwt/jwt/v4"
)

func TestRouteAuthStrategyAllowsMatchingOIDCJWT(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer "+testJWTToken(t, "secret", jwt.MapClaims{
		"sub":    "user-123",
		"iss":    "https://iam.example.com/realms/prod",
		"aud":    []string{"gateway"},
		"scope":  "orders.read",
		"tenant": "acme",
		"exp":    time.Now().Add(time.Hour).Unix(),
	}))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatalf("expected upstream to be called")
	}
}

func TestRouteAuthStrategyRejectsWrongIssuer(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer "+testJWTToken(t, "secret", jwt.MapClaims{
		"sub":   "user-123",
		"iss":   "https://other-issuer.example.com/realm",
		"aud":   []string{"gateway"},
		"scope": "orders.read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	}))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called")
	}
}

func TestRouteAuthorizationPolicyRejectsMissingTenantClaim(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	policy := cfg.Authorization.Policies["orders_read"]
	policy.ClaimsMatch = map[string]string{"tenant": "acme"}
	cfg.Authorization.Policies["orders_read"] = policy

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer "+testJWTToken(t, "secret", jwt.MapClaims{
		"sub":   "user-123",
		"iss":   "https://iam.example.com/realms/prod",
		"aud":   []string{"gateway"},
		"scope": "orders.read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	}))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called")
	}
}

func TestRouteAuthStrategyAuthenticatesDirectlyFromOIDCProviderJWKS(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{testRSAJWK("main-key", &privateKey.PublicKey)},
		})
	}))
	defer jwks.Close()

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	provider := cfg.Identity.Providers["main"]
	provider.JWKSURI = jwks.URL
	cfg.Identity.Providers["main"] = provider
	claimMap := cfg.Identity.ClaimMaps["default"]
	claimMap.Roles = []string{"realm_access.roles"}
	claimMap.Groups = []string{"resource_access.iket.groups"}
	cfg.Identity.ClaimMaps["default"] = claimMap
	policy := cfg.Authorization.Policies["orders_read"]
	policy.RolesAny = []string{"orders.viewer"}
	policy.GroupsAny = []string{"ops"}
	policy.ClaimsMatch = map[string]string{"tenant": "acme"}
	cfg.Authorization.Policies["orders_read"] = policy

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	token := testRSJWTToken(t, privateKey, "main-key", jwt.MapClaims{
		"sub":    "user-123",
		"iss":    "https://iam.example.com/realms/prod",
		"aud":    []string{"gateway"},
		"scope":  "orders.read",
		"tenant": "acme",
		"realm_access": map[string]any{
			"roles": []string{"orders.viewer"},
		},
		"resource_access": map[string]any{
			"iket": map[string]any{
				"groups": []string{"ops"},
			},
		},
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatalf("expected upstream to be called")
	}
}

func TestRouteAuthStrategyRejectsOIDCJWTWhenJWKSKeyMissing(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{},
		})
	}))
	defer jwks.Close()

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	provider := cfg.Identity.Providers["main"]
	provider.JWKSURI = jwks.URL
	cfg.Identity.Providers["main"] = provider

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	token := testRSJWTToken(t, privateKey, "missing-key", jwt.MapClaims{
		"sub": "user-123",
		"iss": "https://iam.example.com/realms/prod",
		"aud": []string{"gateway"},
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called")
	}
}

func TestRouteAuthStrategyDiscoversJWKSFromIssuer(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	discoveryHits := 0
	jwksHits := 0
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
				"keys": []map[string]string{testRSAJWK("discover-key", &privateKey.PublicKey)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuerServer.Close()

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	cfg.Identity.Providers["main"] = config.IdentityProviderConfig{
		Type:   config.IdentityProviderTypeOIDC,
		Issuer: issuerServer.URL,
	}

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	token := testRSJWTToken(t, privateKey, "discover-key", jwt.MapClaims{
		"sub":   "user-123",
		"iss":   issuerServer.URL,
		"aud":   []string{"gateway"},
		"scope": "orders.read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})

	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		gw.GetRouter().ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
		}
	}

	if !upstreamCalled {
		t.Fatalf("expected upstream to be called")
	}
	if discoveryHits != 1 {
		t.Fatalf("expected one discovery call due to cache, got %d", discoveryHits)
	}
	if jwksHits != 1 {
		t.Fatalf("expected one jwks call due to cache, got %d", jwksHits)
	}
}

func TestRouteAuthStrategyAuthenticatesDirectlyFromOAuth2Introspection(t *testing.T) {
	t.Setenv("IKET_TEST_OAUTH2_SECRET", "introspect-secret")
	introspectionHits := 0
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectionHits++
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "Basic ") {
			t.Fatalf("expected basic auth header, got %q", got)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("failed to parse form: %v", err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":    true,
			"sub":       "svc-orders",
			"username":  "svc-orders",
			"client_id": "orders-client",
			"iss":       "https://iam.example.com/realms/prod",
			"aud":       []string{"gateway"},
			"scope":     "orders.read orders.write",
			"tenant":    "acme",
			"groups":    []string{"partners"},
			"roles":     []string{"orders.viewer"},
			"exp":       time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer introspection.Close()

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	cfg.Identity.Providers["main"] = config.IdentityProviderConfig{
		Type:             config.IdentityProviderTypeOAuth2,
		Issuer:           "https://iam.example.com/realms/prod",
		IntrospectionURI: introspection.URL,
		ClientID:         "gateway-client",
		ClientSecretRef:  "env:IKET_TEST_OAUTH2_SECRET",
	}
	cfg.Auth.Strategies["user_jwt"] = config.AuthStrategyConfig{
		Type:             config.AuthStrategyTypeOAuth2Introspection,
		Provider:         "main",
		ClaimMap:         "default",
		AllowedAudiences: []string{"gateway"},
		CacheTTL:         "1m",
	}
	policy := cfg.Authorization.Policies["orders_read"]
	policy.GroupsAny = []string{"partners"}
	policy.RolesAny = []string{"orders.viewer"}
	policy.ClaimsMatch = map[string]string{"tenant": "acme"}
	cfg.Authorization.Policies["orders_read"] = policy

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer opaque-token")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatalf("expected upstream to be called")
	}
	if introspectionHits != 1 {
		t.Fatalf("expected one introspection call, got %d", introspectionHits)
	}
}

func TestRouteAuthStrategyCachesOAuth2IntrospectionResults(t *testing.T) {
	t.Setenv("IKET_TEST_OAUTH2_SECRET", "introspect-secret")
	introspectionHits := 0
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectionHits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":    true,
			"sub":       "svc-orders",
			"client_id": "orders-client",
			"iss":       "https://iam.example.com/realms/prod",
			"aud":       []string{"gateway"},
			"scope":     "orders.read",
			"tenant":    "acme",
			"exp":       time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer introspection.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	cfg.Identity.Providers["main"] = config.IdentityProviderConfig{
		Type:             config.IdentityProviderTypeOAuth2,
		Issuer:           "https://iam.example.com/realms/prod",
		IntrospectionURI: introspection.URL,
		ClientID:         "gateway-client",
		ClientSecretRef:  "env:IKET_TEST_OAUTH2_SECRET",
	}
	cfg.Auth.Strategies["user_jwt"] = config.AuthStrategyConfig{
		Type:             config.AuthStrategyTypeOAuth2Introspection,
		Provider:         "main",
		ClaimMap:         "default",
		AllowedAudiences: []string{"gateway"},
		CacheTTL:         "1m",
	}

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
		req.Header.Set("Authorization", "Bearer opaque-token")
		rec := httptest.NewRecorder()
		gw.GetRouter().ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
		}
	}

	if introspectionHits != 1 {
		t.Fatalf("expected one introspection request due to cache, got %d", introspectionHits)
	}
}

func TestRouteAuthStrategyAuthenticatesFromOAuth2IntrospectionWithFileSecretRef(t *testing.T) {
	tmpDir := t.TempDir()
	secretPath := filepath.Join(tmpDir, "client.secret")
	if err := os.WriteFile(secretPath, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatalf("failed to write secret file: %v", err)
	}

	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("gateway-client:file-secret"))
		if got != want {
			t.Fatalf("expected basic auth %q, got %q", want, got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":    true,
			"sub":       "svc-orders",
			"client_id": "orders-client",
			"iss":       "https://iam.example.com/realms/prod",
			"aud":       []string{"gateway"},
			"scope":     "orders.read",
			"tenant":    "acme",
			"exp":       time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer introspection.Close()

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cfg := testFederatedGatewayConfig(upstream.URL)
	cfg.Security.Jwt = config.JWTConfig{}
	cfg.Identity.Providers["main"] = config.IdentityProviderConfig{
		Type:             config.IdentityProviderTypeOAuth2,
		Issuer:           "https://iam.example.com/realms/prod",
		IntrospectionURI: introspection.URL,
		ClientID:         "gateway-client",
		ClientSecretRef:  "file:" + secretPath,
	}
	cfg.Auth.Strategies["user_jwt"] = config.AuthStrategyConfig{
		Type:             config.AuthStrategyTypeOAuth2Introspection,
		Provider:         "main",
		ClaimMap:         "default",
		AllowedAudiences: []string{"gateway"},
	}

	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("Authorization", "Bearer opaque-token")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatalf("expected upstream to be called")
	}
}

func testFederatedGatewayConfig(upstreamURL string) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			Jwt: config.JWTConfig{
				Enabled:    true,
				Secret:     "secret",
				Algorithms: []string{"HS256"},
			},
		},
		Identity: config.IdentityConfig{
			Providers: map[string]config.IdentityProviderConfig{
				"main": {
					Type:   config.IdentityProviderTypeOIDC,
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
			ClaimMaps: map[string]config.IdentityClaimMap{
				"default": {
					Subject: "sub",
					Scopes:  []string{"scope"},
					Tenant:  []string{"tenant"},
				},
			},
		},
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"user_jwt": {
					Type:             config.AuthStrategyTypeOIDCJWT,
					Provider:         "main",
					ClaimMap:         "default",
					AllowedAudiences: []string{"gateway"},
				},
			},
		},
		Authorization: config.AuthorizationConfig{
			Policies: map[string]config.AuthorizationPolicyConfig{
				"orders_read": {
					ScopesAny: []string{"orders.read"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: upstreamURL,
				Routes: []config.RouterConfig{{
					Path:                "/orders",
					Methods:             []string{http.MethodGet},
					RequireJwt:          true,
					AuthStrategy:        "user_jwt",
					AuthorizationPolicy: "orders_read",
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
}

func testJWTToken(t *testing.T, secret string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}
	return strings.TrimSpace(signed)
}

func testRSJWTToken(t *testing.T, privateKey *rsa.PrivateKey, keyID string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID
	signed, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("failed to sign RS256 token: %v", err)
	}
	return strings.TrimSpace(signed)
}

func testRSAJWK(keyID string, publicKey *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": keyID,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(bigEndianExponent(publicKey.E)),
	}
}

func bigEndianExponent(exponent int) []byte {
	if exponent == 0 {
		return nil
	}
	buf := make([]byte, 0, 4)
	for exponent > 0 {
		buf = append([]byte{byte(exponent & 0xff)}, buf...)
		exponent >>= 8
	}
	return buf
}
