package gateway

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/golang-jwt/jwt/v4"
)

const defaultJWKSCacheTTL = 5 * time.Minute
const defaultOIDCDiscoveryCacheTTL = 5 * time.Minute

type jwksCacheEntry struct {
	Keys      map[string]*rsa.PublicKey
	FetchedAt time.Time
	ExpiresAt time.Time
}

type oidcDiscoveryCacheEntry struct {
	JWKSURI   string
	FetchedAt time.Time
	ExpiresAt time.Time
}

type oidcDiscoveryDocument struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type oidcJWKSDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func (g *Gateway) authenticateRouteOIDCJWT(r *http.Request, strategy config.AuthStrategyConfig) (authcontext.Principal, bool) {
	providerName := strings.TrimSpace(strategy.Provider)
	if providerName == "" {
		return authcontext.Principal{}, false
	}
	provider, ok := g.config.Identity.Providers[providerName]
	if !ok {
		return authcontext.Principal{}, false
	}
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, "Bearer ") {
		return authcontext.Principal{}, false
	}
	tokenString := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	if tokenString == "" {
		return authcontext.Principal{}, false
	}

	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		algorithm := token.Method.Alg()
		if len(strategy.AllowedAlgorithms) > 0 && !containsFolded(strategy.AllowedAlgorithms, algorithm) {
			return nil, errors.New("unexpected signing algorithm")
		}
		keyID, _ := token.Header["kid"].(string)
		return g.oidcJWTKeyFunc(provider, keyID)
	})
	if err != nil || token == nil || !token.Valid {
		return authcontext.Principal{}, false
	}
	if provider.Issuer != "" && !claims.VerifyIssuer(provider.Issuer, true) {
		return authcontext.Principal{}, false
	}
	if len(strategy.AllowedAudiences) > 0 && !claimsMatchAllowedAudiences(claims, strategy.AllowedAudiences) {
		return authcontext.Principal{}, false
	}

	principal := principalFromMapClaimsWithClaimMap(claims, g.resolveIdentityClaimMap(strategy))
	principal.Source = "jwt"
	principal.Issuer = strings.TrimSpace(firstNonEmpty(principal.Issuer, provider.Issuer))
	if principal.Custom == nil {
		principal.Custom = map[string]string{}
	}
	principal.Custom["provider"] = providerName
	return principal, true
}

func (g *Gateway) resolveIdentityClaimMap(strategy config.AuthStrategyConfig) *config.IdentityClaimMap {
	name := strings.TrimSpace(strategy.ClaimMap)
	if name == "" {
		return nil
	}
	claimMap, ok := g.config.Identity.ClaimMaps[name]
	if !ok {
		return nil
	}
	return &claimMap
}

func claimsMatchAllowedAudiences(claims jwt.MapClaims, allowedAudiences []string) bool {
	for _, audience := range allowedAudiences {
		if claims.VerifyAudience(audience, true) {
			return true
		}
	}
	return false
}

func (g *Gateway) oidcJWTKeyFunc(provider config.IdentityProviderConfig, keyID string) (*rsa.PublicKey, error) {
	jwksURI, err := g.resolveOIDCJWKSURI(provider)
	if err != nil {
		return nil, err
	}
	keys, err := g.loadJWKSKeys(jwksURI)
	if err != nil {
		return nil, err
	}
	if keyID != "" {
		if key := keys[keyID]; key != nil {
			return key, nil
		}
		return nil, errors.New("signing key not found")
	}
	for _, key := range keys {
		if key != nil {
			return key, nil
		}
	}
	return nil, errors.New("no signing keys available")
}

func (g *Gateway) resolveOIDCJWKSURI(provider config.IdentityProviderConfig) (string, error) {
	if jwksURI := strings.TrimSpace(provider.JWKSURI); jwksURI != "" {
		return jwksURI, nil
	}
	issuer := strings.TrimSpace(provider.Issuer)
	if issuer == "" {
		return "", errors.New("provider issuer or jwks_uri is required for oidc_jwt")
	}

	now := time.Now()
	g.oidcDiscoveryCacheMu.RLock()
	cached, ok := g.oidcDiscoveryCache[issuer]
	g.oidcDiscoveryCacheMu.RUnlock()
	if ok && now.Before(cached.ExpiresAt) && strings.TrimSpace(cached.JWKSURI) != "" {
		return cached.JWKSURI, nil
	}

	discoveryURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	resp, err := http.Get(discoveryURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("oidc discovery endpoint returned non-200 status")
	}

	var document oidcDiscoveryDocument
	if err := json.NewDecoder(resp.Body).Decode(&document); err != nil {
		return "", err
	}
	jwksURI := strings.TrimSpace(document.JWKSURI)
	if jwksURI == "" {
		return "", errors.New("oidc discovery response missing jwks_uri")
	}

	g.oidcDiscoveryCacheMu.Lock()
	g.oidcDiscoveryCache[issuer] = oidcDiscoveryCacheEntry{
		JWKSURI:   jwksURI,
		FetchedAt: now,
		ExpiresAt: now.Add(defaultOIDCDiscoveryCacheTTL),
	}
	g.oidcDiscoveryCacheMu.Unlock()
	return jwksURI, nil
}

func (g *Gateway) loadJWKSKeys(jwksURI string) (map[string]*rsa.PublicKey, error) {
	now := time.Now()
	g.jwksCacheMu.RLock()
	cached, ok := g.jwksCache[jwksURI]
	g.jwksCacheMu.RUnlock()
	if ok && now.Before(cached.ExpiresAt) && len(cached.Keys) > 0 {
		return cloneJWKSKeyMap(cached.Keys), nil
	}

	resp, err := http.Get(jwksURI)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("jwks endpoint returned non-200 status")
	}

	var document oidcJWKSDocument
	if err := json.NewDecoder(resp.Body).Decode(&document); err != nil {
		return nil, err
	}
	keys, err := parseJWKSKeys(document)
	if err != nil {
		return nil, err
	}

	entry := jwksCacheEntry{
		Keys:      cloneJWKSKeyMap(keys),
		FetchedAt: now,
		ExpiresAt: now.Add(defaultJWKSCacheTTL),
	}
	g.jwksCacheMu.Lock()
	g.jwksCache[jwksURI] = entry
	g.jwksCacheMu.Unlock()
	return keys, nil
}

func parseJWKSKeys(document oidcJWKSDocument) (map[string]*rsa.PublicKey, error) {
	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, key := range document.Keys {
		if !strings.EqualFold(strings.TrimSpace(key.Kty), "RSA") {
			continue
		}
		if strings.TrimSpace(key.Use) != "" && !strings.EqualFold(strings.TrimSpace(key.Use), "sig") {
			continue
		}
		rsaKey, err := parseRSAJWK(key)
		if err != nil {
			return nil, err
		}
		keys[key.Kid] = rsaKey
	}
	if len(keys) == 0 {
		return nil, errors.New("no supported jwks signing keys found")
	}
	return keys, nil
}

func parseRSAJWK(key jwkKey) (*rsa.PublicKey, error) {
	modulusBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.N))
	if err != nil {
		return nil, err
	}
	exponentBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.E))
	if err != nil {
		return nil, err
	}
	if len(modulusBytes) == 0 || len(exponentBytes) == 0 {
		return nil, errors.New("invalid rsa jwk")
	}
	modulus := new(big.Int).SetBytes(modulusBytes)
	exponent := 0
	for _, b := range exponentBytes {
		exponent = exponent<<8 + int(b)
	}
	if exponent <= 0 {
		return nil, errors.New("invalid rsa jwk exponent")
	}
	return &rsa.PublicKey{N: modulus, E: exponent}, nil
}

func cloneJWKSKeyMap(keys map[string]*rsa.PublicKey) map[string]*rsa.PublicKey {
	cloned := make(map[string]*rsa.PublicKey, len(keys))
	for keyID, key := range keys {
		if key == nil {
			continue
		}
		cloned[keyID] = &rsa.PublicKey{
			N: new(big.Int).Set(key.N),
			E: key.E,
		}
	}
	return cloned
}
