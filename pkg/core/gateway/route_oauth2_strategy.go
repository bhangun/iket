package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/golang-jwt/jwt/v4"
)

const defaultIntrospectionCacheTTL = 30 * time.Second

type oauth2IntrospectionCacheEntry struct {
	Claims    map[string]interface{}
	FetchedAt time.Time
	ExpiresAt time.Time
}

func (g *Gateway) authenticateRouteOAuth2Introspection(r *http.Request, strategy config.AuthStrategyConfig) (authcontext.Principal, bool) {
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
	token := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	if token == "" {
		return authcontext.Principal{}, false
	}

	claims, err := g.introspectOAuth2Token(provider, token, strategy)
	if err != nil {
		return authcontext.Principal{}, false
	}
	if !introspectionActive(claims) {
		return authcontext.Principal{}, false
	}
	if len(strategy.AllowedAudiences) > 0 && !intersectsFolded(mappedStringClaims(claims, "aud"), strategy.AllowedAudiences) {
		return authcontext.Principal{}, false
	}

	claimMap := g.resolveIdentityClaimMap(strategy)
	principal := principalFromMapClaimsWithClaimMap(jwtMapClaimsFromMap(claims), claimMap)
	principal.Source = principalSourceOAuth2
	if principal.Subject == "" {
		principal.Subject = firstNonEmpty(stringValue(claims["sub"]), stringValue(claims["username"]), stringValue(claims["client_id"]))
	}
	if principal.UserID == "" {
		principal.UserID = principal.Subject
	}
	if principal.Username == "" {
		principal.Username = stringValue(claims["username"])
	}
	if principal.ClientID == "" {
		principal.ClientID = stringValue(claims["client_id"])
	}
	if principal.Issuer == "" {
		principal.Issuer = firstNonEmpty(stringValue(claims["iss"]), provider.Issuer)
	}
	if len(principal.Audience) == 0 {
		principal.Audience = mappedStringClaims(claims, "aud")
	}
	if len(principal.Scopes) == 0 {
		principal.Scopes = strings.Fields(stringValue(claims["scope"]))
	}
	if len(principal.Roles) == 0 && len(principal.Scopes) > 0 {
		principal.Roles = append([]string(nil), principal.Scopes...)
	}
	if principal.Custom == nil {
		principal.Custom = map[string]string{}
	}
	principal.Custom["provider"] = providerName
	if _, ok := principal.Custom["tenant"]; !ok {
		if tenant := firstMappedStringClaim(jwtMapClaimsFromMap(claims), "tenant"); tenant != "" {
			principal.Custom["tenant"] = tenant
		}
	}
	return principal, true
}

func (g *Gateway) introspectOAuth2Token(provider config.IdentityProviderConfig, token string, strategy config.AuthStrategyConfig) (map[string]interface{}, error) {
	cacheKey := provider.IntrospectionURI + "|" + token
	now := time.Now()
	g.introspectionCacheMu.RLock()
	cached, ok := g.introspectionCache[cacheKey]
	g.introspectionCacheMu.RUnlock()
	if ok && now.Before(cached.ExpiresAt) {
		return cloneInterfaceMap(cached.Claims), nil
	}

	clientSecret, err := config.ResolveSecretRef(provider.ClientSecretRef)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")
	req, err := http.NewRequest(http.MethodPost, provider.IntrospectionURI, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if provider.ClientID != "" || clientSecret != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(provider.ClientID+":"+clientSecret)))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("introspection endpoint returned non-200 status")
	}

	claims := map[string]interface{}{}
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return nil, err
	}

	cacheTTL := defaultIntrospectionCacheTTL
	if parsed := strings.TrimSpace(strategy.CacheTTL); parsed != "" {
		if ttl, err := time.ParseDuration(parsed); err == nil && ttl > 0 {
			cacheTTL = ttl
		}
	}
	g.introspectionCacheMu.Lock()
	g.introspectionCache[cacheKey] = oauth2IntrospectionCacheEntry{
		Claims:    cloneInterfaceMap(claims),
		FetchedAt: now,
		ExpiresAt: now.Add(cacheTTL),
	}
	g.introspectionCacheMu.Unlock()

	return claims, nil
}

func introspectionActive(claims map[string]interface{}) bool {
	active, ok := claims["active"].(bool)
	return ok && active
}

func cloneInterfaceMap(value map[string]interface{}) map[string]interface{} {
	cloned := make(map[string]interface{}, len(value))
	for key, item := range value {
		cloned[key] = item
	}
	return cloned
}

func jwtMapClaimsFromMap(value map[string]interface{}) jwt.MapClaims {
	return jwt.MapClaims(cloneInterfaceMap(value))
}

func stringValue(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case nil:
		return ""
	default:
		encoded, _ := json.Marshal(typed)
		trimmed := strings.TrimSpace(string(encoded))
		trimmed = strings.Trim(trimmed, "\"")
		if trimmed == "null" {
			return ""
		}
		return trimmed
	}
}
