package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/golang-jwt/jwt/v4"
)

type SampleTokenResolution struct {
	Principal *authcontext.Principal
	Notes     []string
}

func DeriveSamplePrincipalForRoute(cfg *config.Config, route config.RouterConfig, bearerToken string, allowLiveIntrospection bool) SampleTokenResolution {
	token := strings.TrimSpace(bearerToken)
	if token == "" {
		return SampleTokenResolution{}
	}

	if claims, ok := parseUnverifiedJWTClaims(token); ok {
		principal := principalFromMapClaimsWithClaimMap(claims, sampleClaimMapForRoute(cfg, route))
		principal.Source = samplePrincipalSourceForRoute(cfg, route)
		notes := []string{"sample bearer token parsed without signature verification for simulation"}
		if principal.Source == principalSourceOAuth2 {
			notes = append(notes, "route uses oauth2-style auth; JWT-shaped bearer token was normalized without live introspection")
		}
		return SampleTokenResolution{
			Principal: &principal,
			Notes:     notes,
		}
	}

	if allowLiveIntrospection {
		if principal, ok, notes := introspectSampleTokenForRoute(cfg, route, token); ok {
			return SampleTokenResolution{
				Principal: principal,
				Notes:     notes,
			}
		}
	}

	source := sampleOpaquePrincipalSourceForRoute(cfg, route)
	if source == "" {
		return SampleTokenResolution{
			Notes: []string{"opaque bearer token could not be normalized for this route; provide explicit principal fields instead"},
		}
	}

	return SampleTokenResolution{
		Principal: &authcontext.Principal{Source: source},
		Notes: []string{
			"opaque bearer token source inferred from route configuration",
			"claims were not available without live validation or introspection",
		},
	}
}

func introspectSampleTokenForRoute(cfg *config.Config, route config.RouterConfig, token string) (*authcontext.Principal, bool, []string) {
	strategyName := strings.TrimSpace(route.AuthStrategy)
	if strategyName == "" {
		return nil, false, nil
	}
	strategy, ok := cfg.Auth.Strategies[strategyName]
	if !ok || strings.TrimSpace(strategy.Type) != config.AuthStrategyTypeOAuth2Introspection {
		return nil, false, nil
	}
	providerName := strings.TrimSpace(strategy.Provider)
	if providerName == "" {
		return nil, false, []string{"oauth2_introspection strategy has no provider configured for live sample introspection"}
	}
	provider, ok := cfg.Identity.Providers[providerName]
	if !ok || strings.TrimSpace(provider.IntrospectionURI) == "" {
		return nil, false, []string{"oauth2_introspection provider has no introspection_uri configured for live sample introspection"}
	}
	claims, err := introspectSampleToken(provider, token)
	if err != nil {
		return nil, false, []string{"live sample introspection failed: " + err.Error()}
	}
	if !introspectionActive(claims) {
		return nil, true, []string{"live sample introspection reported an inactive token"}
	}
	if len(strategy.AllowedAudiences) > 0 && !intersectsFolded(mappedStringClaims(claims, "aud"), strategy.AllowedAudiences) {
		return nil, true, []string{"live sample introspection returned audiences that do not satisfy the route auth strategy"}
	}

	claimMap := sampleClaimMapForRoute(cfg, route)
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
	return &principal, true, []string{"sample bearer token normalized through live oauth2 introspection"}
}

func introspectSampleToken(provider config.IdentityProviderConfig, token string) (map[string]interface{}, error) {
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
	return claims, nil
}

func parseUnverifiedJWTClaims(token string) (jwt.MapClaims, bool) {
	claims := jwt.MapClaims{}
	parser := jwt.Parser{}
	if _, _, err := parser.ParseUnverified(token, claims); err != nil {
		return nil, false
	}
	return claims, true
}

func sampleClaimMapForRoute(cfg *config.Config, route config.RouterConfig) *config.IdentityClaimMap {
	strategyName := strings.TrimSpace(route.AuthStrategy)
	if strategyName == "" {
		return nil
	}
	strategy, ok := cfg.Auth.Strategies[strategyName]
	if !ok {
		return nil
	}
	return resolveIdentityClaimMapByName(cfg, strategy.ClaimMap)
}

func resolveIdentityClaimMapByName(cfg *config.Config, name string) *config.IdentityClaimMap {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	claimMap, ok := cfg.Identity.ClaimMaps[name]
	if !ok {
		return nil
	}
	return &claimMap
}

func samplePrincipalSourceForRoute(cfg *config.Config, route config.RouterConfig) string {
	if strategyName := strings.TrimSpace(route.AuthStrategy); strategyName != "" {
		if strategy, ok := cfg.Auth.Strategies[strategyName]; ok {
			if source, ok := routeAuthStrategyPrincipalSource(strategy); ok {
				return source
			}
			return principalSourceJWT
		}
	}

	if source, ok := routeAuthPluginJWTBearerSampleSource(route.AuthPlugin); ok {
		return source
	}
	return principalSourceJWT
}

func sampleOpaquePrincipalSourceForRoute(cfg *config.Config, route config.RouterConfig) string {
	if strategyName := strings.TrimSpace(route.AuthStrategy); strategyName != "" {
		if strategy, ok := cfg.Auth.Strategies[strategyName]; ok {
			if source, ok := routeAuthStrategyOpaqueBearerSampleSource(strategy); ok {
				return source
			}
		}
	}
	if source, ok := routeAuthPluginOpaqueBearerSampleSource(route.AuthPlugin); ok {
		return source
	}
	return ""
}
