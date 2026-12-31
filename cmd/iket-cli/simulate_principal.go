package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
)

type simulatePrincipalInput struct {
	PrincipalFile          string
	BearerToken            string
	BearerTokenFile        string
	LiveTokenIntrospection bool
	Source                 string
	Subject                string
	Issuer                 string
	ClientID               string
	Tenant                 string
	Roles                  []string
	Groups                 []string
	Scopes                 []string
	Audience               []string
	Attributes             []string
}

func buildSamplePrincipal(input simulatePrincipalInput) (*authcontext.Principal, error) {
	if strings.TrimSpace(input.BearerToken) != "" || strings.TrimSpace(input.BearerTokenFile) != "" {
		return nil, nil
	}
	if strings.TrimSpace(input.PrincipalFile) != "" {
		principal, err := readSamplePrincipalFile(input.PrincipalFile)
		if err != nil {
			return nil, err
		}
		mergeSamplePrincipalInput(principal, input)
		normalizeSamplePrincipal(principal)
		return principal, nil
	}

	principal := &authcontext.Principal{}
	mergeSamplePrincipalInput(principal, input)
	normalizeSamplePrincipal(principal)
	if principalIsEmpty(*principal) {
		return nil, nil
	}
	return principal, nil
}

func readSamplePrincipalFile(path string) (*authcontext.Principal, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read --principal-file: %w", err)
	}
	var principal authcontext.Principal
	if err := json.Unmarshal(data, &principal); err != nil {
		return nil, fmt.Errorf("failed to parse --principal-file JSON: %w", err)
	}
	return &principal, nil
}

func readSampleBearerToken(input simulatePrincipalInput) (string, error) {
	if strings.TrimSpace(input.BearerToken) != "" && strings.TrimSpace(input.BearerTokenFile) != "" {
		return "", fmt.Errorf("--bearer-token and --bearer-token-file cannot be used together")
	}
	if strings.TrimSpace(input.BearerTokenFile) != "" {
		data, err := os.ReadFile(input.BearerTokenFile)
		if err != nil {
			return "", fmt.Errorf("failed to read --bearer-token-file: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	return strings.TrimSpace(input.BearerToken), nil
}

func mergeSamplePrincipalInput(principal *authcontext.Principal, input simulatePrincipalInput) {
	if principal == nil {
		return
	}
	if value := strings.TrimSpace(input.Source); value != "" {
		principal.Source = value
	}
	if value := strings.TrimSpace(input.Subject); value != "" {
		principal.Subject = value
	}
	if value := strings.TrimSpace(input.Issuer); value != "" {
		principal.Issuer = value
	}
	if value := strings.TrimSpace(input.ClientID); value != "" {
		principal.ClientID = value
	}
	if value := strings.TrimSpace(input.Tenant); value != "" {
		if principal.Custom == nil {
			principal.Custom = map[string]string{}
		}
		principal.Custom["tenant"] = value
	}
	if len(input.Roles) > 0 {
		principal.Roles = append([]string(nil), input.Roles...)
	}
	if len(input.Groups) > 0 {
		principal.Groups = append([]string(nil), input.Groups...)
	}
	if len(input.Scopes) > 0 {
		principal.Scopes = append([]string(nil), input.Scopes...)
	}
	if len(input.Audience) > 0 {
		principal.Audience = append([]string(nil), input.Audience...)
	}
	if len(input.Attributes) > 0 {
		if principal.Custom == nil {
			principal.Custom = map[string]string{}
		}
		for _, raw := range input.Attributes {
			parts := strings.SplitN(raw, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			if key == "" {
				continue
			}
			principal.Custom[key] = strings.TrimSpace(parts[1])
		}
	}
}

func normalizeSamplePrincipal(principal *authcontext.Principal) {
	if principal == nil {
		return
	}
	principal.Source = normalizeSamplePrincipalSource(principal.Source)
	principal.Subject = strings.TrimSpace(principal.Subject)
	principal.Issuer = strings.TrimSpace(principal.Issuer)
	principal.ClientID = strings.TrimSpace(principal.ClientID)
	principal.Roles = trimStringSlice(principal.Roles)
	principal.Groups = trimStringSlice(principal.Groups)
	principal.Scopes = trimStringSlice(principal.Scopes)
	principal.Audience = trimStringSlice(principal.Audience)
	if len(principal.Custom) > 0 {
		normalized := make(map[string]string, len(principal.Custom))
		for key, value := range principal.Custom {
			trimmedKey := strings.TrimSpace(key)
			if trimmedKey == "" {
				continue
			}
			normalized[trimmedKey] = strings.TrimSpace(value)
		}
		principal.Custom = normalized
	}
}

func normalizeSamplePrincipalSource(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "", "jwt", "oidc_jwt":
		return strings.ToLower(strings.TrimSpace(source))
	case "oauth2", "oauth2_introspection":
		return "oauth2"
	case "apikey", "api_key":
		return "apikey"
	case "mtls":
		return "mtls"
	case "basic", "basic_auth":
		return "basic_auth"
	default:
		return strings.ToLower(strings.TrimSpace(source))
	}
}

func principalIsEmpty(principal authcontext.Principal) bool {
	return principal.Source == "" &&
		principal.Subject == "" &&
		principal.Issuer == "" &&
		principal.ClientID == "" &&
		len(principal.Roles) == 0 &&
		len(principal.Groups) == 0 &&
		len(principal.Scopes) == 0 &&
		len(principal.Audience) == 0 &&
		len(principal.Custom) == 0
}

func trimStringSlice(values []string) []string {
	trimmed := make([]string, 0, len(values))
	for _, value := range values {
		if clean := strings.TrimSpace(value); clean != "" {
			trimmed = append(trimmed, clean)
		}
	}
	return trimmed
}

func summarizePrincipal(principal *authcontext.Principal) *simulatePrincipalSummary {
	return gateway.SummarizeRouteSimulationPrincipal(principal)
}

func appendSamplePrincipalQuery(values url.Values, principal *authcontext.Principal) {
	if principal == nil {
		return
	}
	if principal.Source != "" {
		values.Set("principal_source", principal.Source)
	}
	if principal.Subject != "" {
		values.Set("principal_subject", principal.Subject)
	}
	if principal.Issuer != "" {
		values.Set("principal_issuer", principal.Issuer)
	}
	if principal.ClientID != "" {
		values.Set("principal_client_id", principal.ClientID)
	}
	if tenant := strings.TrimSpace(principal.Custom["tenant"]); tenant != "" {
		values.Set("principal_tenant", tenant)
	}
	for _, role := range principal.Roles {
		values.Add("principal_role", role)
	}
	for _, group := range principal.Groups {
		values.Add("principal_group", group)
	}
	for _, scope := range principal.Scopes {
		values.Add("principal_scope", scope)
	}
	for _, audience := range principal.Audience {
		values.Add("principal_audience", audience)
	}
	for key, value := range principal.Custom {
		if strings.EqualFold(strings.TrimSpace(key), "tenant") {
			continue
		}
		values.Add("principal_attribute", key+"="+value)
	}
}
