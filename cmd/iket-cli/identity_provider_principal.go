package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/golang-jwt/jwt/v4"
)

func buildIdentityProviderClaimMapPreview(cfg *iketconfig.Config, providerName, claimMapOverride string, sampleClaims map[string]interface{}) (string, *simulatePrincipalSummary, error) {
	if len(sampleClaims) == 0 {
		return strings.TrimSpace(claimMapOverride), nil, nil
	}
	selected := strings.TrimSpace(claimMapOverride)
	if selected == "" {
		for _, strategyName := range sortedProviderStrategyNames(identityProviderStrategyUsage(cfg.Auth)[providerName]) {
			strategy := cfg.Auth.Strategies[strategyName]
			if strings.TrimSpace(strategy.ClaimMap) != "" {
				selected = strings.TrimSpace(strategy.ClaimMap)
				break
			}
		}
	}
	if selected == "" {
		return "", nil, nil
	}
	claimMap, ok := cfg.Identity.ClaimMaps[selected]
	if !ok {
		return "", nil, fmt.Errorf("claim map %q not found", selected)
	}
	principal := gateway.NormalizePrincipalWithClaimMap(jwt.MapClaims(sampleClaims), &claimMap)
	return selected, summarizePrincipal(&authcontext.Principal{
		Source:   principal.Source,
		Subject:  principal.Subject,
		ClientID: principal.ClientID,
		Issuer:   principal.Issuer,
		Audience: append([]string(nil), principal.Audience...),
		Roles:    append([]string(nil), principal.Roles...),
		Groups:   append([]string(nil), principal.Groups...),
		Scopes:   append([]string(nil), principal.Scopes...),
		Custom:   cloneStringMap(principal.Custom),
	}), nil
}

func inspectIdentityProviderLDAPBind(status *doctorStatus, providerName string, provider iketconfig.IdentityProviderConfig, username, passwordRef string) *simulatePrincipalSummary {
	username = strings.TrimSpace(username)
	passwordRef = strings.TrimSpace(passwordRef)
	if username == "" && passwordRef == "" {
		return nil
	}
	if username == "" || passwordRef == "" {
		status.addFail("LDAP bind check requires both --ldap-username and --ldap-password-ref")
		return nil
	}
	if strings.TrimSpace(provider.Type) != "ldap" {
		status.addFail("LDAP bind check requested but provider %q is type %q", providerName, strings.TrimSpace(provider.Type))
		return nil
	}
	password, err := iketconfig.ResolveSecretRef(passwordRef)
	if err != nil {
		status.addFail("LDAP bind password ref could not be resolved: %v", err)
		return nil
	}
	principal, err := gateway.AuthenticateLDAPCredentials(providerName, provider, username, password)
	if err != nil {
		status.addFail("LDAP bind check failed for %q: %v", username, err)
		return nil
	}
	status.addOK("LDAP bind check succeeded for %q", username)
	return summarizePrincipal(&principal)
}

func sortedProviderStrategyNames(strategies []string) []string {
	out := append([]string(nil), strategies...)
	sort.Strings(out)
	return out
}

func loadSampleClaimsMap(path string) (map[string]interface{}, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	content, err := loadStructuredFile(path)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	claims := map[string]interface{}{}
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, fmt.Errorf("failed to convert sample claims into an object: %w", err)
	}
	return claims, nil
}

func cloneStringMap(value map[string]string) map[string]string {
	if len(value) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(value))
	for key, item := range value {
		cloned[key] = item
	}
	return cloned
}

func diffSimulationPrincipalSummaries(primary, compare *simulatePrincipalSummary) []string {
	if primary == nil || compare == nil {
		return nil
	}
	diffs := []string{}
	appendIfChanged := func(field, left, right string) {
		if strings.TrimSpace(left) != strings.TrimSpace(right) {
			diffs = append(diffs, fmt.Sprintf("%s: %q -> %q", field, left, right))
		}
	}
	appendIfChanged("source", primary.Source, compare.Source)
	appendIfChanged("subject", primary.Subject, compare.Subject)
	appendIfChanged("issuer", primary.Issuer, compare.Issuer)
	appendIfChanged("client_id", primary.ClientID, compare.ClientID)
	appendIfChanged("tenant", primary.Tenant, compare.Tenant)
	appendIfChanged("roles", strings.Join(primary.Roles, ","), strings.Join(compare.Roles, ","))
	appendIfChanged("groups", strings.Join(primary.Groups, ","), strings.Join(compare.Groups, ","))
	appendIfChanged("scopes", strings.Join(primary.Scopes, ","), strings.Join(compare.Scopes, ","))
	appendIfChanged("audience", strings.Join(primary.Audience, ","), strings.Join(compare.Audience, ","))
	appendIfChanged("custom", formatStringMap(primary.Custom), formatStringMap(compare.Custom))
	return diffs
}

func formatStringMap(value map[string]string) string {
	if len(value) == 0 {
		return ""
	}
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+value[key])
	}
	return strings.Join(parts, ",")
}
