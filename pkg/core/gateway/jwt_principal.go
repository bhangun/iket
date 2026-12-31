package gateway

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/golang-jwt/jwt/v4"
)

func principalFromMapClaims(claims jwt.MapClaims) authcontext.Principal {
	subject := stringClaim(claims, "sub")
	userID := firstNonEmpty(stringClaim(claims, "user_id"), subject)
	return authcontext.Principal{
		Source:    principalSourceJWT,
		Subject:   subject,
		UserID:    userID,
		Username:  firstNonEmpty(stringClaim(claims, "username"), stringClaim(claims, "preferred_username"), stringClaim(claims, "name")),
		Email:     stringClaim(claims, "email"),
		Roles:     stringListClaim(claims, "roles", "role"),
		Groups:    stringListClaim(claims, "groups", "group"),
		Scopes:    scopesFromMapClaims(claims),
		ClientID:  firstNonEmpty(stringClaim(claims, "client_id"), stringClaim(claims, "azp")),
		TenantID: stringClaim(claims, "tenant_id"),
		ApplicationID: stringClaim(claims, "application_id"),
		CredentialVersion: int64Claim(claims, "credential_version"),
		TokenUse: stringClaim(claims, "token_use"),
		Issuer:    stringClaim(claims, "iss"),
		Audience:  stringListClaim(claims, "aud"),
		ExpiresAt: unixClaimTime(claims, "exp"),
		IssuedAt:  unixClaimTime(claims, "iat"),
		Custom:    mapClaimsCustomAttributes(claims),
	}
}

func principalFromMapClaimsWithClaimMap(claims jwt.MapClaims, claimMap *config.IdentityClaimMap) authcontext.Principal {
	if claimMap == nil {
		return principalFromMapClaims(claims)
	}

	subject := firstMappedStringClaim(claims, claimMap.Subject)
	clientID := firstMappedStringClaim(claims, claimMap.ClientID)
	tenant := firstMappedStringClaims(claims, claimMap.Tenant)
	roles := firstMappedStringClaims(claims, claimMap.Roles)
	groups := firstMappedStringClaims(claims, claimMap.Groups)
	scopes := firstMappedStringClaims(claims, claimMap.Scopes)

	principal := authcontext.Principal{
		Source:    principalSourceJWT,
		Subject:   firstNonEmpty(subject, stringClaim(claims, "sub")),
		UserID:    firstNonEmpty(subject, stringClaim(claims, "user_id"), stringClaim(claims, "sub")),
		Username:  firstNonEmpty(stringClaim(claims, "username"), stringClaim(claims, "preferred_username"), stringClaim(claims, "name")),
		Email:     stringClaim(claims, "email"),
		Roles:     fallbackStringList(roles, stringListClaim(claims, "roles", "role")),
		Groups:    fallbackStringList(groups, stringListClaim(claims, "groups", "group")),
		Scopes:    fallbackStringList(scopes, scopesFromMapClaims(claims)),
		ClientID:  firstNonEmpty(clientID, stringClaim(claims, "client_id"), stringClaim(claims, "azp")),
		Issuer:    stringClaim(claims, "iss"),
		Audience:  stringListClaim(claims, "aud"),
		ExpiresAt: unixClaimTime(claims, "exp"),
		IssuedAt:  unixClaimTime(claims, "iat"),
		Custom:    mapClaimsCustomAttributes(claims),
	}
	if len(tenant) > 0 {
		if principal.Custom == nil {
			principal.Custom = map[string]string{}
		}
		principal.Custom["tenant"] = tenant[0]
	}
	for key, paths := range claimMap.Custom {
		if values := firstMappedStringClaims(claims, paths); len(values) > 0 {
			if principal.Custom == nil {
				principal.Custom = map[string]string{}
			}
			principal.Custom[key] = strings.Join(values, ",")
		}
	}
	return principal
}

func NormalizePrincipalWithClaimMap(claims jwt.MapClaims, claimMap *config.IdentityClaimMap) authcontext.Principal {
	return principalFromMapClaimsWithClaimMap(claims, claimMap)
}

func scopesFromMapClaims(claims jwt.MapClaims) []string {
	scopes := stringListClaim(claims, "scopes")
	if len(scopes) > 0 {
		return scopes
	}
	return strings.Fields(stringClaim(claims, "scope"))
}

func stringClaim(claims jwt.MapClaims, key string) string {
	value, ok := claims[key]
	if !ok || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case fmt.Stringer:
		return strings.TrimSpace(typed.String())
	default:
		rendered := strings.TrimSpace(fmt.Sprintf("%v", typed))
		if rendered == "<nil>" {
			return ""
		}
		return rendered
	}
}

func stringListClaim(claims jwt.MapClaims, keys ...string) []string {
	for _, key := range keys {
		if values := stringListValue(claims[key]); len(values) > 0 {
			return values
		}
	}
	return nil
}

func stringListValue(value interface{}) []string {
	switch typed := value.(type) {
	case nil:
		return nil
	case string:
		return strings.Fields(typed)
	case []string:
		return trimmedStrings(typed)
	case []interface{}:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			if value := strings.TrimSpace(fmt.Sprintf("%v", item)); value != "" && value != "<nil>" {
				values = append(values, value)
			}
		}
		return values
	default:
		if value := strings.TrimSpace(fmt.Sprintf("%v", typed)); value != "" && value != "<nil>" {
			return []string{value}
		}
		return nil
	}
}

func mapClaimsCustomAttributes(claims jwt.MapClaims) map[string]string {
	custom := map[string]string{}
	for _, key := range []string{"tenant", "realm", "azp", "client_id"} {
		if value := stringClaim(claims, key); value != "" {
			custom[key] = value
		}
	}
	for _, key := range []string{"groups", "roles", "scope", "scopes"} {
		if values := stringListClaim(claims, key); len(values) > 0 {
			custom[key] = strings.Join(values, ",")
		} else if value := stringClaim(claims, key); value != "" {
			custom[key] = value
		}
	}
	if len(custom) == 0 {
		return nil
	}
	return custom
}

func firstMappedStringClaim(claims jwt.MapClaims, path string) string {
	values := firstMappedStringClaims(claims, []string{path})
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func firstMappedStringClaims(claims jwt.MapClaims, paths []string) []string {
	for _, path := range paths {
		if values := mappedStringClaims(claims, path); len(values) > 0 {
			return values
		}
	}
	return nil
}

func mappedStringClaims(claims jwt.MapClaims, path string) []string {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	value, ok := resolveNestedClaimValue(map[string]interface{}(claims), strings.Split(path, "."))
	if !ok {
		return nil
	}
	return stringListValue(value)
}

func resolveNestedClaimValue(value interface{}, segments []string) (interface{}, bool) {
	if len(segments) == 0 {
		return value, true
	}

	segment := strings.TrimSpace(segments[0])
	switch typed := value.(type) {
	case map[string]interface{}:
		next, ok := typed[segment]
		if !ok {
			return nil, false
		}
		return resolveNestedClaimValue(next, segments[1:])
	case jwt.MapClaims:
		next, ok := typed[segment]
		if !ok {
			return nil, false
		}
		return resolveNestedClaimValue(next, segments[1:])
	case []interface{}:
		index, err := strconv.Atoi(segment)
		if err != nil || index < 0 || index >= len(typed) {
			return nil, false
		}
		return resolveNestedClaimValue(typed[index], segments[1:])
	default:
		return nil, false
	}
}

func fallbackStringList(primary []string, fallback []string) []string {
	if len(primary) > 0 {
		return primary
	}
	return fallback
}

func trimmedStrings(values []string) []string {
	trimmed := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			trimmed = append(trimmed, value)
		}
	}
	return trimmed
}

func unixClaimTime(claims jwt.MapClaims, key string) *time.Time {
	seconds, ok := numericClaim(claims[key])
	if !ok || seconds <= 0 {
		return nil
	}
	value := time.Unix(int64(seconds), 0).UTC()
	return &value
}

func numericClaim(value interface{}) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case jsonNumber:
		parsed, err := typed.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

type jsonNumber interface {
	Float64() (float64, error)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func int64Claim(claims jwt.MapClaims, key string) int64 {
	value, ok := numericClaim(claims[key])
	if !ok || value < 0 || value != float64(int64(value)) { return 0 }
	return int64(value)
}
