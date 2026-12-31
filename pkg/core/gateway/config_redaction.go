package gateway

import (
	"encoding/json"
	"strings"

	"github.com/bhangun/iket/pkg/config"
)

const redactedConfigSecret = "REDACTED"

// RedactedConfig returns a deep-copied configuration snapshot with known
// credential fields removed or masked before it is exposed through admin APIs.
func RedactedConfig(cfg *config.Config) (*config.Config, error) {
	if cfg == nil {
		return nil, nil
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var redacted config.Config
	if err := json.Unmarshal(data, &redacted); err != nil {
		return nil, err
	}

	redactConfigSecrets(&redacted)
	return &redacted, nil
}

func redactConfigSecrets(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if cfg.Security.Jwt.Secret != "" {
		cfg.Security.Jwt.Secret = redactedConfigSecret
	}
	cfg.Security.BasicAuthUsers = nil
	cfg.Security.Clients = nil
	for i := range cfg.Security.NotificationWebhooks {
		if cfg.Security.NotificationWebhooks[i].SigningSecret != "" {
			cfg.Security.NotificationWebhooks[i].SigningSecret = redactedConfigSecret
		}
	}
	// A PostgreSQL URL can contain credentials in URI user-info or keyword
	// DSN form. Do not expose the original string through read-only config APIs.
	if strings.TrimSpace(cfg.Storage.PostgresURL) != "" {
		cfg.Storage.PostgresURL = redactedConfigSecret
	}
	for pluginName, pluginConfig := range cfg.Plugins {
		redacted, _ := redactConfigValue(pluginConfig).(map[string]interface{})
		if redacted != nil {
			cfg.Plugins[pluginName] = redacted
		}
	}
	for name, preset := range cfg.AIPolicyPresets {
		redactAgentApprovalSignatureSecrets(&preset)
		cfg.AIPolicyPresets[name] = preset
	}
	for serviceConfigIndex := range cfg.Services {
		for serviceIndex := range cfg.Services[serviceConfigIndex].Services {
			service := &cfg.Services[serviceConfigIndex].Services[serviceIndex]
			for name, preset := range service.AIPolicyPresets {
				redactAgentApprovalSignatureSecrets(&preset)
				service.AIPolicyPresets[name] = preset
			}
			for routeIndex := range service.Routes {
				route := &service.Routes[routeIndex]
				redactRouteAgentApprovalSignatureSecrets(route)
			}
		}
	}
}

func redactRouteAgentApprovalSignatureSecrets(route *config.RouterConfig) {
	if route == nil {
		return
	}
	if route.AgentApprovalSignatureSecret != "" {
		route.AgentApprovalSignatureSecret = redactedConfigSecret
	}
	for keyID, key := range route.AgentApprovalSignatureKeys {
		redactAgentApprovalSignatureKey(&key)
		route.AgentApprovalSignatureKeys[keyID] = key
	}
	for i := range route.AgentApprovalSignaturePreviousSecrets {
		if route.AgentApprovalSignaturePreviousSecrets[i] != "" {
			route.AgentApprovalSignaturePreviousSecrets[i] = redactedConfigSecret
		}
	}
	for name, preset := range route.AIPolicyPresets {
		redactAgentApprovalSignatureSecrets(&preset)
		route.AIPolicyPresets[name] = preset
	}
	for name, policy := range route.GraphQLOperationPresets {
		redactAgentApprovalSignatureSecrets(&policy)
		route.GraphQLOperationPresets[name] = policy
	}
	for name, policy := range route.GraphQLOperationPolicies {
		redactAgentApprovalSignatureSecrets(&policy)
		route.GraphQLOperationPolicies[name] = policy
	}
}

func redactAgentApprovalSignatureSecrets(policy *config.GraphQLOperationPolicy) {
	if policy == nil {
		return
	}
	if policy.AgentApprovalSignatureSecret != "" {
		policy.AgentApprovalSignatureSecret = redactedConfigSecret
	}
	for keyID, key := range policy.AgentApprovalSignatureKeys {
		redactAgentApprovalSignatureKey(&key)
		policy.AgentApprovalSignatureKeys[keyID] = key
	}
	for i := range policy.AgentApprovalSignaturePreviousSecrets {
		if policy.AgentApprovalSignaturePreviousSecrets[i] != "" {
			policy.AgentApprovalSignaturePreviousSecrets[i] = redactedConfigSecret
		}
	}
}

func redactAgentApprovalSignatureKey(key *config.AgentApprovalSignatureKeyConfig) {
	if key == nil {
		return
	}
	if key.Secret != "" {
		key.Secret = redactedConfigSecret
	}
}

func redactConfigValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case map[string]interface{}:
		redacted := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			if isSensitiveConfigKey(key) && item != nil {
				redacted[key] = redactedConfigSecret
				continue
			}
			redacted[key] = redactConfigValue(item)
		}
		return redacted
	case []interface{}:
		redacted := make([]interface{}, len(typed))
		for i, item := range typed {
			redacted[i] = redactConfigValue(item)
		}
		return redacted
	default:
		return value
	}
}

func isSensitiveConfigKey(key string) bool {
	var normalized strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			normalized.WriteRune(r)
		}
	}
	name := normalized.String()
	if name == "authorization" || name == "credential" || name == "credentials" {
		return true
	}
	if strings.Contains(name, "secret") || strings.Contains(name, "privatekey") {
		return true
	}
	for _, suffix := range []string{"password", "passwd", "token", "apikey", "accesskey"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return name == "token" || name == "clientkey"
}
