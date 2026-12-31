package gateway

import (
	"encoding/json"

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
