package config

import (
	"strings"
	"testing"
	"time"
)

func TestServicesConfigRuleRejectsInvalidGraphQLPersistedQueryField(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                       "/graphql",
					Methods:                    []string{"POST"},
					Protocol:                   "graphql",
					GraphQLPersistedQueryField: "extensions..persistedQuery",
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlPersistedQueryField") {
		t.Fatalf("expected graphqlPersistedQueryField validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLAllowedPersistedQuery(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                           "/graphql",
					Methods:                        []string{"POST"},
					Protocol:                       "graphql",
					GraphQLAllowedPersistedQueries: []string{"abc123", ""},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlAllowedPersistedQueries") {
		t.Fatalf("expected graphqlAllowedPersistedQueries validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLAllowedOperation(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                     "/graphql",
					Methods:                  []string{"POST"},
					Protocol:                 "graphql",
					GraphQLAllowedOperations: []string{"ChatQuery", ""},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlAllowedOperations") {
		t.Fatalf("expected graphqlAllowedOperations validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsNegativeGraphQLLimits(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:            "/graphql",
					Methods:         []string{"POST"},
					Protocol:        "graphql",
					GraphQLMaxDepth: -1,
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlMaxDepth") {
		t.Fatalf("expected graphqlMaxDepth validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAllowedGraphQLVariableValue(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                    "/graphql",
					Methods:                 []string{"POST"},
					Protocol:                "graphql",
					GraphQLAllowedVariables: []string{"tenantId", ""},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlAllowedVariables") {
		t.Fatalf("expected graphqlAllowedVariables validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyRequiredGraphQLVariableValue(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                     "/graphql",
					Methods:                  []string{"POST"},
					Protocol:                 "graphql",
					GraphQLRequiredVariables: []string{"tenantId", ""},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlRequiredVariables") {
		t.Fatalf("expected graphqlRequiredVariables validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLVariableRegex(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                 "/graphql",
					Methods:              []string{"POST"},
					Protocol:             "graphql",
					GraphQLVariableRegex: map[string]string{"tenantId": "["},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlVariableRegex") {
		t.Fatalf("expected graphqlVariableRegex validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLVariableAllowedValues(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                         "/graphql",
					Methods:                      []string{"POST"},
					Protocol:                     "graphql",
					GraphQLVariableAllowedValues: map[string][]string{"mode": {"", "safe"}},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlVariableAllowedValues") {
		t.Fatalf("expected graphqlVariableAllowedValues validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyRegex(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {VariableRegex: map[string]string{"tenantId": "["}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyResponseRegex(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {ResponseBodyBlockRegex: []string{"["}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyRequestRegex(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {RequestBodyBlockRegex: []string{"["}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies request regex validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyRequiredHeaderRegex(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {RequiredRequestHeaderRegex: map[string]string{"X-Agent-Session": "["}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies required header regex validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicySuccessEnvelope(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {SuccessResponseFields: map[string]string{"": "ok"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyResponseJSONField(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {ResponseJSONFields: map[string]string{"": "ok"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyResponseHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {ResponseHeaders: map[string]string{"": "bad"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyResponseStatusClass(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {ResponseTransformStatusClasses: []string{"6xx"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyRequestHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {RequestHeaders: map[string]string{"": "bad"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyPersistedQueryHash(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {AllowedPersistedQueries: []string{"abc123", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAllowedModel(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {AllowedModels: []string{"gpt-4.1-mini", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies allowedModels validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsNegativeGraphQLOperationPolicyMaxInputTokens(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {MaxInputTokens: -1},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies maxInputTokens validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsNegativeGraphQLOperationPolicyMaxMessages(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {MaxMessages: -1},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies maxMessages validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAllowedUpstreamHost(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {AllowedUpstreamHosts: []string{"api.openai.com", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies allowedUpstreamHosts validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentContextHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentContextHeaders: []string{"X-Agent-Id", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies agentContextHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentActionRisk(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentActionRisk: "root"},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies agentActionRisk validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentApprovalRequiredRisk(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalRequiredRisks: []string{"privileged", "root"}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalRequiredRisks") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalRequiredRisks validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentApprovalContextHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalContextHeaders: map[string]string{"X-Agent-Id": ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalContextHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalContextHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalRiskHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalRiskHeaders: []string{"X-Agent-Approved-Risk", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalRiskHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalRiskHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalHeaders: []string{"X-Agent-Approval-Id", " "}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalIDHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalIDHeaders: []string{"X-Agent-Approval-Id", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIDHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalIDHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalActionIDHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalActionIDHeaders: []string{"X-Agent-Approved-Action-Id", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalActionIDHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalActionIDHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalRequestBodyHashHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalRequestBodyHashHeaders: []string{"X-Agent-Approved-Request-Body-SHA256", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalRequestBodyHashHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalRequestBodyHashHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentApprovalIssuedAtHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalIssuedAtHeaders: []string{"X-Agent-Approval-Issued-At", " "}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIssuedAtHeaders") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalIssuedAtHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentApprovalMaxAge(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalMaxAge: "0s"},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalMaxAge") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalMaxAge validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentApprovalIDReplayWindow(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentApprovalIDReplayWindow: "-1s"},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIDReplayWindow") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalIDReplayWindow validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentApprovalIDReplayMaxEntries(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval:            true,
							RejectDuplicateAgentApprovalID:  true,
							AgentApprovalIDReplayMaxEntries: -1,
						},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIDReplayMaxEntries") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalIDReplayMaxEntries validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGraphQLOperationPolicyAgentApprovalReplayWithoutApproval(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {RejectDuplicateAgentApprovalID: true},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIDReplayWindow") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalIDReplayWindow dependency validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGraphQLOperationPolicyAgentApprovalSignatureWithoutSecret(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {RequireAgentApprovalSignature: true},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalSignatureSecret") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalSignatureSecret validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyGraphQLOperationPolicyAgentActionIDHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentActionIDHeaders: []string{"X-Agent-Action-Id", ""}},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "graphqlOperationPolicies") {
		t.Fatalf("expected graphqlOperationPolicies agentActionIDHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentActionIDReplayWindow(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {AgentActionIDReplayWindow: "soon"},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentActionIDReplayWindow") {
		t.Fatalf("expected graphqlOperationPolicies agentActionIDReplayWindow validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGraphQLOperationPolicyAgentActionIDReplayMaxEntries(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {
							RejectDuplicateAgentActionID:  true,
							AgentActionIDReplayMaxEntries: -1,
						},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentActionIDReplayMaxEntries") {
		t.Fatalf("expected graphqlOperationPolicies agentActionIDReplayMaxEntries validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsUnknownGraphQLOperationPolicyPreset(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ChatQuery": {Preset: "safe-chat"},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".preset") {
		t.Fatalf("expected graphql operation preset validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsUnknownAIPolicyPreset(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:           "/chat",
					Methods:        []string{"POST"},
					AIPolicyPreset: "safe-agent",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".aiPolicyPreset") {
		t.Fatalf("expected aiPolicyPreset validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsUnknownAIPolicyPresetChainEntry(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                "/chat",
					Methods:             []string{"POST"},
					AIPolicyPresetChain: []string{"safe-agent", "missing"},
					AIPolicyPresets: map[string]AIPolicyPreset{
						"safe-agent": {AllowedModels: []string{"gpt-4.1"}},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".aiPolicyPresetChain") {
		t.Fatalf("expected aiPolicyPresetChain validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentActionRisk(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:            "/chat",
					Methods:         []string{"POST"},
					AgentActionRisk: "god_mode",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentActionRisk") {
		t.Fatalf("expected agentActionRisk validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalRequiredRisk(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                       "/chat",
					Methods:                    []string{"POST"},
					AgentApprovalRequiredRisks: []string{"privileged", "god_mode"},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalRequiredRisks") {
		t.Fatalf("expected agentApprovalRequiredRisks validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalContextHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                       "/chat",
					Methods:                    []string{"POST"},
					BindAgentApprovalToContext: true,
					AgentApprovalContextHeaders: map[string]string{
						"X-Agent-Id": " ",
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalContextHeaders") {
		t.Fatalf("expected agentApprovalContextHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalRiskHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                     "/chat",
					Methods:                  []string{"POST"},
					BindAgentApprovalToRisk:  true,
					AgentApprovalRiskHeaders: []string{"X-Agent-Approved-Risk", " "},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalRiskHeaders") {
		t.Fatalf("expected agentApprovalRiskHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentContextHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                "/chat",
					Methods:             []string{"POST"},
					RequireAgentContext: true,
					AgentContextHeaders: []string{"X-Agent-Id", " "},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentContextHeaders") {
		t.Fatalf("expected agentContextHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                 "/chat",
					Methods:              []string{"POST"},
					RequireAgentApproval: true,
					AgentApprovalHeaders: []string{"X-Agent-Approval-Id", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalHeaders") {
		t.Fatalf("expected agentApprovalHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalActionIDHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                         "/chat",
					Methods:                      []string{"POST"},
					BindAgentApprovalToActionID:  true,
					AgentApprovalActionIDHeaders: []string{"X-Agent-Approved-Action-Id", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalActionIDHeaders") {
		t.Fatalf("expected agentApprovalActionIDHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalRequestBodyHashHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                                "/chat",
					Methods:                             []string{"POST"},
					BindAgentApprovalToRequestBodyHash:  true,
					AgentApprovalRequestBodyHashHeaders: []string{"X-Agent-Approved-Request-Body-SHA256", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalRequestBodyHashHeaders") {
		t.Fatalf("expected agentApprovalRequestBodyHashHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalIssuedAtHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                         "/chat",
					Methods:                      []string{"POST"},
					AgentApprovalIssuedAtHeaders: []string{"X-Agent-Approval-Issued-At", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalIssuedAtHeaders") {
		t.Fatalf("expected agentApprovalIssuedAtHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalMaxAge(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                "/chat",
					Methods:             []string{"POST"},
					AgentApprovalMaxAge: "-1s",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalMaxAge") {
		t.Fatalf("expected agentApprovalMaxAge validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalIDReplayWindow(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                           "/chat",
					Methods:                        []string{"POST"},
					RejectDuplicateAgentApprovalID: true,
					AgentApprovalIDReplayWindow:    "0s",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalIDReplayWindow") {
		t.Fatalf("expected agentApprovalIDReplayWindow validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalIDReplayMaxEntries(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                            "/chat",
					Methods:                         []string{"POST"},
					RequireAgentApproval:            true,
					RejectDuplicateAgentApprovalID:  true,
					AgentApprovalIDReplayMaxEntries: -1,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalIDReplayMaxEntries") {
		t.Fatalf("expected agentApprovalIDReplayMaxEntries validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalReplayMaxEntriesWithoutReplay(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                            "/chat",
					Methods:                         []string{"POST"},
					RequireAgentApproval:            true,
					AgentApprovalIDReplayMaxEntries: 100,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalIDReplayMaxEntries") {
		t.Fatalf("expected agentApprovalIDReplayMaxEntries dependency validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalReplayWithoutApproval(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                           "/chat",
					Methods:                        []string{"POST"},
					RejectDuplicateAgentApprovalID: true,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalIDReplayWindow") {
		t.Fatalf("expected agentApprovalIDReplayWindow dependency validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsAgentApprovalReplayForRequiredRisk(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                           "/chat",
					Methods:                        []string{"POST"},
					AgentApprovalRequiredRisks:     []string{"privileged"},
					RejectDuplicateAgentApprovalID: true,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected risk-required agent approval replay config to validate, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAIPolicyPresetAgentApprovalReplayWithoutApproval(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		AIPolicyPresets: map[string]AIPolicyPreset{
			"approval-replay": {RejectDuplicateAgentApprovalID: true},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:    "/chat",
					Methods: []string{"POST"},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalIDReplayWindow") {
		t.Fatalf("expected aiPolicyPresets agentApprovalIDReplayWindow dependency validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalSignatureWithoutSecret(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalSignatureSecret") {
		t.Fatalf("expected agentApprovalSignatureSecret validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsAgentApprovalSignatureSecretEnv(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                                     "/chat",
					Methods:                                  []string{"POST"},
					RequireAgentApprovalSignature:            true,
					AgentApprovalSignatureSecretEnv:          "IKET_APPROVAL_SIGNATURE_SECRET",
					AgentApprovalSignaturePreviousSecretEnvs: []string{"IKET_OLD_APPROVAL_SIGNATURE_SECRET"},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected agent approval signature env config to validate, got %v", err)
	}
}

func TestServicesConfigRuleAllowsAgentApprovalSignatureKeys(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					AgentApprovalSignatureKeyID:   "approval-v2",
					AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
						"approval-v1": {Secret: "old-secret", Disabled: true},
						"approval-v2": {
							SecretEnv: "IKET_APPROVAL_V2_SECRET",
							NotBefore: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano),
							NotAfter:  time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
						},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected agent approval signature key config to validate, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalSignatureKeyIDWithoutKey(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					AgentApprovalSignatureKeyID:   "approval-v3",
					AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
						"approval-v2": {Secret: "approval-secret"},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalSignatureKeyID") {
		t.Fatalf("expected agentApprovalSignatureKeyID validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalSignatureKeyWithoutSecret(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
						"approval-v2": {},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalSignatureKeys") {
		t.Fatalf("expected agentApprovalSignatureKeys validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalSignatureKeyInvalidNotBefore(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
						"approval-v2": {Secret: "approval-secret", NotBefore: "soon"},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "notBefore") {
		t.Fatalf("expected agentApprovalSignatureKeys notBefore validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsAgentApprovalSignatureKeyInvalidWindow(t *testing.T) {
	now := time.Now().UTC()
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RequireAgentApprovalSignature: true,
					AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
						"approval-v2": {
							Secret:    "approval-secret",
							NotBefore: now.Add(time.Hour).Format(time.RFC3339Nano),
							NotAfter:  now.Format(time.RFC3339Nano),
						},
					},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "notBefore") {
		t.Fatalf("expected agentApprovalSignatureKeys notBefore/notAfter validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGraphQLOperationPolicyAgentApprovalSignatureKeyIDWithoutKey(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApprovalSignature: true,
							AgentApprovalSignatureKeyID:   "graphql-v3",
							AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
								"graphql-v2": {Secret: "approval-secret"},
							},
						},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalSignatureKeyID") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalSignatureKeyID validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGraphQLOperationPolicyAgentApprovalSignatureKeyInvalidNotAfter(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApprovalSignature: true,
							AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
								"graphql-v2": {Secret: "approval-secret", NotAfter: "later"},
							},
						},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "notAfter") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalSignatureKeys notAfter validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGraphQLOperationPolicyAgentApprovalSignatureKeyWithoutSecret(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApprovalSignature: true,
							AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
								"graphql-v2": {},
							},
						},
					},
					Backends: []Backend{
						{URLPattern: "/graphql"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "agentApprovalSignatureKeys") {
		t.Fatalf("expected graphqlOperationPolicies agentApprovalSignatureKeys validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentApprovalSignaturePreviousSecretEnv(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                                     "/chat",
					Methods:                                  []string{"POST"},
					RequireAgentApprovalSignature:            true,
					AgentApprovalSignatureSecret:             "approval-secret",
					AgentApprovalSignaturePreviousSecretEnvs: []string{"IKET_OLD_APPROVAL_SIGNATURE_SECRET", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalSignaturePreviousSecretEnvs") {
		t.Fatalf("expected agentApprovalSignaturePreviousSecretEnvs validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentApprovalSignatureMaxAge(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                         "/chat",
					Methods:                      []string{"POST"},
					AgentApprovalSignatureSecret: "approval-secret",
					AgentApprovalSignatureMaxAge: "0s",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentApprovalSignatureMaxAge") {
		t.Fatalf("expected agentApprovalSignatureMaxAge validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsEmptyAgentActionIDHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                 "/chat",
					Methods:              []string{"POST"},
					RequireAgentActionID: true,
					AgentActionIDHeaders: []string{"X-Agent-Action-Id", ""},
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentActionIDHeaders") {
		t.Fatalf("expected agentActionIDHeaders validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentActionIDReplayWindow(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                      "/chat",
					Methods:                   []string{"POST"},
					AgentActionIDReplayWindow: "0s",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentActionIDReplayWindow") {
		t.Fatalf("expected agentActionIDReplayWindow validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidAgentActionIDReplayMaxEntries(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:                          "/chat",
					Methods:                       []string{"POST"},
					RejectDuplicateAgentActionID:  true,
					AgentActionIDReplayMaxEntries: -1,
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".agentActionIDReplayMaxEntries") {
		t.Fatalf("expected agentActionIDReplayMaxEntries validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsServiceLevelAIPolicyPresetReference(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				AIPolicyPresets: map[string]AIPolicyPreset{
					"safe-agent": {
						AllowedModels: []string{"gpt-4.1"},
					},
				},
				Routes: []RouterConfig{{
					Path:           "/chat",
					Methods:        []string{"POST"},
					AIPolicyPreset: "safe-agent",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected service-level aiPolicyPreset reference to validate, got %v", err)
	}
}

func TestServicesConfigRuleAllowsAIPolicyPresetAgentContext(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		AIPolicyPresets: map[string]AIPolicyPreset{
			"agent-action": {
				RequireAgentContext:                 true,
				AgentContextHeaders:                 []string{"X-Agent-Id", "X-Agent-Purpose"},
				RequireAgentApproval:                true,
				AgentApprovalHeaders:                []string{"X-Agent-Approval-Id"},
				AgentApprovalRequiredRisks:          []string{"privileged", "sends_money"},
				BindAgentApprovalToContext:          true,
				AgentApprovalContextHeaders:         map[string]string{"X-Agent-Id": "X-Agent-Approved-Agent-Id"},
				BindAgentApprovalToRisk:             true,
				AgentApprovalRiskHeaders:            []string{"X-Agent-Approved-Risk"},
				BindAgentApprovalToActionID:         true,
				AgentApprovalActionIDHeaders:        []string{"X-Agent-Approved-Action-Id"},
				BindAgentApprovalToRequestBodyHash:  true,
				AgentApprovalRequestBodyHashHeaders: []string{"X-Agent-Approved-Request-Body-SHA256"},
				AgentApprovalIssuedAtHeaders:        []string{"X-Agent-Approval-Issued-At"},
				AgentApprovalMaxAge:                 "5m",
				RequireAgentApprovalSignature:       true,
				AgentApprovalSignatureKeyID:         "approval-v2",
				AgentApprovalSignatureKeyIDHeader:   "X-Agent-Approval-Key-Id",
				AgentApprovalSignatureKeys: map[string]AgentApprovalSignatureKeyConfig{
					"approval-v2": {SecretEnv: "IKET_APPROVAL_V2_SECRET"},
				},
				AgentApprovalSignatureSecret:             "approval-secret",
				AgentApprovalSignatureSecretEnv:          "IKET_APPROVAL_SIGNATURE_SECRET",
				AgentApprovalSignaturePreviousSecrets:    []string{"old-approval-secret"},
				AgentApprovalSignaturePreviousSecretEnvs: []string{"IKET_OLD_APPROVAL_SIGNATURE_SECRET"},
				AgentApprovalSignatureHeader:             "X-Agent-Approval-Signature",
				AgentApprovalSignatureTimestampHeader:    "X-Agent-Approval-Signature-Timestamp",
				AgentApprovalSignatureMaxAge:             "5m",
				RequireAgentActionID:                     true,
				AgentActionIDHeaders:                     []string{"X-Agent-Action-Id"},
				RejectDuplicateAgentActionID:             true,
				AgentActionIDReplayWindow:                "10m",
				AgentActionRisk:                          "writes_data",
			},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:           "/chat",
					Methods:        []string{"POST"},
					AIPolicyPreset: "agent-action",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected agent-action aiPolicyPreset reference to validate, got %v", err)
	}
}

func TestServicesConfigRuleAllowsGlobalAIPolicyPresetReference(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		AIPolicyPresets: map[string]AIPolicyPreset{
			"safe-agent": {
				AllowedModels: []string{"gpt-4.1"},
			},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "agent",
				Host: "http://agent:8080",
				Routes: []RouterConfig{{
					Path:           "/chat",
					Methods:        []string{"POST"},
					AIPolicyPreset: "safe-agent",
					Backends: []Backend{
						{URLPattern: "/chat"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected global aiPolicyPreset reference to validate, got %v", err)
	}
}
