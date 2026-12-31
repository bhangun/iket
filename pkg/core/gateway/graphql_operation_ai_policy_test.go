package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/metrics"
)

func TestGraphQLRouteOperationPolicyCanOverrideAllowedModels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:          "/graphql",
					Methods:       []string{"POST"},
					Protocol:      "graphql",
					AllowedModels: []string{"gpt-4.1-mini"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {AllowedModels: []string{"gpt-4.1"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","model":"gpt-4.1"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanRequireAgentContext(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentContext: true,
							AgentContextHeaders: []string{"X-Agent-Id"},
							AgentActionRisk:     "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_context" {
		t.Fatalf("expected agent context policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for missing operation agent context")
	}
}

func TestGraphQLRouteOperationPolicyCanRequireAgentActionID(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentActionID: true,
							AgentActionIDHeaders: []string{"X-Action-Key"},
							AgentActionRisk:      "writes_data",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_action_id" {
		t.Fatalf("expected agent action id policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for missing operation agent action id")
	}
}

func TestGraphQLRouteOperationReplayScopesAgentActionIDByOperation(t *testing.T) {
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	collector := metrics.NewCollector()

	operationPolicy := config.GraphQLOperationPolicy{
		RequireAgentActionID:          true,
		RejectDuplicateAgentActionID:  true,
		AgentActionIDReplayWindow:     "5m",
		AgentActionIDReplayMaxEntries: 1,
		AgentActionRisk:               "writes_data",
	}
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation":  operationPolicy,
						"AdminMutation": operationPolicy,
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	newGraphQLRequest := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentActionIDHeader, "act-shared")
		return req
	}

	toolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(toolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if toolRec.Code != http.StatusOK {
		t.Fatalf("expected first operation request 200 response, got %d body=%q", toolRec.Code, toolRec.Body.String())
	}

	adminRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(adminRec, newGraphQLRequest(`{"query":"mutation AdminMutation { runAdminTool }","operationName":"AdminMutation"}`))
	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected second operation with same action id to pass, got %d body=%q", adminRec.Code, adminRec.Body.String())
	}

	duplicateToolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(duplicateToolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if duplicateToolRec.Code != http.StatusConflict {
		t.Fatalf("expected duplicate same-operation action id to be rejected, got %d body=%q", duplicateToolRec.Code, duplicateToolRec.Body.String())
	}
	if upstreamCalls != 2 {
		t.Fatalf("expected only two accepted operation requests to reach upstream, got %d calls", upstreamCalls)
	}
	requireMetricContains(t, collector,
		`route="/graphql#ToolMutation"`,
		`route="/graphql#AdminMutation"`,
		`kind="agent_action_id"`,
	)
}

func TestGraphQLRouteReplayMetricsBoundUnconfiguredOperationLabel(t *testing.T) {
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	collector := metrics.NewCollector()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                         "/graphql",
					Methods:                      []string{"POST"},
					Protocol:                     "graphql",
					RequireAgentActionID:         true,
					RejectDuplicateAgentActionID: true,
					AgentActionIDReplayWindow:    "5m",
					AgentActionRisk:              "writes_data",
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	newGraphQLRequest := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentActionIDHeader, "act-shared")
		return req
	}

	toolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(toolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if toolRec.Code != http.StatusOK {
		t.Fatalf("expected first unconfigured operation request 200 response, got %d body=%q", toolRec.Code, toolRec.Body.String())
	}

	adminRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(adminRec, newGraphQLRequest(`{"query":"mutation AdminMutation { runAdminTool }","operationName":"AdminMutation"}`))
	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected second unconfigured operation with same action id to pass, got %d body=%q", adminRec.Code, adminRec.Body.String())
	}

	duplicateToolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(duplicateToolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if duplicateToolRec.Code != http.StatusConflict {
		t.Fatalf("expected duplicate same-operation action id to be rejected, got %d body=%q", duplicateToolRec.Code, duplicateToolRec.Body.String())
	}
	if upstreamCalls != 2 {
		t.Fatalf("expected only two accepted unconfigured operation requests to reach upstream, got %d calls", upstreamCalls)
	}
	requireMetricContains(t, collector,
		`route="/graphql#unconfigured_operation"`,
		`kind="agent_action_id"`,
	)
	requireMetricNotContains(t, collector,
		`route="/graphql#ToolMutation"`,
		`route="/graphql#AdminMutation"`,
	)
}

func TestGraphQLRouteReplayMaxEntriesBoundsUnconfiguredOperationsTogether(t *testing.T) {
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	collector := metrics.NewCollector()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                          "/graphql",
					Methods:                       []string{"POST"},
					Protocol:                      "graphql",
					RequireAgentActionID:          true,
					RejectDuplicateAgentActionID:  true,
					AgentActionIDReplayWindow:     "5m",
					AgentActionIDReplayMaxEntries: 1,
					AgentActionRisk:               "writes_data",
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	newGraphQLRequest := func(body string, actionID string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentActionIDHeader, actionID)
		return req
	}

	toolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(toolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`, "act-tool"))
	if toolRec.Code != http.StatusOK {
		t.Fatalf("expected first unconfigured operation request 200 response, got %d body=%q", toolRec.Code, toolRec.Body.String())
	}

	adminRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(adminRec, newGraphQLRequest(`{"query":"mutation AdminMutation { runAdminTool }","operationName":"AdminMutation"}`, "act-admin"))
	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected second unconfigured operation request to pass, got %d body=%q", adminRec.Code, adminRec.Body.String())
	}

	evictedToolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(evictedToolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`, "act-tool"))
	if evictedToolRec.Code != http.StatusOK {
		t.Fatalf("expected oldest unconfigured operation action id to be evicted by shared max entries, got %d body=%q", evictedToolRec.Code, evictedToolRec.Body.String())
	}
	if upstreamCalls != 3 {
		t.Fatalf("expected three upstream calls, got %d", upstreamCalls)
	}
	requireMetricContains(t, collector,
		"gateway_agent_replay_evictions_total",
		"gateway_agent_replay_entries",
		"gateway_agent_replay_max_entries",
		`route="/graphql#unconfigured_operation"`,
		`kind="agent_action_id"`,
	)
	requireMetricNotContains(t, collector,
		`route="/graphql#ToolMutation"`,
		`route="/graphql#AdminMutation"`,
	)
}

func TestGraphQLRouteOperationPolicyCanRequireAgentApproval(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentContext:  true,
							AgentContextHeaders:  []string{"X-Agent-Id"},
							RequireAgentApproval: true,
							AgentApprovalHeaders: []string{"X-Approval-Token"},
							AgentActionRisk:      "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Id", "agent-123")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for missing operation agent approval")
	}
}

func TestGraphQLRouteOperationReplayScopesAgentApprovalIDByOperation(t *testing.T) {
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	collector := metrics.NewCollector()

	operationPolicy := config.GraphQLOperationPolicy{
		RequireAgentApproval:           true,
		RejectDuplicateAgentApprovalID: true,
		AgentApprovalIDReplayWindow:    "5m",
		AgentActionRisk:                "privileged",
	}
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation":  operationPolicy,
						"AdminMutation": operationPolicy,
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false), Metrics: collector}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	newGraphQLRequest := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-Approval-Id", "approval-shared")
		req.Header.Set("X-Agent-Approved-By", "ops-lead")
		return req
	}

	toolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(toolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if toolRec.Code != http.StatusOK {
		t.Fatalf("expected first operation request 200 response, got %d body=%q", toolRec.Code, toolRec.Body.String())
	}

	adminRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(adminRec, newGraphQLRequest(`{"query":"mutation AdminMutation { runAdminTool }","operationName":"AdminMutation"}`))
	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected second operation with same approval id to pass, got %d body=%q", adminRec.Code, adminRec.Body.String())
	}

	duplicateToolRec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(duplicateToolRec, newGraphQLRequest(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	if duplicateToolRec.Code != http.StatusConflict {
		t.Fatalf("expected duplicate same-operation approval id to be rejected, got %d body=%q", duplicateToolRec.Code, duplicateToolRec.Body.String())
	}
	if upstreamCalls != 2 {
		t.Fatalf("expected only two accepted operation requests to reach upstream, got %d calls", upstreamCalls)
	}
	requireMetricContains(t, collector,
		`route="/graphql#ToolMutation"`,
		`route="/graphql#AdminMutation"`,
		`kind="agent_approval_id"`,
	)
}

func TestGraphQLRouteOperationPolicyCanRequireApprovalForRisk(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							AgentActionRisk:            "privileged",
							AgentApprovalRequiredRisks: []string{"privileged", "sends_money"},
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for approval-required operation risk")
	}
}

func TestGraphQLRouteOperationPolicyCanBindApprovalToActionID(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentActionID:        true,
							RequireAgentApproval:        true,
							BindAgentApprovalToActionID: true,
							AgentActionRisk:             "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(agentActionIDHeader, "act-graphql")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approved-Action-Id", "act-other")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for mismatched operation approval action id")
	}
}

func TestGraphQLRouteOperationPolicyCanRejectStaleAgentApproval(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval: true,
							AgentApprovalMaxAge:  "5m",
							AgentActionRisk:      "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approval-Issued-At", time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for stale operation approval")
	}
}

func TestGraphQLRouteOperationPolicyCanRequireSignedAgentApproval(t *testing.T) {
	t.Setenv("IKET_GRAPHQL_APPROVAL_SIGNATURE_SECRET", "approval-secret")

	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	route := config.RouterConfig{
		Path:     "/graphql",
		Methods:  []string{"POST"},
		Protocol: "graphql",
		GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
			"ToolMutation": {
				RequireAgentApproval:          true,
				RequireAgentApprovalSignature: true,
				AgentApprovalSignatureKeys: map[string]config.AgentApprovalSignatureKeyConfig{
					"graphql-v2": {SecretEnv: "IKET_GRAPHQL_APPROVAL_SIGNATURE_SECRET"},
				},
				AgentActionRisk: "privileged",
			},
		},
		Backends: []config.Backend{
			{URLPattern: "/"},
		},
	}
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name:   "agent",
				Host:   upstream.URL,
				Routes: []config.RouterConfig{route},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approval-Key-Id", "graphql-v2")
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	req.Header.Set("X-Agent-Approval-Signature-Timestamp", timestamp)
	operationPolicy := route.GraphQLOperationPolicies["ToolMutation"]
	effectiveRoute := applyAIPolicyToRoute(applyRouteAIPreset(route), &operationPolicy)
	req.Header.Set("X-Agent-Approval-Signature", testAgentApprovalSignature(t, "wrong-secret", timestamp, req, effectiveRoute))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for invalid operation approval signature")
	}
}

func TestGraphQLRouteOperationPolicyCanBindApprovalToRisk(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval:    true,
							BindAgentApprovalToRisk: true,
							AgentActionRisk:         "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approved-Risk", "read_only")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for mismatched operation approval risk")
	}
}

func TestGraphQLRouteOperationPolicyCanBindApprovalToRequestBodyHash(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentApproval:               true,
							BindAgentApprovalToRequestBodyHash: true,
							AgentActionRisk:                    "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	body := `{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation","variables":{"amount":100}}`
	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approved-Request-Body-SHA256", testRequestBodySHA256(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation","variables":{"amount":200}}`))
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for mismatched operation approval request body hash")
	}
}

func TestGraphQLRouteOperationPolicyCanBindApprovalToContext(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ToolMutation": {
							RequireAgentContext:        true,
							RequireAgentApproval:       true,
							BindAgentApprovalToContext: true,
							AgentActionRisk:            "privileged",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"mutation ToolMutation { runTool }","operationName":"ToolMutation"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Id", "agent-123")
	req.Header.Set("X-Agent-Session", "sess-123")
	req.Header.Set("X-Agent-Purpose", "rotate-secret")
	req.Header.Set("X-Agent-Approval-Id", "approval-graphql")
	req.Header.Set("X-Agent-Approved-By", "ops-lead")
	req.Header.Set("X-Agent-Approved-Agent-Id", "agent-other")
	req.Header.Set("X-Agent-Approved-Session", "sess-123")
	req.Header.Set("X-Agent-Approved-Purpose", "rotate-secret")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 response, got %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(policyHitHeader) != "agent_approval" {
		t.Fatalf("expected agent approval policy hit, got %q", rec.Header().Get(policyHitHeader))
	}
	if upstreamCalled {
		t.Fatalf("expected upstream not to be called for mismatched operation approval context")
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideAllowedTools(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:             "/graphql",
					Methods:          []string{"POST"},
					Protocol:         "graphql",
					AllowedToolNames: []string{"file_lookup"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {AllowedToolNames: []string{"web_search"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","tools":[{"name":"web_search"}]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideTokenBudgets(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:              "/graphql",
					Methods:           []string{"POST"},
					Protocol:          "graphql",
					MaxInputTokens:    1024,
					InputTokensField:  "max_prompt_tokens",
					MaxOutputTokens:   128,
					OutputTokensField: "max_tokens",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {
							MaxInputTokens:    4096,
							InputTokensField:  "max_prompt_tokens",
							MaxOutputTokens:   512,
							OutputTokensField: "max_tokens",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","max_prompt_tokens":2048,"max_tokens":256}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideConversationBudgets(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:           "/graphql",
					Methods:        []string{"POST"},
					Protocol:       "graphql",
					MaxMessages:    2,
					MessagesField:  "messages",
					MaxToolCalls:   1,
					ToolCallsField: "tools",
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {
							MaxMessages:    4,
							MessagesField:  "messages",
							MaxToolCalls:   2,
							ToolCallsField: "tools",
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","messages":[{"role":"system"},{"role":"user"},{"role":"assistant"}],"tools":[{"name":"web_search"},{"name":"file_lookup"}]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideRequestBodyBlockRegex(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                  "/graphql",
					Methods:               []string{"POST"},
					Protocol:              "graphql",
					RequestBodyBlockRegex: []string{"ROUTE_BLOCKED"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {RequestBodyBlockRegex: []string{"OP_BLOCKED"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","prompt":"ROUTE_BLOCKED only"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideRequestPIIPolicy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                 "/graphql",
					Methods:              []string{"POST"},
					Protocol:             "graphql",
					RequestPIIBlockTypes: []string{"email"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {RequestPIIBlockTypes: []string{"api_key"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery","prompt":"contact me at dev@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideRequiredRequestHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                   "/graphql",
					Methods:                []string{"POST"},
					Protocol:               "graphql",
					RequiredRequestHeaders: []string{"Authorization"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {RequiredRequestHeaders: []string{"X-Agent-Session"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Session", "sess-123")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideRequiredRequestHeaderRegex(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					RequiredRequestHeaderRegex: map[string]string{
						"Authorization": "^Bearer .+$",
					},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {RequiredRequestHeaderRegex: map[string]string{"X-Agent-Session": "^sess-[a-z0-9]+$"}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Session", "sess-abc123")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyCanOverrideAllowedUpstreamHosts(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("failed to parse upstream URL: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:                 "/graphql",
					Methods:              []string{"POST"},
					Protocol:             "graphql",
					AllowedUpstreamHosts: []string{"api.openai.com"},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {AllowedUpstreamHosts: []string{upstreamURL.Hostname()}},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestGraphQLRouteOperationPolicyPresetCanApplyAndOverrideAllowedUpstreamHosts(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("failed to parse upstream URL: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:     "/graphql",
					Methods:  []string{"POST"},
					Protocol: "graphql",
					GraphQLOperationPresets: map[string]config.GraphQLOperationPolicy{
						"safe-chat": {
							RequiredRequestHeaders: []string{"X-Agent-Session"},
							AllowedUpstreamHosts:   []string{"api.openai.com"},
						},
					},
					GraphQLOperationPolicies: map[string]config.GraphQLOperationPolicy{
						"ChatQuery": {
							Preset:               "safe-chat",
							AllowedUpstreamHosts: []string{upstreamURL.Hostname()},
						},
					},
					Backends: []config.Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/graphql", strings.NewReader(`{"query":"query ChatQuery { ping }","operationName":"ChatQuery"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Session", "sess-abc123")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 response, got %d body=%q", rec.Code, rec.Body.String())
	}
}
