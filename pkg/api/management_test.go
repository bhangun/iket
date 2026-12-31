package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/credentials"
	"github.com/bhangun/iket/pkg/core/engine"
	gatewayruntime "github.com/bhangun/iket/pkg/core/runtime"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
	apikeyplugin "github.com/bhangun/iket/pkg/plugin/apikey"
)

func newNotificationTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	defer func() {
		if r := recover(); r != nil {
			t.Skipf("skipping webhook notification test in this environment: %v", r)
		}
	}()
	server = httptest.NewServer(handler)
	return server
}

func mustTestGateway(t *testing.T, cfg *config.Config) *gatewayruntime.Gateway {
	t.Helper()
	return newRuntimeManagementTestGateway(t, cfg)
}

func apiKeyDiagnosticsTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"enabled":                            true,
				"usage_observer_async":               true,
				"usage_observer_timeout":             "250ms",
				"usage_observer_async_max_in_flight": 7,
				"clients": []interface{}{
					map[string]interface{}{
						"id":       "client-a",
						"name":     "Client A",
						"key_hash": credentials.APIKeyHash("secret"),
					},
				},
			},
		},
	}
}

type managementStatefulPlugin struct {
	name            string
	enabled         bool
	initializeCalls int
}

func (p *managementStatefulPlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (p *managementStatefulPlugin) Priority() int { return 0 }
func (p *managementStatefulPlugin) Execute(*engine.ExecutionContext) error { return nil }
func (p *managementStatefulPlugin) OnFailure() engine.FailureMode { return engine.FailureModeFailOpen }
func (p *managementStatefulPlugin) Timeout() time.Duration { return time.Second }

func (p *managementStatefulPlugin) Name() string {
	return p.name
}

func (p *managementStatefulPlugin) Initialize(pluginCfg map[string]interface{}) error {
	p.initializeCalls++
	enabled, ok := pluginCfg["enabled"].(bool)
	if !ok {
		enabled = true
	}
	p.enabled = enabled
	return nil
}

type managementDiagnosticsOnlyPlugin struct {
	name        string
	diagnostics map[string]interface{}
}

func (p *managementDiagnosticsOnlyPlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (p *managementDiagnosticsOnlyPlugin) Priority() int { return 0 }
func (p *managementDiagnosticsOnlyPlugin) Execute(*engine.ExecutionContext) error { return nil }
func (p *managementDiagnosticsOnlyPlugin) OnFailure() engine.FailureMode { return engine.FailureModeFailOpen }
func (p *managementDiagnosticsOnlyPlugin) Timeout() time.Duration { return time.Second }

func (p *managementDiagnosticsOnlyPlugin) Name() string {
	return p.name
}

func (p *managementDiagnosticsOnlyPlugin) Initialize(map[string]interface{}) error {
	return nil
}

func (p *managementDiagnosticsOnlyPlugin) Diagnostics() map[string]interface{} {
	return p.diagnostics
}

func newPluginFilterManagementAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry(logging.NewLogger(false))
	apiKeyPlugin := &apikeyplugin.APIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(&managementAPIKeyPhasePlugin{APIKeyPlugin: apiKeyPlugin}); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	if err := registry.Register(asManagementTestPhasePlugin(&managementDiagnosticsOnlyPlugin{
		name: "diagnostics-only",
		diagnostics: map[string]interface{}{
			"status":        "degraded",
			"warning_codes": []string{"export_backlog"},
		},
	})); err != nil {
		t.Fatalf("failed to register diagnostics-only plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)
}

func newStatefulPluginManagementAPI(t *testing.T, cfg *config.Config) (*ManagementAPI, *managementStatefulPlugin) {
	t.Helper()
	registry := plugin.NewRegistry(logging.NewLogger(false))
	statefulPlugin := &managementStatefulPlugin{name: "stateful"}
	pluginCfg, _ := cfg.GetPluginConfig("stateful")
	if err := statefulPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize stateful plugin: %v", err)
	}
	if err := registry.Register(asManagementTestPhasePlugin(statefulPlugin)); err != nil {
		t.Fatalf("failed to register stateful plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry), statefulPlugin
}

func pluginMutationPolicyTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				RequireLabel:   true,
				EnforcedScopes: []string{"plugins"},
			},
		},
		Plugins: map[string]map[string]interface{}{
			"stateful": {
				"enabled": true,
			},
		},
	}
}

func newAPIKeyManagementAPI(t *testing.T, cfg *config.Config, options ...ManagementAPIOption) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry(logging.NewLogger(false))
	apiKeyPlugin := &apikeyplugin.APIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(&managementAPIKeyPhasePlugin{APIKeyPlugin: apiKeyPlugin}); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)
	for _, option := range options {
		if option != nil {
			option(api)
		}
	}
	return api
}

type fixedAPIKeyGenerator struct {
	key string
}

func (g fixedAPIKeyGenerator) GenerateAPIKey() (string, error) {
	return g.key, nil
}

type recordingClientLifecycleHook struct {
	beforeAdd       ClientLifecycleEvent
	afterAdd        ClientLifecycleEvent
	beforeStatus    ClientLifecycleEvent
	afterStatus     ClientLifecycleEvent
	beforeUpdate    ClientLifecycleEvent
	afterUpdate     ClientLifecycleEvent
	beforeRotate    ClientLifecycleEvent
	afterRotate     ClientLifecycleEvent
	beforeRemove    ClientLifecycleEvent
	afterRemove     ClientLifecycleEvent
	beforeAddErr    error
	beforeStatusErr error
	beforeUpdateErr error
	beforeRotateErr error
	beforeRemoveErr error
}

func assertClientLifecycleIdentity(t *testing.T, event ClientLifecycleEvent, clientID string) {
	t.Helper()
	if event.Identity == nil {
		t.Fatalf("expected lifecycle event identity for %s, got nil in %+v", clientID, event)
	}
	if event.Identity.Kind != authcontext.PrincipalIdentityClient ||
		event.Identity.Source != "apikey" ||
		event.Identity.Value != clientID ||
		event.Identity.Sensitive {
		t.Fatalf("expected API-key client lifecycle identity for %s, got %+v", clientID, event.Identity)
	}
}

func (h *recordingClientLifecycleHook) BeforeClientAdd(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeAdd = event
	return h.beforeAddErr
}

func (h *recordingClientLifecycleHook) AfterClientAdd(_ context.Context, event ClientLifecycleEvent) {
	h.afterAdd = event
}

func (h *recordingClientLifecycleHook) BeforeClientStatusChange(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeStatus = event
	return h.beforeStatusErr
}

func (h *recordingClientLifecycleHook) AfterClientStatusChange(_ context.Context, event ClientLifecycleEvent) {
	h.afterStatus = event
}

func (h *recordingClientLifecycleHook) BeforeClientUpdate(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeUpdate = event
	return h.beforeUpdateErr
}

func (h *recordingClientLifecycleHook) AfterClientUpdate(_ context.Context, event ClientLifecycleEvent) {
	h.afterUpdate = event
}

func (h *recordingClientLifecycleHook) BeforeClientRotate(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeRotate = event
	return h.beforeRotateErr
}

func (h *recordingClientLifecycleHook) AfterClientRotate(_ context.Context, event ClientLifecycleEvent) {
	h.afterRotate = event
}

func (h *recordingClientLifecycleHook) BeforeClientRemove(_ context.Context, event ClientLifecycleEvent) error {
	h.beforeRemove = event
	return h.beforeRemoveErr
}

func (h *recordingClientLifecycleHook) AfterClientRemove(_ context.Context, event ClientLifecycleEvent) {
	h.afterRemove = event
}

type failingAPIKeyPlugin struct {
	initializeCalls int
}

func (p *failingAPIKeyPlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (p *failingAPIKeyPlugin) Priority() int { return 0 }
func (p *failingAPIKeyPlugin) Execute(*engine.ExecutionContext) error { return nil }
func (p *failingAPIKeyPlugin) OnFailure() engine.FailureMode { return engine.FailureModeFailOpen }
func (p *failingAPIKeyPlugin) Timeout() time.Duration { return time.Second }

func (p *failingAPIKeyPlugin) Name() string {
	return "apikey"
}

func (p *failingAPIKeyPlugin) Initialize(map[string]interface{}) error {
	p.initializeCalls++
	if p.initializeCalls > 1 {
		return fmt.Errorf("api key runtime reload failed")
	}
	return nil
}

func newFailingAPIKeyManagementAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	registry := plugin.NewRegistry(logging.NewLogger(false))
	apiKeyPlugin := &failingAPIKeyPlugin{}
	pluginCfg, _ := cfg.GetPluginConfig("apikey")
	if err := apiKeyPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize api key plugin: %v", err)
	}
	if err := registry.Register(apiKeyPlugin); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)
}

func clientMutationPolicyTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled:        true,
				RequireLabel:   true,
				EnforcedScopes: []string{"clients"},
			},
		},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"enabled": true,
				"clients": []interface{}{
					map[string]interface{}{
						"id":     "client-a",
						"name":   "Client A",
						"key":    "key-a",
						"group":  "ops",
						"scopes": []interface{}{"read"},
						"tags":   []interface{}{"green"},
					},
				},
			},
		},
	}
}

func apikeyClientCount(t *testing.T, cfg *config.Config) int {
	t.Helper()
	clients, ok := cfg.Plugins["apikey"]["clients"].([]interface{})
	if !ok {
		t.Fatalf("expected api key clients slice, got %T", cfg.Plugins["apikey"]["clients"])
	}
	return len(clients)
}

func apikeyClientKeyAt(t *testing.T, cfg *config.Config, index int) string {
	t.Helper()
	client := apikeyClientAt(t, cfg, index)
	return stringValue(client["key"])
}

func apikeyClientHashAt(t *testing.T, cfg *config.Config, index int) string {
	t.Helper()
	client := apikeyClientAt(t, cfg, index)
	return stringValue(client["key_hash"])
}

func apikeyClientEnabledAt(t *testing.T, cfg *config.Config, index int) bool {
	t.Helper()
	return apikeyClientEntryEnabled(apikeyClientAt(t, cfg, index))
}

func apikeyClientAt(t *testing.T, cfg *config.Config, index int) map[string]interface{} {
	t.Helper()
	clients, ok := cfg.Plugins["apikey"]["clients"].([]interface{})
	if !ok {
		t.Fatalf("expected api key clients slice, got %T", cfg.Plugins["apikey"]["clients"])
	}
	if index < 0 || index >= len(clients) {
		t.Fatalf("client index %d out of range for %d clients", index, len(clients))
	}
	client, ok := clients[index].(map[string]interface{})
	if !ok {
		t.Fatalf("expected client map, got %T", clients[index])
	}
	return client
}

func assertAPIKeyRuntimeStatus(t *testing.T, api *ManagementAPI, key string, expectedStatus int) {
	t.Helper()
	p, err := api.registry.Get("apikey")
	if err != nil {
		t.Fatalf("failed to get api key plugin: %v", err)
	}
	apiKeyPlugin, ok := p.(plugin.MiddlewarePlugin)
	if !ok {
		t.Fatalf("expected API-key middleware plugin, got %T", p)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", key)
	resp := httptest.NewRecorder()
	apiKeyPlugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)
	if resp.Code != expectedStatus {
		t.Fatalf("expected api key runtime status %d, got %d: %s", expectedStatus, resp.Code, resp.Body.String())
	}
}

func assertAPIKeyRuntimeClient(t *testing.T, api *ManagementAPI, key, expectedGroup string, expectedScopes []string) {
	t.Helper()
	p, err := api.registry.Get("apikey")
	if err != nil {
		t.Fatalf("failed to get api key plugin: %v", err)
	}
	apiKeyPlugin, ok := p.(plugin.MiddlewarePlugin)
	if !ok {
		t.Fatalf("expected API-key middleware plugin, got %T", p)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", key)
	resp := httptest.NewRecorder()
	apiKeyPlugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotGroup, ok := authcontext.APIKeyGroup(r.Context())
		if !ok || gotGroup != expectedGroup {
			t.Fatalf("expected runtime group %q, got %q ok=%v", expectedGroup, gotGroup, ok)
		}
		gotScopes, _ := authcontext.APIKeyScopes(r.Context())
		if !reflect.DeepEqual(gotScopes, expectedScopes) {
			t.Fatalf("expected runtime scopes %+v, got %+v", expectedScopes, gotScopes)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected runtime request to pass, got %d: %s", resp.Code, resp.Body.String())
	}
}

func gatewayConfigCandidateTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []config.RouterConfig{{
					Path:    "/auth",
					Methods: []string{"GET"},
					Backends: []config.Backend{{
						URLPattern: "/auth",
					}},
				}},
			}},
		}},
	}
}
