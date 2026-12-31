package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/gorilla/mux"
)

func TestUpdatePluginConfigRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := pluginConfigMutationTestConfig()
	api, testPlugin := newPluginConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config?label=plugin-test", strings.NewReader(`{"enabled":false,"enabled":true}`))
	request = mux.SetURLVars(request, map[string]string{"name": "stateful"})
	response := httptest.NewRecorder()

	api.updatePluginConfig(response, request)

	requirePluginConfigMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "enabled" {
		t.Fatalf("expected duplicate enabled details, got %#v", payload.Error.Details)
	}
	requireOriginalPluginConfig(t, cfg, testPlugin)
}

func TestUpdatePluginConfigRejectsUnsupportedMediaTypeBeforeMutation(t *testing.T) {
	cfg := pluginConfigMutationTestConfig()
	api, testPlugin := newPluginConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config?label=plugin-test", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("Content-Type", "text/plain")
	request = mux.SetURLVars(request, map[string]string{"name": "stateful"})
	response := httptest.NewRecorder()

	api.updatePluginConfig(response, request)

	requirePluginConfigMutationError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireOriginalPluginConfig(t, cfg, testPlugin)
}

func TestUpdatePluginConfigRejectsOversizedBodyBeforeMutation(t *testing.T) {
	cfg := pluginConfigMutationTestConfig()
	api, testPlugin := newPluginConfigMutationTestAPI(t, cfg)
	body := strings.Repeat("a", int(maxPluginConfigRequestBytes)+1)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config?label=plugin-test", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = mux.SetURLVars(request, map[string]string{"name": "stateful"})
	response := httptest.NewRecorder()

	api.updatePluginConfig(response, request)

	requirePluginConfigMutationError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireOriginalPluginConfig(t, cfg, testPlugin)
}

func TestUpdatePluginConfigRejectsMultipleJSONDocumentsBeforeMutation(t *testing.T) {
	cfg := pluginConfigMutationTestConfig()
	api, testPlugin := newPluginConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config?label=plugin-test", strings.NewReader(`{"enabled":false} {"threshold":10}`))
	request.Header.Set("Content-Type", "application/json")
	request = mux.SetURLVars(request, map[string]string{"name": "stateful"})
	response := httptest.NewRecorder()

	api.updatePluginConfig(response, request)

	requirePluginConfigMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	requireOriginalPluginConfig(t, cfg, testPlugin)
}

func TestUpdatePluginConfigAcceptsStructuredJSONDryRun(t *testing.T) {
	cfg := pluginConfigMutationTestConfig()
	api, testPlugin := newPluginConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config?dry_run=true", strings.NewReader(`{"enabled":false,"nested":{"mode":"audit"},"rules":[{"name":"orders"}]}`))
	request = mux.SetURLVars(request, map[string]string{"name": "stateful"})
	response := httptest.NewRecorder()

	api.updatePluginConfig(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	requireOriginalPluginConfig(t, cfg, testPlugin)
}

type pluginConfigRequestBodyTestPlugin struct {
	name            string
	enabled         bool
	initializeCalls int
}

func (p *pluginConfigRequestBodyTestPlugin) Name() string {
	return p.name
}

func (p *pluginConfigRequestBodyTestPlugin) Initialize(pluginCfg map[string]interface{}) error {
	p.initializeCalls++
	enabled, ok := pluginCfg["enabled"].(bool)
	if !ok {
		enabled = true
	}
	p.enabled = enabled
	return nil
}

func newPluginConfigMutationTestAPI(t *testing.T, cfg *config.Config) (*ManagementAPI, *pluginConfigRequestBodyTestPlugin) {
	t.Helper()

	registry := plugin.NewRegistry()
	testPlugin := &pluginConfigRequestBodyTestPlugin{name: "stateful"}
	pluginCfg, _ := cfg.GetPluginConfig("stateful")
	if err := testPlugin.Initialize(pluginCfg); err != nil {
		t.Fatalf("failed to initialize test plugin: %v", err)
	}
	if err := registry.Register(testPlugin); err != nil {
		t.Fatalf("failed to register test plugin: %v", err)
	}
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry, WithBackgroundWorkers(false)), testPlugin
}

func pluginConfigMutationTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"stateful": {
				"enabled":   true,
				"threshold": 5,
			},
		},
	}
}

func requirePluginConfigMutationError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()

	if response.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Code != wantCode {
		t.Fatalf("expected error code %s, got %s: %#v", wantCode, payload.Error.Code, payload)
	}
}

func requireOriginalPluginConfig(t *testing.T, cfg *config.Config, testPlugin *pluginConfigRequestBodyTestPlugin) {
	t.Helper()

	pluginCfg, ok := cfg.Plugins["stateful"]
	if !ok {
		t.Fatalf("expected stateful plugin config to remain present")
	}
	if enabled, _ := pluginCfg["enabled"].(bool); !enabled {
		t.Fatalf("expected original plugin enabled=true to remain unchanged, got %+v", pluginCfg)
	}
	if threshold, _ := pluginCfg["threshold"].(int); threshold != 5 {
		t.Fatalf("expected original plugin threshold=5 to remain unchanged, got %+v", pluginCfg)
	}
	if testPlugin == nil || !testPlugin.enabled || testPlugin.initializeCalls != 1 {
		t.Fatalf("expected runtime plugin to remain unchanged, got %+v", testPlugin)
	}
}
