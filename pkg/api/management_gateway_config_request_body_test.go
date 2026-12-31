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
)

func TestUpdateGatewayConfigRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := gatewayConfigMutationTestConfig()
	api := newGatewayConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config?label=config-test", strings.NewReader(`{"server":{"port":9090},"server":{"port":9091}}`))
	response := httptest.NewRecorder()

	api.updateGatewayConfig(response, request)

	requireGatewayConfigMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "server" {
		t.Fatalf("expected duplicate server details, got %#v", payload.Error.Details)
	}
	requireOriginalGatewayConfig(t, cfg)
}

func TestUpdateGatewayConfigRejectsUnsupportedMediaTypeBeforeMutation(t *testing.T) {
	cfg := gatewayConfigMutationTestConfig()
	api := newGatewayConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config?label=config-test", strings.NewReader(`{"server":{"port":9090}}`))
	request.Header.Set("Content-Type", "text/plain")
	response := httptest.NewRecorder()

	api.updateGatewayConfig(response, request)

	requireGatewayConfigMutationError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireOriginalGatewayConfig(t, cfg)
}

func TestUpdateGatewayConfigRejectsOversizedBodyBeforeMutation(t *testing.T) {
	cfg := gatewayConfigMutationTestConfig()
	api := newGatewayConfigMutationTestAPI(t, cfg)
	body := strings.Repeat("a", int(maxGatewayConfigRequestBytes)+1)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config?label=config-test", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	api.updateGatewayConfig(response, request)

	requireGatewayConfigMutationError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireOriginalGatewayConfig(t, cfg)
}

func TestUpdateGatewayConfigRejectsMultipleJSONDocumentsBeforeMutation(t *testing.T) {
	cfg := gatewayConfigMutationTestConfig()
	api := newGatewayConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config?label=config-test", strings.NewReader(`{"server":{"port":9090}} {"plugins":{}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	api.updateGatewayConfig(response, request)

	requireGatewayConfigMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	requireOriginalGatewayConfig(t, cfg)
}

func TestUpdateGatewayConfigAcceptsStructuredJSONDryRun(t *testing.T) {
	cfg := gatewayConfigMutationTestConfig()
	api := newGatewayConfigMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config?strategy=merge&dry_run=true", strings.NewReader(`{"server":{"readTimeout":"20s"},"plugins":{"audit":{"enabled":true}}}`))
	response := httptest.NewRecorder()

	api.updateGatewayConfig(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	requireOriginalGatewayConfig(t, cfg)
}

func newGatewayConfigMutationTestAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil, WithBackgroundWorkers(false))
}

func gatewayConfigMutationTestConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{
			Port:        8080,
			ReadTimeout: "10s",
		},
		Plugins: map[string]map[string]interface{}{
			"audit": {
				"enabled": false,
			},
		},
		Services: []config.ServiceConfig{
			{
				Version: 1,
				Services: []config.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []config.RouterConfig{
							{
								Path:   "/orders",
								Method: http.MethodGet,
								Backends: []config.Backend{
									{URLPattern: "/orders", Host: "http://orders.internal"},
								},
							},
						},
					},
				},
			},
		},
	}
}

func requireGatewayConfigMutationError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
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

func requireOriginalGatewayConfig(t *testing.T, cfg *config.Config) {
	t.Helper()

	if cfg.Server.Port != 8080 || cfg.Server.ReadTimeout != "10s" {
		t.Fatalf("expected original server config to remain unchanged, got %+v", cfg.Server)
	}
	pluginCfg, ok := cfg.Plugins["audit"]
	if !ok {
		t.Fatalf("expected original audit plugin config to remain present")
	}
	if enabled, _ := pluginCfg["enabled"].(bool); enabled {
		t.Fatalf("expected original audit plugin enabled=false to remain unchanged, got %+v", pluginCfg)
	}
	if len(cfg.Services) != 1 || len(cfg.Services[0].Services) != 1 {
		t.Fatalf("expected original services layout, got %+v", cfg.Services)
	}
	service := cfg.Services[0].Services[0]
	if service.Name != "orders" || service.Host != "http://orders.internal" || len(service.Routes) != 1 {
		t.Fatalf("expected original service to remain unchanged, got %+v", service)
	}
}
