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
	"github.com/gorilla/mux"
)

func TestCreateServiceRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/services?label=service-test", strings.NewReader(`{"services":[],"services":[{"name":"shadow"}]}`))
	response := httptest.NewRecorder()

	api.createService(response, request)

	requireServiceMutationError(t, response, http.StatusBadRequest, coreerrors.CodeServiceInvalid)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "services" {
		t.Fatalf("expected duplicate services details, got %#v", payload.Error.Details)
	}
	requireOriginalServiceConfig(t, cfg)
}

func TestCreateServiceRejectsUnknownFieldsBeforeMutation(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/services?label=service-test", strings.NewReader(`{"services":[],"unexpected":true}`))
	response := httptest.NewRecorder()

	api.createService(response, request)

	requireServiceMutationError(t, response, http.StatusBadRequest, coreerrors.CodeServiceInvalid)
	requireOriginalServiceConfig(t, cfg)
}

func TestCreateServiceAcceptsStructuredJSONDryRun(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/services?dry_run=true", strings.NewReader(`{"services":[{"name":"orders","host":"http://orders-v2.internal","routes":[{"path":"/orders/v2","methods":["GET"],"backend":[{"url_pattern":"/orders/v2","host":"http://orders-v2.internal"}]}]}]}`))
	response := httptest.NewRecorder()

	api.createService(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	requireOriginalServiceConfig(t, cfg)
}

func TestUpdateServiceRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/services/orders?label=service-test", strings.NewReader(`{"host":"http://orders-v2.internal","host":"http://shadow.internal"}`))
	request = mux.SetURLVars(request, map[string]string{"name": "orders"})
	response := httptest.NewRecorder()

	api.updateService(response, request)

	requireServiceMutationError(t, response, http.StatusBadRequest, coreerrors.CodeServiceInvalid)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "host" {
		t.Fatalf("expected duplicate host details, got %#v", payload.Error.Details)
	}
	requireOriginalServiceConfig(t, cfg)
}

func TestUpdateServiceRejectsUnsupportedMediaTypeBeforeMutation(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/services/orders?label=service-test", strings.NewReader(`{"host":"http://orders-v2.internal"}`))
	request.Header.Set("Content-Type", "text/plain")
	request = mux.SetURLVars(request, map[string]string{"name": "orders"})
	response := httptest.NewRecorder()

	api.updateService(response, request)

	requireServiceMutationError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireOriginalServiceConfig(t, cfg)
}

func TestUpdateServiceRejectsOversizedBodyBeforeMutation(t *testing.T) {
	cfg := serviceMutationTestConfig()
	api := newServiceMutationTestAPI(t, cfg)
	body := strings.Repeat("a", int(maxServiceMutationRequestBytes)+1)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/services/orders?label=service-test", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = mux.SetURLVars(request, map[string]string{"name": "orders"})
	response := httptest.NewRecorder()

	api.updateService(response, request)

	requireServiceMutationError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireOriginalServiceConfig(t, cfg)
}

func newServiceMutationTestAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil, WithBackgroundWorkers(false))
}

func serviceMutationTestConfig() *config.Config {
	return &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{},
		Services: []config.ServiceConfig{
			{
				Version: 1,
				Services: []config.Service{
					{
						Name:     "orders",
						Host:     "http://orders.internal",
						BasePath: "/api",
						Routes: []config.RouterConfig{
							{
								Path:        "/orders",
								Method:      http.MethodGet,
								RequireAuth: true,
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

func requireServiceMutationError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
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

func requireOriginalServiceConfig(t *testing.T, cfg *config.Config) {
	t.Helper()

	if cfg == nil || len(cfg.Services) != 1 || len(cfg.Services[0].Services) != 1 {
		t.Fatalf("expected original service layout, got %+v", cfg)
	}
	service := cfg.Services[0].Services[0]
	if service.Name != "orders" || service.Host != "http://orders.internal" || service.BasePath != "/api" {
		t.Fatalf("expected original service metadata to remain unchanged, got %+v", service)
	}
	if len(service.Routes) != 1 {
		t.Fatalf("expected original route count, got %d", len(service.Routes))
	}
	route := service.Routes[0]
	if route.Path != "/orders" || route.Method != http.MethodGet || !route.RequireAuth || route.Enabled != nil || len(route.Backends) != 1 {
		t.Fatalf("expected original service route to remain unchanged, got %+v", route)
	}
}
