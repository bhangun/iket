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

func TestCreateRouteRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/routes?label=route-test", strings.NewReader(`{"service_name":"orders","service_name":"shadow","route":{"path":"/new","method":"GET"}}`))
	response := httptest.NewRecorder()

	api.createRoute(response, request)

	requireRouteMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "service_name" {
		t.Fatalf("expected duplicate service_name details, got %#v", payload.Error.Details)
	}
	requireOriginalRouteConfig(t, cfg)
}

func TestCreateRouteRejectsUnknownFieldsBeforeMutation(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/routes?label=route-test", strings.NewReader(`{"service_name":"orders","path":"/new","method":"GET","unexpected":true}`))
	response := httptest.NewRecorder()

	api.createRoute(response, request)

	requireRouteMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	requireOriginalRouteConfig(t, cfg)
}

func TestCreateRouteAcceptsDocumentedSnakeCaseBooleanAliases(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/routes?dry_run=true", strings.NewReader(`{"service_name":"orders","path":"/snake","method":"POST","require_auth":true,"strip_path":true,"require_jwt":true}`))
	response := httptest.NewRecorder()

	api.createRoute(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	requireOriginalRouteConfig(t, cfg)
}

func TestUpdateRouteRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	routeID := routeMutationTestRouteID(t, api, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/routes/"+routeID+"?label=route-test", strings.NewReader(`{"enabled":false,"enabled":true}`))
	request = mux.SetURLVars(request, map[string]string{"id": routeID})
	response := httptest.NewRecorder()

	api.updateRoute(response, request)

	requireRouteMutationError(t, response, http.StatusBadRequest, coreerrors.CodeValidationError)
	requireOriginalRouteConfig(t, cfg)
}

func TestUpdateRouteRejectsUnsupportedMediaTypeBeforeMutation(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	routeID := routeMutationTestRouteID(t, api, cfg)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/routes/"+routeID+"?label=route-test", strings.NewReader(`{"enabled":false}`))
	request.Header.Set("Content-Type", "text/plain")
	request = mux.SetURLVars(request, map[string]string{"id": routeID})
	response := httptest.NewRecorder()

	api.updateRoute(response, request)

	requireRouteMutationError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireOriginalRouteConfig(t, cfg)
}

func TestUpdateRouteRejectsOversizedBodyBeforeMutation(t *testing.T) {
	cfg := routeMutationTestConfig()
	api := newRouteMutationTestAPI(t, cfg)
	routeID := routeMutationTestRouteID(t, api, cfg)
	body := strings.Repeat("a", int(maxRouteMutationRequestBytes)+1)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/routes/"+routeID+"?label=route-test", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = mux.SetURLVars(request, map[string]string{"id": routeID})
	response := httptest.NewRecorder()

	api.updateRoute(response, request)

	requireRouteMutationError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireOriginalRouteConfig(t, cfg)
}

func newRouteMutationTestAPI(t *testing.T, cfg *config.Config) *ManagementAPI {
	t.Helper()
	return NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil, WithBackgroundWorkers(false))
}

func routeMutationTestConfig() *config.Config {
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

func routeMutationTestRouteID(t *testing.T, api *ManagementAPI, cfg *config.Config) string {
	t.Helper()
	records := api.routeRecords(cfg)
	if len(records) != 1 {
		t.Fatalf("expected one route record, got %d", len(records))
	}
	return records[0].ID
}

func requireRouteMutationError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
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

func requireOriginalRouteConfig(t *testing.T, cfg *config.Config) {
	t.Helper()

	routes := cfg.Services[0].Services[0].Routes
	if len(routes) != 1 {
		t.Fatalf("expected original route count, got %d", len(routes))
	}
	route := routes[0]
	if route.Path != "/orders" || route.Method != http.MethodGet || !route.RequireAuth || route.Enabled != nil || len(route.Backends) != 1 {
		t.Fatalf("expected original route to remain unchanged, got %+v", route)
	}
}
