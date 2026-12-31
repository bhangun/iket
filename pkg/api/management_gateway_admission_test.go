package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func TestGatewayAdmissionHandlerReturnsRuntimeSnapshot(t *testing.T) {
	gateway := newRuntimeManagementTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}})
	api := NewManagementAPI(gateway, logging.NewLogger(false), nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/admission", nil)
	api.getGatewayAdmission(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	var got map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil { t.Fatal(err) }
	if got["status"] != "healthy" || got["limit"] != float64(1000) || got["in_flight"] != float64(0) {
		t.Fatalf("unexpected admission response: %#v", got)
	}
}

func TestGatewayAdmissionRouteHasExplicitReadPermission(t *testing.T) {
	if got := managementEndpointPermissions["GET /api/v1/gateway/admission"]; got != "gateway.read" {
		t.Fatalf("gateway admission permission = %q, want gateway.read", got)
	}
}
