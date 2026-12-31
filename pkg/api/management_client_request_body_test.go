package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/credentials"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/gorilla/mux"
)

func TestAddClientRejectsDuplicateFieldsBeforeMutation(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", strings.NewReader(`{"id":"client-b","id":"shadow","name":"Client B"}`))
	response := httptest.NewRecorder()

	api.addClient(response, request)

	requireClientMutationError(t, response, http.StatusBadRequest, coreerrors.CodeClientInvalid)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "id" {
		t.Fatalf("expected duplicate id details, got %#v", payload.Error.Details)
	}
	requireOriginalClientConfig(t, cfg)
}

func TestUpdateClientRejectsUnknownFieldsBeforeMutation(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/key-a?label=client-test", strings.NewReader(`{"name":"Client A Prime","key":"must-not-update-secret"}`))
	request = mux.SetURLVars(request, map[string]string{"key": "key-a"})
	response := httptest.NewRecorder()

	api.updateClient(response, request)

	requireClientMutationError(t, response, http.StatusBadRequest, coreerrors.CodeClientInvalid)
	requireOriginalClientConfig(t, cfg)
}

func TestRotateClientRejectsUnsupportedMediaTypeBeforeMutation(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(`{"key":"manual-rotated-key"}`))
	request.Header.Set("Content-Type", "text/plain")
	request = mux.SetURLVars(request, map[string]string{"key": "key-a"})
	response := httptest.NewRecorder()

	api.rotateClient(response, request)

	requireClientMutationError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireOriginalClientConfig(t, cfg)
}

func TestRotateClientRejectsOversizedBodyBeforeMutation(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	body := strings.Repeat("a", int(maxClientMutationRequestBytes)+1)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request = mux.SetURLVars(request, map[string]string{"key": "key-a"})
	response := httptest.NewRecorder()

	api.rotateClient(response, request)

	requireClientMutationError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireOriginalClientConfig(t, cfg)
}

func TestRotateClientAcceptsEmptyOptionalJSONBody(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg, WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_rotated_test_key"}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", nil)
	request = mux.SetURLVars(request, map[string]string{"key": "key-a"})
	response := httptest.NewRecorder()

	api.rotateClient(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	if got := apikeyClientKeyAt(t, api.gateway.GetConfig(), 0); got != "" {
		t.Fatalf("expected rotated key plaintext to stay out of config, got %q", got)
	}
	if got := apikeyClientHashAt(t, api.gateway.GetConfig(), 0); got != credentials.APIKeyHash("iket_live_rotated_test_key") {
		t.Fatalf("expected rotated key hash to be persisted, got %q", got)
	}
}

func requireClientMutationError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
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

func requireOriginalClientConfig(t *testing.T, cfg *config.Config) {
	t.Helper()

	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("expected original client count, got %d", got)
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original client key to remain, got %q", got)
	}
	if got := stringValue(apikeyClientAt(t, cfg, 0)["name"]); got != "Client A" {
		t.Fatalf("expected original client name to remain, got %q", got)
	}
}
