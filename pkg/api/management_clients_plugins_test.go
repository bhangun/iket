package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/credentials"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/gorilla/mux"
)

func TestAddClientMutationPolicyFailureDoesNotMutateLiveConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"key-b","group":"ops","scopes":["read"],"tags":["blue"]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled client add")
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add mutated live config despite policy rejection; got %d clients", got)
	}
}

func TestRemoveClientMutationPolicyFailureDoesNotMutateLiveConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled client removal")
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal mutated live config despite policy rejection; got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original client key to remain, got %q", got)
	}
}

func TestAddClientGeneratesAPIKeyWhenOmitted(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_generated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","group":"ops","scopes":["read"]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["api_key"] != "iket_live_generated_test_key" {
		t.Fatalf("expected generated api key to be returned once, got %+v", data)
	}
	if data["generated_key"] != true || data["one_time_secret"] != true {
		t.Fatalf("expected generated one-time secret metadata, got %+v", data)
	}
	if data["key_fingerprint"] != apiKeyFingerprint("iket_live_generated_test_key") {
		t.Fatalf("expected generated key fingerprint in response, got %+v", data)
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 2 {
		t.Fatalf("expected generated client to be persisted, got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 1); got != "" {
		t.Fatalf("expected generated key plaintext to stay out of config, got %q", got)
	}
	if got := apikeyClientHashAt(t, liveCfg, 1); got != credentials.APIKeyHash("iket_live_generated_test_key") {
		t.Fatalf("expected generated key hash to be persisted for plugin runtime, got %q", got)
	}
	if hook.beforeAdd.Operation != ClientLifecycleOperationAdd || hook.beforeAdd.ClientID != "client-b" {
		t.Fatalf("expected lifecycle hook to receive generated client add event, got %+v", hook.beforeAdd)
	}
	assertClientLifecycleIdentity(t, hook.beforeAdd, "client-b")
	if !hook.beforeAdd.GeneratedKey || hook.beforeAdd.KeyFingerprint != apiKeyFingerprint("iket_live_generated_test_key") {
		t.Fatalf("expected lifecycle event to carry generated key fingerprint only, got %+v", hook.beforeAdd)
	}
	if hook.afterAdd.ClientID != "client-b" {
		t.Fatalf("expected lifecycle hook to observe successful client add, got %+v", hook.afterAdd)
	}
	assertClientLifecycleIdentity(t, hook.afterAdd, "client-b")
}

func TestListClientsRedactsAPIKeys(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	resp := httptest.NewRecorder()
	api.listClients(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Clients []map[string]interface{} `json:"clients"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode client list: %v", err)
	}
	if len(payload.Clients) != 1 {
		t.Fatalf("expected one client, got %+v", payload.Clients)
	}
	client := payload.Clients[0]
	if _, ok := client["key"]; ok {
		t.Fatalf("expected client key to be redacted, got %+v", client)
	}
	if client["key_fingerprint"] != apiKeyFingerprint("key-a") || client["key_redacted"] != true {
		t.Fatalf("expected redacted key metadata, got %+v", client)
	}
}

func TestListClientsRequiresInventoryCapability(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	registry := plugin.NewRegistry(logging.NewLogger(false))
	if err := registry.Register(&failingAPIKeyPlugin{}); err != nil {
		t.Fatalf("failed to register api key plugin: %v", err)
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	resp := httptest.NewRecorder()
	api.listClients(resp, req)

	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodePluginUnsupported {
		t.Fatalf("expected unsupported plugin code, got %+v", payload.Error)
	}
}

func TestGetClientReturnsRedactedInventoryRecord(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+fingerprint, nil)
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["id"] != "client-a" || data["key_fingerprint"] != fingerprint || data["key_redacted"] != true {
		t.Fatalf("expected redacted client profile, got %+v", data)
	}
	if _, ok := data["key"]; ok {
		t.Fatalf("expected get client response to omit raw key, got %+v", data)
	}
	if _, ok := data["key_hash"]; ok {
		t.Fatalf("expected get client response to omit key hash, got %+v", data)
	}
}

func TestGetClientReturnsNotFoundForUnknownCredential(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/missing", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "missing"})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeClientNotFound {
		t.Fatalf("expected client not found code, got %+v", payload.Error)
	}
}

func TestGetClientIncludesRuntimeUsageTelemetry(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusNoContent)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/key-a", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.getClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["request_count"] != float64(1) {
		t.Fatalf("expected runtime request count in client response, got %+v", data)
	}
	if stringValue(data["last_used_at"]) == "" {
		t.Fatalf("expected runtime last_used_at in client response, got %+v", data)
	}
}

func TestAddClientRejectsKeyWhenGenerateKeyRequested(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"manual-key","generate_key":true}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("conflicting generated key request mutated config; got %d clients", got)
	}
}

func TestAddClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeAddErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription is not active"),
	}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_generated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	body := strings.NewReader(`{"id":"client-b","name":"Client B"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add persisted config despite billing hook rejection; got %d clients", got)
	}
	if hook.beforeAdd.ClientID != "client-b" {
		t.Fatalf("expected hook to receive client add event before rejection, got %+v", hook.beforeAdd)
	}
	if hook.afterAdd.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected provisioning, got %+v", hook.afterAdd)
	}
}

func TestAddClientRuntimeFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newFailingAPIKeyManagementAPI(t, cfg)

	body := strings.NewReader(`{"id":"client-b","name":"Client B","key":"key-b"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients?label=client-test", body)
	resp := httptest.NewRecorder()
	api.addClient(resp, req)

	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected runtime failure 503, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client add persisted config despite runtime failure; got %d clients", got)
	}
}

func TestRemoveClientRuntimeFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newFailingAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected runtime failure 503, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal persisted config despite runtime failure; got %d clients", got)
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original client key to remain, got %q", got)
	}
}

func TestRemoveClientAcceptsKeyFingerprint(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/"+fingerprint+"?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, api.gateway.GetConfig()); got != 0 {
		t.Fatalf("expected fingerprint removal to persist, got %d clients", got)
	}
}

func TestRotateClientGeneratesHashedReplacementKey(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_rotated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(`{}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload APIResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := payload.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected response data map, got %T", payload.Data)
	}
	if data["api_key"] != "iket_live_rotated_test_key" || data["one_time_secret"] != true {
		t.Fatalf("expected rotated one-time secret, got %+v", data)
	}
	if data["old_key_fingerprint"] != credentials.APIKeyFingerprint("key-a") {
		t.Fatalf("expected old fingerprint, got %+v", data)
	}
	if data["key_fingerprint"] != credentials.APIKeyFingerprint("iket_live_rotated_test_key") {
		t.Fatalf("expected new fingerprint, got %+v", data)
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 1 {
		t.Fatalf("expected one rotated client, got %d", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 0); got != "" {
		t.Fatalf("expected rotated key plaintext to stay out of config, got %q", got)
	}
	if got := apikeyClientHashAt(t, liveCfg, 0); got != credentials.APIKeyHash("iket_live_rotated_test_key") {
		t.Fatalf("expected rotated key hash to be persisted, got %q", got)
	}
	if hook.beforeRotate.OldKeyFingerprint != credentials.APIKeyFingerprint("key-a") ||
		hook.beforeRotate.KeyFingerprint != credentials.APIKeyFingerprint("iket_live_rotated_test_key") {
		t.Fatalf("expected lifecycle hook to receive rotation fingerprints, got %+v", hook.beforeRotate)
	}
	assertClientLifecycleIdentity(t, hook.beforeRotate, "client-a")
	if hook.afterRotate.ClientID != "client-a" {
		t.Fatalf("expected lifecycle hook to observe successful rotation, got %+v", hook.afterRotate)
	}
	assertClientLifecycleIdentity(t, hook.afterRotate, "client-a")
}

func TestRotateClientAcceptsFingerprintLookup(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)
	fingerprint := credentials.APIKeyFingerprint("key-a")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+fingerprint+"/rotate?label=client-test", strings.NewReader(`{"key":"manual-rotated-key"}`))
	req = mux.SetURLVars(req, map[string]string{"key": fingerprint})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientHashAt(t, api.gateway.GetConfig(), 0); got != credentials.APIKeyHash("manual-rotated-key") {
		t.Fatalf("expected manual rotated key hash, got %q", got)
	}
}

func TestUpdateClientProfilePreservesSecretAndRefreshesRuntime(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	body := strings.NewReader(`{"name":"Client A Prime","group":"billing","scopes":["read","write"],"tags":["gold","beta"]}`)
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/key-a?label=client-test", body)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.updateClient(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected update 200, got %d: %s", resp.Code, resp.Body.String())
	}
	liveCfg := api.gateway.GetConfig()
	client := apikeyClientAt(t, liveCfg, 0)
	if got := stringValue(client["name"]); got != "Client A Prime" {
		t.Fatalf("expected updated client name, got %q", got)
	}
	if got := stringValue(client["group"]); got != "billing" {
		t.Fatalf("expected updated client group, got %q", got)
	}
	if got := stringSliceValue(client["scopes"]); !reflect.DeepEqual(got, []string{"read", "write"}) {
		t.Fatalf("expected updated scopes, got %+v", got)
	}
	if got := stringSliceValue(client["tags"]); !reflect.DeepEqual(got, []string{"gold", "beta"}) {
		t.Fatalf("expected updated tags, got %+v", got)
	}
	if got := apikeyClientKeyAt(t, liveCfg, 0); got != "key-a" {
		t.Fatalf("expected profile update to preserve existing key, got %q", got)
	}
	if hook.beforeUpdate.Operation != ClientLifecycleOperationUpdate || hook.beforeUpdate.ClientID != "client-a" {
		t.Fatalf("expected update lifecycle event, got %+v", hook.beforeUpdate)
	}
	if hook.beforeUpdate.PreviousGroup != "ops" || hook.beforeUpdate.Group != "billing" {
		t.Fatalf("expected lifecycle event to include previous and next group, got %+v", hook.beforeUpdate)
	}
	if !reflect.DeepEqual(hook.beforeUpdate.PreviousScopes, []string{"read"}) ||
		!reflect.DeepEqual(hook.beforeUpdate.Scopes, []string{"read", "write"}) {
		t.Fatalf("expected lifecycle event to include previous and next scopes, got %+v", hook.beforeUpdate)
	}
	if hook.afterUpdate.ClientID != "client-a" {
		t.Fatalf("expected lifecycle hook to observe successful update, got %+v", hook.afterUpdate)
	}
	assertAPIKeyRuntimeClient(t, api, "key-a", "billing", []string{"read", "write"})
}

func TestUpdateClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeUpdateErr: coreerrors.New(coreerrors.CodeForbidden, "billing account metadata is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/key-a?label=client-test", strings.NewReader(`{"group":"billing"}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.updateClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	client := apikeyClientAt(t, cfg, 0)
	if got := stringValue(client["group"]); got != "ops" {
		t.Fatalf("update persisted config despite billing hook rejection, got group %q", got)
	}
	if hook.afterUpdate.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected update, got %+v", hook.afterUpdate)
	}
}

func TestRotateClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeRotateErr: coreerrors.New(coreerrors.CodeForbidden, "billing key mapping is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg,
		WithAPIKeyGenerator(fixedAPIKeyGenerator{key: "iket_live_rotated_test_key"}),
		WithClientLifecycleHook(hook),
	)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/rotate?label=client-test", strings.NewReader(`{}`))
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.rotateClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientKeyAt(t, cfg, 0); got != "key-a" {
		t.Fatalf("expected original key to remain after rejected rotation, got %q", got)
	}
	if hook.afterRotate.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected rotation, got %+v", hook.afterRotate)
	}
}

func TestDisableAndEnableClientUpdateRuntimeWithoutDeletingMetadata(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	disableReq := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/disable?label=client-test", nil)
	disableReq = mux.SetURLVars(disableReq, map[string]string{"key": "key-a"})
	disableResp := httptest.NewRecorder()
	api.disableClient(disableResp, disableReq)

	if disableResp.Code != http.StatusOK {
		t.Fatalf("expected disable 200, got %d: %s", disableResp.Code, disableResp.Body.String())
	}
	liveCfg := api.gateway.GetConfig()
	if got := apikeyClientCount(t, liveCfg); got != 1 {
		t.Fatalf("expected disabled client metadata to remain, got %d clients", got)
	}
	if enabled := apikeyClientEnabledAt(t, liveCfg, 0); enabled {
		t.Fatalf("expected client to be disabled in live config")
	}
	if hook.beforeStatus.Operation != ClientLifecycleOperationDisable || hook.beforeStatus.Enabled {
		t.Fatalf("expected disable lifecycle event, got %+v", hook.beforeStatus)
	}
	if !hook.beforeStatus.PreviousEnabled {
		t.Fatalf("expected disable event to include previous enabled state, got %+v", hook.beforeStatus)
	}
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusForbidden)

	enableReq := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/enable?label=client-test", nil)
	enableReq = mux.SetURLVars(enableReq, map[string]string{"key": "key-a"})
	enableResp := httptest.NewRecorder()
	api.enableClient(enableResp, enableReq)

	if enableResp.Code != http.StatusOK {
		t.Fatalf("expected enable 200, got %d: %s", enableResp.Code, enableResp.Body.String())
	}
	if enabled := apikeyClientEnabledAt(t, api.gateway.GetConfig(), 0); !enabled {
		t.Fatalf("expected client to be enabled in live config")
	}
	if hook.afterStatus.Operation != ClientLifecycleOperationEnable || !hook.afterStatus.Enabled {
		t.Fatalf("expected enable lifecycle event, got %+v", hook.afterStatus)
	}
	assertAPIKeyRuntimeStatus(t, api, "key-a", http.StatusNoContent)
}

func TestDisableClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeStatusErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription status is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/key-a/disable?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.disableClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if enabled := apikeyClientEnabledAt(t, cfg, 0); !enabled {
		t.Fatalf("disable persisted config despite billing hook rejection")
	}
	if hook.afterStatus.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected status change, got %+v", hook.afterStatus)
	}
}

func TestListPluginsIncludesDiagnosticsSummary(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin list: %v", err)
	}
	plugins, ok := payload["plugins"].([]interface{})
	if !ok {
		t.Fatalf("expected plugin list payload, got %+v", payload)
	}
	var apiKeyInfo map[string]interface{}
	for _, item := range plugins {
		pluginInfo, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if stringValue(pluginInfo["name"]) == "apikey" {
			apiKeyInfo = pluginInfo
			break
		}
	}
	if apiKeyInfo == nil {
		t.Fatalf("expected API-key plugin in list, got %+v", plugins)
	}
	if stringValue(apiKeyInfo["type"]) != "auth" {
		t.Fatalf("expected typed API-key plugin type auth, got %+v", apiKeyInfo["type"])
	}
	expectedCapabilities := []string{"typed", "tagged", "middleware", "health", "status_reporter", "diagnostics", "client_usage_registrar"}
	if got := stringSliceValue(apiKeyInfo["capabilities"]); !reflect.DeepEqual(got, expectedCapabilities) {
		t.Fatalf("expected API-key capabilities %v, got %v", expectedCapabilities, got)
	}
	if !boolValue(apiKeyInfo["diagnostics_available"]) {
		t.Fatalf("expected diagnostics summary to be available, got %+v", apiKeyInfo)
	}
	if stringValue(apiKeyInfo["diagnostics_status"]) != "ok" {
		t.Fatalf("expected ok diagnostics status, got %+v", apiKeyInfo["diagnostics_status"])
	}
	if _, ok := apiKeyInfo["diagnostics"]; ok {
		t.Fatalf("expected plugin list to keep diagnostics compact, got full payload: %+v", apiKeyInfo["diagnostics"])
	}
	if warnings, ok := apiKeyInfo["diagnostics_warning_codes"]; ok {
		if warningCodes := stringSliceValue(warnings); len(warningCodes) != 0 {
			t.Fatalf("expected empty diagnostics warning codes, got %+v", warnings)
		}
	}
}

func TestListPluginsSupportsOperationalFilters(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	cfg.Plugins["diagnostics-only"] = map[string]interface{}{
		"enabled": false,
	}
	api := newPluginFilterManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins?type=auth&enabled=true&diagnostics_status=ok&capability=diagnostics&capabilities=client_usage_registrar,status_reporter", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected filtered plugin list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode filtered plugin list: %v", err)
	}
	if intValue(payload["total"]) != 1 {
		t.Fatalf("expected one filtered plugin, got %+v", payload)
	}
	plugins, ok := payload["plugins"].([]interface{})
	if !ok || len(plugins) != 1 {
		t.Fatalf("expected one filtered plugin entry, got %+v", payload["plugins"])
	}
	apiKeyInfo, ok := plugins[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin info map, got %T", plugins[0])
	}
	if stringValue(apiKeyInfo["name"]) != "apikey" {
		t.Fatalf("expected API-key plugin after filters, got %+v", apiKeyInfo)
	}
	filters, ok := payload["filters"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected applied filters in response, got %+v", payload)
	}
	if stringValue(filters["type"]) != "auth" ||
		!boolValue(filters["enabled"]) ||
		stringValue(filters["diagnostics_status"]) != "ok" ||
		!reflect.DeepEqual(stringSliceValue(filters["capabilities"]), []string{"diagnostics", "client_usage_registrar", "status_reporter"}) {
		t.Fatalf("unexpected applied filter summary: %+v", filters)
	}
	summary, ok := payload["summary"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin inventory summary, got %+v", payload)
	}
	if intValue(summary["total"]) != 2 ||
		intValue(summary["matched"]) != 1 ||
		intValue(summary["enabled"]) != 1 ||
		intValue(summary["disabled"]) != 1 {
		t.Fatalf("unexpected plugin summary counts: %+v", summary)
	}
	byType, _ := summary["by_type"].(map[string]interface{})
	if intValue(byType["auth"]) != 1 || intValue(byType["unknown"]) != 1 {
		t.Fatalf("unexpected plugin type facets: %+v", byType)
	}
	byDiagnosticsStatus, _ := summary["by_diagnostics_status"].(map[string]interface{})
	if intValue(byDiagnosticsStatus["ok"]) != 1 || intValue(byDiagnosticsStatus["degraded"]) != 1 {
		t.Fatalf("unexpected diagnostics status facets: %+v", byDiagnosticsStatus)
	}
	byCapability, _ := summary["by_capability"].(map[string]interface{})
	if intValue(byCapability["diagnostics"]) != 2 ||
		intValue(byCapability["client_usage_registrar"]) != 1 ||
		intValue(byCapability["status_reporter"]) != 1 {
		t.Fatalf("unexpected plugin capability facets: %+v", byCapability)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/plugins?enabled=false&capability=diagnostics&diagnostics_status=degraded", nil)
	resp = httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected diagnostics-only filtered list 200, got %d: %s", resp.Code, resp.Body.String())
	}
	payload = map[string]interface{}{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode diagnostics-only filtered list: %v", err)
	}
	plugins, ok = payload["plugins"].([]interface{})
	if intValue(payload["total"]) != 1 || !ok || len(plugins) != 1 {
		t.Fatalf("expected one diagnostics-only plugin entry, got %+v", payload)
	}
	diagnosticsOnlyInfo, ok := plugins[0].(map[string]interface{})
	if !ok || stringValue(diagnosticsOnlyInfo["name"]) != "diagnostics-only" {
		t.Fatalf("expected diagnostics-only plugin after filters, got %+v", plugins[0])
	}
	if stringValue(diagnosticsOnlyInfo["diagnostics_status"]) != "degraded" {
		t.Fatalf("expected degraded diagnostics status, got %+v", diagnosticsOnlyInfo)
	}
}

func TestListPluginsRejectsInvalidEnabledFilter(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins?enabled=maybe", nil)
	resp := httptest.NewRecorder()
	api.listPlugins(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid enabled filter 400, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode invalid filter response: %v", err)
	}
	if payload.Error.Message != "enabled filter must be true or false" {
		t.Fatalf("unexpected invalid filter message: %+v", payload.Error)
	}
}

func TestGetPluginDetailsIncludesTypedPluginAndDiagnostics(t *testing.T) {
	cfg := apiKeyDiagnosticsTestConfig()
	api := newAPIKeyManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/apikey", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "apikey"})
	resp := httptest.NewRecorder()
	api.getPluginDetails(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin details 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin details: %v", err)
	}
	if payload["type"] != "auth" {
		t.Fatalf("expected typed API-key plugin type auth, got %+v", payload["type"])
	}
	expectedCapabilities := []string{"typed", "tagged", "middleware", "health", "status_reporter", "diagnostics", "client_usage_registrar"}
	if got := stringSliceValue(payload["capabilities"]); !reflect.DeepEqual(got, expectedCapabilities) {
		t.Fatalf("expected API-key capabilities %v, got %v", expectedCapabilities, got)
	}
	diagnostics, ok := payload["diagnostics"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected plugin diagnostics, got %+v", payload)
	}
	if diagnostics["status"] != "ok" {
		t.Fatalf("expected ok diagnostics status, got %+v", diagnostics["status"])
	}
	if warningCodes, ok := diagnostics["warning_codes"].([]interface{}); !ok || len(warningCodes) != 0 {
		t.Fatalf("expected empty diagnostics warning codes, got %+v", diagnostics["warning_codes"])
	}
	usageObservers, ok := diagnostics["usage_observers"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected usage observer diagnostics, got %+v", diagnostics)
	}
	if usageObservers["status"] != "ok" ||
		usageObservers["delivery_mode"] != "async" ||
		intValue(usageObservers["registered"]) != 0 ||
		intValue(usageObservers["named"]) != 0 ||
		intValue(usageObservers["unnamed"]) != 0 ||
		stringValue(usageObservers["timeout"]) != "250ms" ||
		intValue(usageObservers["async_max_in_flight"]) != 7 {
		t.Fatalf("unexpected usage observer diagnostics: %+v", usageObservers)
	}
	if names, ok := usageObservers["names"].([]interface{}); !ok || len(names) != 0 {
		t.Fatalf("expected empty usage observer names, got %+v", usageObservers["names"])
	}
	if warningCodes, ok := usageObservers["warning_codes"].([]interface{}); !ok || len(warningCodes) != 0 {
		t.Fatalf("expected empty usage observer warning codes, got %+v", usageObservers["warning_codes"])
	}
}

func TestGetPluginStatusSupportsDiagnosticsOnlyPlugins(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"diagnostics-only": {
				"enabled": true,
			},
		},
	}
	registry := plugin.NewRegistry(logging.NewLogger(false))
	if err := registry.Register(&managementDiagnosticsOnlyPlugin{
		name: "diagnostics-only",
		diagnostics: map[string]interface{}{
			"status":        "degraded",
			"warning_codes": []string{"export_backlog"},
		},
	}); err != nil {
		t.Fatalf("failed to register diagnostics-only plugin: %v", err)
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), registry)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/diagnostics-only/status", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "diagnostics-only"})
	resp := httptest.NewRecorder()
	api.getPluginStatus(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected plugin status 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode plugin status: %v", err)
	}
	if stringValue(payload["status"]) != "degraded" {
		t.Fatalf("expected diagnostics status fallback, got %+v", payload["status"])
	}
	if stringValue(payload["status_source"]) != "diagnostics" {
		t.Fatalf("expected diagnostics status source, got %+v", payload["status_source"])
	}
	diagnostics, ok := payload["diagnostics"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected diagnostics payload, got %+v", payload)
	}
	if warningCodes := stringSliceValue(diagnostics["warning_codes"]); !reflect.DeepEqual(warningCodes, []string{"export_backlog"}) {
		t.Fatalf("expected diagnostics warning codes, got %+v", diagnostics["warning_codes"])
	}
}

func TestRemoveClientLifecycleHookFailureDoesNotPersistConfig(t *testing.T) {
	cfg := clientMutationPolicyTestConfig()
	hook := &recordingClientLifecycleHook{
		beforeRemoveErr: coreerrors.New(coreerrors.CodeForbidden, "billing subscription is locked"),
	}
	api := newAPIKeyManagementAPI(t, cfg, WithClientLifecycleHook(hook))

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/key-a?label=client-test", nil)
	req = mux.SetURLVars(req, map[string]string{"key": "key-a"})
	resp := httptest.NewRecorder()
	api.removeClient(resp, req)

	if resp.Code != http.StatusForbidden {
		t.Fatalf("expected billing hook rejection 403, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := apikeyClientCount(t, cfg); got != 1 {
		t.Fatalf("client removal persisted config despite billing hook rejection; got %d clients", got)
	}
	if hook.beforeRemove.ClientID != "client-a" || hook.beforeRemove.KeyFingerprint != apiKeyFingerprint("key-a") {
		t.Fatalf("expected hook to receive removed client fingerprint, got %+v", hook.beforeRemove)
	}
	assertClientLifecycleIdentity(t, hook.beforeRemove, "client-a")
	if hook.afterRemove.ClientID != "" {
		t.Fatalf("expected after hook to be skipped on rejected removal, got %+v", hook.afterRemove)
	}
}

func TestUpdatePluginConfigPolicyFailureDoesNotMutateRuntime(t *testing.T) {
	cfg := pluginMutationPolicyTestConfig()
	api, statefulPlugin := newStatefulPluginManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/plugins/stateful/config", strings.NewReader(`{"enabled":false}`))
	req = mux.SetURLVars(req, map[string]string{"name": "stateful"})
	resp := httptest.NewRecorder()
	api.updatePluginConfig(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled plugin config update")
	}
	if !statefulPlugin.enabled {
		t.Fatalf("plugin runtime was mutated despite policy rejection")
	}
	if statefulPlugin.initializeCalls != 1 {
		t.Fatalf("expected policy rejection to skip runtime initialize, got %d calls", statefulPlugin.initializeCalls)
	}
	if enabled, _ := cfg.Plugins["stateful"]["enabled"].(bool); !enabled {
		t.Fatalf("live plugin config was mutated despite policy rejection")
	}
}

func TestDisablePluginPolicyFailureDoesNotMutateRuntime(t *testing.T) {
	cfg := pluginMutationPolicyTestConfig()
	api, statefulPlugin := newStatefulPluginManagementAPI(t, cfg)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/stateful/disable", nil)
	req = mux.SetURLVars(req, map[string]string{"name": "stateful"})
	resp := httptest.NewRecorder()
	api.disablePlugin(resp, req)

	if resp.Code == http.StatusOK {
		t.Fatalf("expected mutation policy to reject unlabeled plugin disable")
	}
	if !statefulPlugin.enabled {
		t.Fatalf("plugin runtime was mutated despite policy rejection")
	}
	if statefulPlugin.initializeCalls != 1 {
		t.Fatalf("expected policy rejection to skip runtime initialize, got %d calls", statefulPlugin.initializeCalls)
	}
	if enabled, _ := cfg.Plugins["stateful"]["enabled"].(bool); !enabled {
		t.Fatalf("live plugin config was mutated despite policy rejection")
	}
}
