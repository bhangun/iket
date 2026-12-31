package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

func TestCreateEnrollmentTokenIncludesServerFingerprint(t *testing.T) {
	api, wantFingerprint := newEnrollmentIdentityTestAPI(t)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"laptop","server_url":"https://gw.example.com","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`),
	)
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	data := enrollmentIdentityResponseData(t, response.Body.Bytes())
	if data["server_fingerprint"] != wantFingerprint {
		t.Fatalf(
			"expected server fingerprint %q in token bundle, got %+v",
			wantFingerprint,
			data,
		)
	}
	if instanceID, _ := data["instance_id"].(string); strings.TrimSpace(instanceID) == "" {
		t.Fatalf("expected instance_id in token bundle, got %+v", data)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one stored enrollment token, got %+v", records)
	}
	if records[0].InstanceID != data["instance_id"] || records[0].ServerFingerprint != wantFingerprint {
		t.Fatalf("expected stored token identity metadata, got %+v", records[0])
	}
}

func TestCreateEnrollmentTokenNormalizesClientCN(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"Laptop Admin!","client_cn":" Laptop Admin! \n ","server_url":"https://gw.example.com"}`),
	)
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	data := enrollmentIdentityCreateResponseData(t, response.Body.Bytes())
	if data.ClientCN != "laptop-admin" {
		t.Fatalf("expected normalized response client_cn laptop-admin, got %+v", data)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one stored enrollment token, got %+v", records)
	}
	if records[0].ClientCN != "laptop-admin" {
		t.Fatalf("expected stored normalized client_cn laptop-admin, got %+v", records[0])
	}
}

func TestCreateEnrollmentTokenRejectsInvalidURLMetadata(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "server_url missing host",
			body: `{"name":"laptop","server_url":"https:///missing-host","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`,
			want: "server_url",
		},
		{
			name: "server_url user info",
			body: `{"name":"laptop","server_url":"https://admin:secret@gw.example.com","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`,
			want: "user info",
		},
		{
			name: "server_url fragment",
			body: `{"name":"laptop","server_url":"https://gw.example.com#fragment","enroll_url":"https://gw.example.com:9443/api/v1/enroll"}`,
			want: "fragment",
		},
		{
			name: "enroll_url bad scheme",
			body: `{"name":"laptop","server_url":"https://gw.example.com","enroll_url":"file:///tmp/enroll"}`,
			want: "enroll_url scheme",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, _ := newEnrollmentIdentityTestAPI(t)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(tt.body))
			response := httptest.NewRecorder()

			api.createEnrollmentToken(response, request)

			if response.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
			}
			var payload ErrorResponse
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if payload.Error.Code != coreerrors.CodeValidationError {
				t.Fatalf("expected validation error code, got %+v", payload.Error)
			}
			if !strings.Contains(payload.Error.Message, tt.want) {
				t.Fatalf("expected message to contain %q, got %+v", tt.want, payload.Error)
			}
			records, err := api.listEnrollmentTokenRecords()
			if err != nil {
				t.Fatalf("list enrollment tokens: %v", err)
			}
			if len(records) != 0 {
				t.Fatalf("expected invalid metadata not to persist a token, got %+v", records)
			}
		})
	}
}

func TestCreateEnrollmentTokenRejectsOversizedRequestBody(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	body := `{"name":"` + strings.Repeat("a", int(maxEnrollmentTokenCreateRequestBytes)) + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(body))
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeRequestBodyTooLarge {
		t.Fatalf("expected request-body-too-large code, got %+v", payload.Error)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected oversized body not to persist a token, got %+v", records)
	}
}

func TestCreateEnrollmentTokenRejectsUnsupportedContentType(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"laptop"}`),
	)
	request.Header.Set("Content-Type", "text/plain")
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeUnsupportedMediaType {
		t.Fatalf("expected unsupported-media-type code, got %+v", payload.Error)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected unsupported content type not to persist a token, got %+v", records)
	}
}

func TestCreateEnrollmentTokenRejectsUnknownRequestFields(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"laptop","unexpected":true}`),
	)
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentTokenInvalidPayload {
		t.Fatalf("expected invalid-payload code, got %+v", payload.Error)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected unknown field not to persist a token, got %+v", records)
	}
}

func TestCreateEnrollmentTokenRejectsDuplicateRequestFields(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"laptop","name":"shadow"}`),
	)
	response := httptest.NewRecorder()

	api.createEnrollmentToken(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentTokenInvalidPayload {
		t.Fatalf("expected invalid-payload code, got %+v", payload.Error)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "name" {
		t.Fatalf("expected duplicate field details, got %+v", payload.Error.Details)
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected duplicate field not to persist a token, got %+v", records)
	}
}

func TestEnrollmentTokenLifecycleEmitsSuccessAuditWebhooks(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	events := make(chan enrollmentAuditEventCapture, 3)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read webhook body: %v", err)
		}
		var payload managementWebhookEvent
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			t.Fatalf("decode webhook body: %v", err)
		}
		events <- enrollmentAuditEventCapture{Payload: payload, RawBody: rawBody}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhook.Close()
	api.gateway.GetConfig().Security.NotificationWebhooks = []config.NotificationWebhook{
		{
			URL: webhook.URL,
			Events: []string{
				"enrollment.token_created",
				"enrollment.token_redeemed",
				"enrollment.token_revoked",
			},
			Timeout: "2s",
		},
	}

	createRequest := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enrollment/tokens",
		strings.NewReader(`{"name":"laptop","server_url":"https://gw.example.com","enroll_url":"https://gw.example.com:9443/api/v1/enroll","client_cn":"laptop"}`),
	)
	createResponse := httptest.NewRecorder()
	api.createEnrollmentToken(createResponse, createRequest)
	if createResponse.Code != http.StatusOK {
		t.Fatalf("expected create to return 200, got %d: %s", createResponse.Code, createResponse.Body.String())
	}
	createData := enrollmentIdentityResponseData(t, createResponse.Body.Bytes())
	token, _ := createData["token"].(string)
	tokenID, _ := createData["id"].(string)
	if token == "" || tokenID == "" {
		t.Fatalf("expected create response token and id, got %+v", createData)
	}
	createEvent := receiveEnrollmentAuditEvent(t, events, "enrollment.token_created")
	if createEvent.Payload.Data["token_id"] != tokenID || createEvent.Payload.Data["client_cn"] != "laptop" {
		t.Fatalf("unexpected create audit payload: %+v", createEvent.Payload.Data)
	}
	assertEnrollmentAuditDoesNotLeakToken(t, createEvent.RawBody, token)

	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	redeemRequest := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":`+quoteJSON(token)+`,"csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	redeemResponse := httptest.NewRecorder()
	api.enrollClientCertificate(redeemResponse, redeemRequest)
	if redeemResponse.Code != http.StatusOK {
		t.Fatalf("expected redeem to return 200, got %d: %s", redeemResponse.Code, redeemResponse.Body.String())
	}
	redeemEvent := receiveEnrollmentAuditEvent(t, events, "enrollment.token_redeemed")
	if redeemEvent.Payload.Data["token_id"] != tokenID || redeemEvent.Payload.Data["client_cn"] != "laptop" {
		t.Fatalf("unexpected redeem audit payload: %+v", redeemEvent.Payload.Data)
	}
	assertEnrollmentAuditDoesNotLeakToken(t, redeemEvent.RawBody, token)

	revokeRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/enrollment/tokens/"+tokenID, nil)
	revokeRequest = mux.SetURLVars(revokeRequest, map[string]string{"id": tokenID})
	revokeResponse := httptest.NewRecorder()
	api.revokeEnrollmentToken(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusOK {
		t.Fatalf("expected revoke to return 200, got %d: %s", revokeResponse.Code, revokeResponse.Body.String())
	}
	revokeData := enrollmentIdentityRevokeResponseData(t, revokeResponse.Body.Bytes())
	if revokeData.ID != tokenID || revokeData.Name != "laptop" {
		t.Fatalf("unexpected revoke response data: %+v", revokeData)
	}
	revokeEvent := receiveEnrollmentAuditEvent(t, events, "enrollment.token_revoked")
	if revokeEvent.Payload.Data["token_id"] != tokenID || revokeEvent.Payload.Data["token_name"] != "laptop" {
		t.Fatalf("unexpected revoke audit payload: %+v", revokeEvent.Payload.Data)
	}
	assertEnrollmentAuditDoesNotLeakToken(t, revokeEvent.RawBody, token)
}

func TestRevokeEnrollmentTokenRejectsOversizedIDAsNotFound(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	oversizedID := strings.Repeat("a", maxEnrollmentTokenComponentLength+1)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/enrollment/tokens/"+oversizedID, nil)
	request = mux.SetURLVars(request, map[string]string{"id": oversizedID})
	response := httptest.NewRecorder()

	api.revokeEnrollmentToken(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode revoke error: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentTokenNotFound {
		t.Fatalf("expected token-not-found error, got %+v", payload.Error)
	}
}

func TestListEnrollmentTokensIncludesServerFingerprint(t *testing.T) {
	api, wantFingerprint := newEnrollmentIdentityTestAPI(t)
	now := time.Now().UTC()
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
		ServerURL: "https://gw.example.com",
		EnrollURL: "https://gw.example.com:9443/api/v1/enroll",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/enrollment/tokens", nil)
	response := httptest.NewRecorder()

	api.listEnrollmentTokens(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	var payload enrollmentTokenListResponseData
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Tokens) != 1 {
		t.Fatalf("expected one token, got %+v", payload.Tokens)
	}
	if payload.Tokens[0].ServerFingerprint != wantFingerprint {
		t.Fatalf(
			"expected server fingerprint %q in token list, got %+v",
			wantFingerprint,
			payload.Tokens[0],
		)
	}
	if strings.TrimSpace(payload.Tokens[0].InstanceID) == "" {
		t.Fatalf("expected instance_id in token list, got %+v", payload.Tokens[0])
	}
	if strings.TrimSpace(payload.InstanceID) == "" {
		t.Fatalf("expected top-level instance_id in token list response, got %+v", payload)
	}
	if payload.ActiveCount != 1 {
		t.Fatalf("expected one active token in response summary, got %+v", payload)
	}
	if payload.MaxActiveAllowed <= 0 {
		t.Fatalf("expected max_active_allowed in response summary, got %+v", payload)
	}
}

func TestListEnrollmentTokensUsesRecordedIdentityMetadata(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	now := time.Now().UTC()
	token := enrollmentTokenRecord{
		ID:                "tok",
		Name:              "laptop",
		TokenHash:         hashEnrollmentSecret("secret"),
		CreatedAt:         now,
		ExpiresAt:         now.Add(time.Hour),
		ServerURL:         "https://gw.example.com",
		EnrollURL:         "https://gw.example.com:9443/api/v1/enroll",
		ClientCN:          "laptop",
		InstanceID:        "iket-issued",
		ServerFingerprint: "sha256:issued",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/enrollment/tokens", nil)
	response := httptest.NewRecorder()

	api.listEnrollmentTokens(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	var payload enrollmentTokenListResponseData
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Tokens) != 1 {
		t.Fatalf("expected one token, got %+v", payload.Tokens)
	}
	if payload.Tokens[0].InstanceID != "iket-issued" {
		t.Fatalf("expected recorded instance_id, got %+v", payload.Tokens[0])
	}
	if payload.Tokens[0].ServerFingerprint != "sha256:issued" {
		t.Fatalf("expected recorded server_fingerprint, got %+v", payload.Tokens[0])
	}
}

func TestEnrollClientCertificateIncludesServerFingerprint(t *testing.T) {
	api, wantFingerprint := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	data := enrollmentIdentityRedeemResponseData(t, response.Body.Bytes())
	if data.ServerFingerprint != wantFingerprint {
		t.Fatalf(
			"expected server fingerprint %q in enrollment response, got %+v",
			wantFingerprint,
			data,
		)
	}
	if strings.TrimSpace(data.InstanceID) == "" {
		t.Fatalf("expected instance_id in enrollment response, got %+v", data)
	}
	if data.ServerURL != "https://gw.example.com" {
		t.Fatalf("expected server_url from token record, got %+v", data)
	}

	cert := enrollmentIdentityCertificateFromPEM(t, "cert_pem", data.CertPEM)
	caCert := enrollmentIdentityCertificateFromPEM(t, "ca_pem", data.CAPEM)
	if !caCert.IsCA || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("expected ca_pem to be a certificate-signing CA, got is_ca=%v key_usage=%v", caCert.IsCA, caCert.KeyUsage)
	}
	if cert.IsCA {
		t.Fatalf("expected cert_pem to be a leaf client certificate")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatalf("expected cert_pem to include digitalSignature key usage, got %v", cert.KeyUsage)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Fatalf("expected cert_pem not to include certSign key usage, got %v", cert.KeyUsage)
	}
	if !enrollmentIdentityHasExtKeyUsage(cert, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("expected cert_pem to include clientAuth extended key usage, got %v", cert.ExtKeyUsage)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: time.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("expected cert_pem to verify against ca_pem for client auth: %v", err)
	}
	if data.Subject != cert.Subject.String() {
		t.Fatalf("expected response subject %q to match cert subject %q", data.Subject, cert.Subject.String())
	}
	if !data.ValidUntil.Equal(cert.NotAfter) {
		t.Fatalf("expected response valid_until %s to match cert NotAfter %s", data.ValidUntil, cert.NotAfter)
	}
}

func TestEnrollClientCertificateRedeemsTokenOnlyOnce(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	body := `{"token":"tok.secret","csr_pem":` + quoteJSON(csrPEM) + `}`

	firstRequest := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(body))
	firstResponse := httptest.NewRecorder()
	api.enrollClientCertificate(firstResponse, firstRequest)
	if firstResponse.Code != http.StatusOK {
		t.Fatalf("expected first redeem to return 200, got %d: %s", firstResponse.Code, firstResponse.Body.String())
	}
	usedRecord, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load used enrollment token: %v", err)
	}
	if usedRecord.UsedAt.IsZero() {
		t.Fatalf("expected first redeem to mark token used")
	}
	usedAt := usedRecord.UsedAt

	secondRequest := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(body))
	secondResponse := httptest.NewRecorder()
	api.enrollClientCertificate(secondResponse, secondRequest)
	if secondResponse.Code != http.StatusConflict {
		t.Fatalf("expected second redeem to return 409, got %d: %s", secondResponse.Code, secondResponse.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(secondResponse.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode second redeem error: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentTokenAlreadyUsed {
		t.Fatalf("expected already-used error code, got %+v", payload.Error)
	}
	reloadedRecord, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("reload used enrollment token: %v", err)
	}
	if !reloadedRecord.UsedAt.Equal(usedAt) {
		t.Fatalf("second redeem changed used_at: before=%s after=%s", usedAt, reloadedRecord.UsedAt)
	}
}

func TestEnrollClientCertificateConcurrentRedeemUsesTokenOnce(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	body := `{"token":"tok.secret","csr_pem":` + quoteJSON(csrPEM) + `}`

	type redeemResult struct {
		code int
		body string
	}
	start := make(chan struct{})
	results := make(chan redeemResult, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start

			request := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(body))
			response := httptest.NewRecorder()
			api.enrollClientCertificate(response, request)
			results <- redeemResult{
				code: response.Code,
				body: response.Body.String(),
			}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	failures := 0
	for result := range results {
		switch result.code {
		case http.StatusOK:
			successes++
			data := enrollmentIdentityRedeemResponseData(t, []byte(result.body))
			if strings.TrimSpace(data.CertPEM) == "" {
				t.Fatalf("expected successful concurrent redeem to include cert_pem, got %+v", data)
			}
		case http.StatusConflict:
			failures++
			var payload ErrorResponse
			if err := json.Unmarshal([]byte(result.body), &payload); err != nil {
				t.Fatalf("decode concurrent redeem conflict: %v", err)
			}
			if payload.Error.Code != coreerrors.CodeEnrollmentTokenAlreadyUsed &&
				payload.Error.Code != coreerrors.CodeConflict {
				t.Fatalf("expected already-used or lock conflict error code, got %+v", payload.Error)
			}
		default:
			t.Fatalf("expected concurrent redeem to return 200 or 409, got %d: %s", result.code, result.body)
		}
	}
	if successes != 1 || failures != 1 {
		t.Fatalf("expected exactly one successful concurrent redeem and one conflict, got successes=%d failures=%d", successes, failures)
	}
	usedRecord, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load used enrollment token: %v", err)
	}
	if usedRecord.UsedAt.IsZero() {
		t.Fatalf("expected concurrent redeem to mark token used")
	}
}

func TestEnrollClientCertificateRedeemFailureEmitsAuditWebhook(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	events, closeWebhook := newEnrollmentAuditWebhook(t, api, []string{"enrollment.token_redeem_failed"}, 1)
	defer closeWebhook()
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		UsedAt:    time.Now().UTC(),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", response.Code, response.Body.String())
	}
	capture := receiveEnrollmentAuditEvent(t, events, "enrollment.token_redeem_failed")
	if capture.Payload.Data["token_id"] != "tok" {
		t.Fatalf("expected token id tok, got %+v", capture.Payload.Data)
	}
	if capture.Payload.Data["reason"] != coreerrors.CodeEnrollmentTokenAlreadyUsed {
		t.Fatalf("expected already-used reason, got %+v", capture.Payload.Data)
	}
	assertEnrollmentAuditDoesNotLeakToken(t, capture.RawBody, "tok.secret")
}

func TestEnrollClientCertificateDecodeFailureAuditDoesNotLeakToken(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	events, closeWebhook := newEnrollmentAuditWebhook(t, api, []string{"enrollment.token_redeem_failed"}, 1)
	defer closeWebhook()
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","token":"tok.shadow","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var errorPayload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &errorPayload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if errorPayload.Error.Code != coreerrors.CodeEnrollmentRequestInvalid {
		t.Fatalf("expected invalid-enrollment-request code, got %+v", errorPayload.Error)
	}
	if errorPayload.Error.Details["issue"] != "duplicate_json_field" || errorPayload.Error.Details["field"] != "token" {
		t.Fatalf("expected duplicate field details, got %+v", errorPayload.Error.Details)
	}

	capture := receiveEnrollmentAuditEvent(t, events, "enrollment.token_redeem_failed")
	if capture.Payload.Data["token_id"] != "" {
		t.Fatalf("expected decode failure audit to omit token id, got %+v", capture.Payload.Data)
	}
	if capture.Payload.Data["reason"] != coreerrors.CodeEnrollmentRequestInvalid {
		t.Fatalf("expected invalid-enrollment-request reason, got %+v", capture.Payload.Data)
	}
	details, ok := capture.Payload.Data["details"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected safe audit details, got %+v", capture.Payload.Data)
	}
	if details["issue"] != "duplicate_json_field" || details["field"] != "token" {
		t.Fatalf("expected duplicate field audit details, got %+v", details)
	}
	assertEnrollmentAuditDoesNotLeakToken(t, capture.RawBody, "tok.secret")
	assertEnrollmentAuditDoesNotLeakToken(t, capture.RawBody, "tok.shadow")
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected decode failure not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsBadTokensBeforeLoadingEnrollmentCA(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(*testing.T, *ManagementAPI)
		token    string
		wantCode string
		wantHTTP int
	}{
		{
			name:     "unknown token id",
			token:    "tok.secret",
			wantCode: coreerrors.CodeEnrollmentTokenNotFound,
			wantHTTP: http.StatusNotFound,
		},
		{
			name: "wrong token secret",
			setup: func(t *testing.T, api *ManagementAPI) {
				t.Helper()
				token := enrollmentTokenRecord{
					ID:        "tok",
					Name:      "laptop",
					TokenHash: hashEnrollmentSecret("secret"),
					CreatedAt: time.Now().UTC(),
					ExpiresAt: time.Now().UTC().Add(time.Hour),
					ServerURL: "https://gw.example.com",
					ClientCN:  "laptop",
				}
				if err := api.saveEnrollmentTokenRecord(token); err != nil {
					t.Fatalf("save enrollment token: %v", err)
				}
			},
			token:    "tok.wrong",
			wantCode: coreerrors.CodeEnrollmentTokenInvalid,
			wantHTTP: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, _ := newEnrollmentIdentityTestAPI(t)
			api.gateway.GetConfig().Security.TLS.ClientCAFile = ""
			if tt.setup != nil {
				tt.setup(t, api)
			}
			request := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/enroll",
				strings.NewReader(`{"token":`+quoteJSON(tt.token)+`,"csr_pem":"not-a-csr"}`),
			)
			response := httptest.NewRecorder()

			api.enrollClientCertificate(response, request)

			if response.Code != tt.wantHTTP {
				t.Fatalf("expected HTTP %d, got %d: %s", tt.wantHTTP, response.Code, response.Body.String())
			}
			var payload ErrorResponse
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if payload.Error.Code != tt.wantCode {
				t.Fatalf("expected error code %s before CA loading, got %+v", tt.wantCode, payload.Error)
			}
			if strings.Contains(strings.ToLower(payload.Error.Message), "ca") {
				t.Fatalf("expected token error before CA loading, got %+v", payload.Error)
			}
		})
	}
}

func TestEnrollClientCertificateRejectsOversizedRequestBodyBeforeUse(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	body := `{"token":"tok.secret","csr_pem":"` + strings.Repeat("A", int(maxEnrollmentRedeemRequestBytes)) + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(body))
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeRequestBodyTooLarge {
		t.Fatalf("expected request-body-too-large code, got %+v", payload.Error)
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected oversized body not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsUnsupportedContentTypeBeforeUse(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeUnsupportedMediaType {
		t.Fatalf("expected unsupported-media-type code, got %+v", payload.Error)
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected unsupported content type not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsUnknownRequestFieldsBeforeUse(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`,"unexpected":true}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentRequestInvalid {
		t.Fatalf("expected invalid-enrollment-request code, got %+v", payload.Error)
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected unknown field not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsDuplicateRequestFieldsBeforeUse(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","token":"tok.shadow","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeEnrollmentRequestInvalid {
		t.Fatalf("expected invalid-enrollment-request code, got %+v", payload.Error)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "token" {
		t.Fatalf("expected duplicate field details, got %+v", payload.Error.Details)
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected duplicate field not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsInvalidServerURLOverrideBeforeUse(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "laptop",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  "laptop",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`,"server_url":"https://admin:secret@gw.example.com"}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", response.Code, response.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeValidationError || !strings.Contains(payload.Error.Message, "user info") {
		t.Fatalf("expected server_url user info validation error, got %+v", payload.Error)
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected invalid server_url override not to consume token, got %+v", loaded)
	}
}

func TestEnrollClientCertificateNormalizesStoredClientCN(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:        "tok",
		Name:      "Laptop Admin!",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		ServerURL: "https://gw.example.com",
		ClientCN:  " Legacy Admin! \n ",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "ignored-csr-subject")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	data := enrollmentIdentityRedeemResponseData(t, response.Body.Bytes())
	cert := enrollmentIdentityCertificateFromPEM(t, "cert_pem", data.CertPEM)
	if cert.Subject.CommonName != "legacy-admin" {
		t.Fatalf("expected normalized cert common name legacy-admin, got subject %s", cert.Subject.String())
	}
	if data.Subject != cert.Subject.String() {
		t.Fatalf("expected response subject %q to match cert subject %q", data.Subject, cert.Subject.String())
	}
}

func TestEnrollClientCertificateRejectsIssuedInstanceMismatch(t *testing.T) {
	api, wantFingerprint := newEnrollmentIdentityTestAPI(t)
	token := enrollmentTokenRecord{
		ID:                "tok",
		Name:              "laptop",
		TokenHash:         hashEnrollmentSecret("secret"),
		CreatedAt:         time.Now().UTC(),
		ExpiresAt:         time.Now().UTC().Add(time.Hour),
		ServerURL:         "https://gw.example.com",
		ClientCN:          "laptop",
		InstanceID:        "iket-other-instance",
		ServerFingerprint: wantFingerprint,
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "issued for instance") {
		t.Fatalf("expected instance mismatch error, got %s", response.Body.String())
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected token to remain unused, got %+v", loaded)
	}
}

func TestEnrollClientCertificateRejectsIssuedFingerprintMismatch(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	identity, err := api.getOrCreateInstanceIdentity()
	if err != nil {
		t.Fatalf("get identity: %v", err)
	}
	token := enrollmentTokenRecord{
		ID:                "tok",
		Name:              "laptop",
		TokenHash:         hashEnrollmentSecret("secret"),
		CreatedAt:         time.Now().UTC(),
		ExpiresAt:         time.Now().UTC().Add(time.Hour),
		ServerURL:         "https://gw.example.com",
		ClientCN:          "laptop",
		InstanceID:        identity.InstanceID,
		ServerFingerprint: "sha256:" + strings.Repeat("0", sha256.Size*2),
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("save enrollment token: %v", err)
	}
	csrPEM := enrollmentIdentityTestCSR(t, "laptop")
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/enroll",
		strings.NewReader(`{"token":"tok.secret","csr_pem":`+quoteJSON(csrPEM)+`}`),
	)
	response := httptest.NewRecorder()

	api.enrollClientCertificate(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "issued for server fingerprint") {
		t.Fatalf("expected fingerprint mismatch error, got %s", response.Body.String())
	}
	loaded, err := api.loadEnrollmentTokenRecord("tok")
	if err != nil {
		t.Fatalf("load enrollment token: %v", err)
	}
	if !loaded.UsedAt.IsZero() {
		t.Fatalf("expected token to remain unused, got %+v", loaded)
	}
}

func TestEnrollmentCertificateFingerprintIgnoresMissingCertificate(t *testing.T) {
	if got := enrollmentCertificateFingerprint(nil); got != "" {
		t.Fatalf("expected empty fingerprint for nil certificate, got %q", got)
	}
}

func TestEnrollmentInstanceIDPersistsAcrossAPIInstances(t *testing.T) {
	store := FileAdminStore{BaseDir: t.TempDir()}
	api, _ := newEnrollmentIdentityTestAPIWithStore(t, store)
	first, err := api.getOrCreateInstanceIdentity()
	if err != nil {
		t.Fatalf("get first instance identity: %v", err)
	}
	if strings.TrimSpace(first.InstanceID) == "" {
		t.Fatalf("expected non-empty instance id: %+v", first)
	}

	restartedAPI, _ := newEnrollmentIdentityTestAPIWithStore(t, store)
	second, err := restartedAPI.getOrCreateInstanceIdentity()
	if err != nil {
		t.Fatalf("get second instance identity: %v", err)
	}
	if second.InstanceID != first.InstanceID {
		t.Fatalf("expected persisted instance id %q, got %q", first.InstanceID, second.InstanceID)
	}
}

func TestGatewayStatusIncludesInstanceID(t *testing.T) {
	api, _ := newEnrollmentIdentityTestAPI(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)

	api.getGatewayStatus(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	var status GatewayStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if strings.TrimSpace(status.InstanceID) == "" {
		t.Fatalf("expected instance_id in gateway status, got %+v", status)
	}
}

func newEnrollmentIdentityTestAPI(t *testing.T) (*ManagementAPI, string) {
	t.Helper()

	return newEnrollmentIdentityTestAPIWithStore(t, FileAdminStore{BaseDir: t.TempDir()})
}

func newEnrollmentIdentityTestAPIWithStore(t *testing.T, store AdminStore) (*ManagementAPI, string) {
	t.Helper()

	caFile, wantFingerprint := writeEnrollmentIdentityTestCA(t)
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			TLS: config.TLSConfig{
				ClientCAFile: caFile,
			},
		},
		Plugins: map[string]map[string]interface{}{},
	}
	gateway := mustTestGateway(t, cfg)
	api := NewManagementAPI(
		gateway,
		logging.NewLogger(false),
		nil,
		WithAdminStore(store),
		WithBackgroundWorkers(false),
	)
	return api, wantFingerprint
}

func writeEnrollmentIdentityTestCA(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "iket-enrollment-ca",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(
		caFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		0600,
	); err != nil {
		t.Fatalf("write CA certificate: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(dir, "ca.key"),
		pem.EncodeToMemory(
			&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			},
		),
		0600,
	); err != nil {
		t.Fatalf("write CA key: %v", err)
	}
	sum := sha256.Sum256(der)
	return caFile, "sha256:" + hex.EncodeToString(sum[:])
}

func enrollmentIdentityTestCSR(t *testing.T, commonName string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CSR key: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(
		rand.Reader,
		&x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: commonName,
			},
		},
		key,
	)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
}

func enrollmentIdentityResponseData(
	t *testing.T,
	body []byte,
) map[string]interface{} {
	t.Helper()

	var payload struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return payload.Data
}

func enrollmentIdentityCreateResponseData(t *testing.T, body []byte) enrollmentTokenCreateResponseData {
	t.Helper()

	var payload struct {
		Data enrollmentTokenCreateResponseData `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode enrollment create response: %v", err)
	}
	return payload.Data
}

func enrollmentIdentityRedeemResponseData(t *testing.T, body []byte) enrollmentTokenRedeemResponseData {
	t.Helper()

	var payload struct {
		Data enrollmentTokenRedeemResponseData `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode enrollment redeem response: %v", err)
	}
	return payload.Data
}

func enrollmentIdentityRevokeResponseData(t *testing.T, body []byte) enrollmentTokenRevokeResponseData {
	t.Helper()

	var payload struct {
		Data enrollmentTokenRevokeResponseData `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode enrollment revoke response: %v", err)
	}
	return payload.Data
}

func enrollmentIdentityCertificateFromPEM(t *testing.T, label, certPEM string) *x509.Certificate {
	t.Helper()

	block, rest := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil {
		t.Fatalf("expected %s to contain a certificate PEM", label)
	}
	if block.Type != "CERTIFICATE" {
		t.Fatalf("expected %s PEM block type CERTIFICATE, got %q", label, block.Type)
	}
	if strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("expected %s to contain exactly one certificate PEM block", label)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s certificate: %v", label, err)
	}
	return cert
}

func enrollmentIdentityHasExtKeyUsage(cert *x509.Certificate, usage x509.ExtKeyUsage) bool {
	for _, candidate := range cert.ExtKeyUsage {
		if candidate == usage {
			return true
		}
	}
	return false
}

type enrollmentAuditEventCapture struct {
	Payload managementWebhookEvent
	RawBody []byte
}

func newEnrollmentAuditWebhook(t *testing.T, api *ManagementAPI, events []string, buffer int) (<-chan enrollmentAuditEventCapture, func()) {
	t.Helper()

	if buffer < 1 {
		buffer = 1
	}
	captures := make(chan enrollmentAuditEventCapture, buffer)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read webhook body: %v", err)
		}
		var payload managementWebhookEvent
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			t.Fatalf("decode webhook body: %v", err)
		}
		captures <- enrollmentAuditEventCapture{Payload: payload, RawBody: rawBody}
		w.WriteHeader(http.StatusNoContent)
	}))
	api.gateway.GetConfig().Security.NotificationWebhooks = []config.NotificationWebhook{
		{
			URL:     webhook.URL,
			Events:  append([]string(nil), events...),
			Timeout: "2s",
		},
	}
	return captures, webhook.Close
}

func receiveEnrollmentAuditEvent(t *testing.T, events <-chan enrollmentAuditEventCapture, event string) enrollmentAuditEventCapture {
	t.Helper()

	select {
	case capture := <-events:
		if capture.Payload.Event != event {
			t.Fatalf("expected audit event %s, got %+v", event, capture.Payload)
		}
		return capture
	case <-time.After(time.Second):
		t.Fatalf("expected audit event %s", event)
		return enrollmentAuditEventCapture{}
	}
}

func assertEnrollmentAuditDoesNotLeakToken(t *testing.T, rawBody []byte, token string) {
	t.Helper()

	if token == "" {
		t.Fatalf("test token is required")
	}
	parts := strings.SplitN(token, ".", 2)
	if strings.Contains(string(rawBody), token) || (len(parts) == 2 && strings.Contains(string(rawBody), parts[1])) {
		t.Fatalf("audit webhook leaked bearer token material: %s", string(rawBody))
	}
}

func quoteJSON(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
