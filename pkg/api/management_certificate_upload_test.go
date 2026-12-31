package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestUploadCertificateAcceptsStrictJSONPayload(t *testing.T) {
	api := newCertificateUploadTestAPI(t)
	body := marshalCertificateUploadPayload(t, map[string]interface{}{
		"name":     "gateway",
		"type":     "server",
		"cert_pem": testAdminStoreCertificatePEM(t),
	})
	response := recordCertificateUpload(t, api, body, "application/json")

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
	certificates, err := api.loadManagedCertificates()
	if err != nil {
		t.Fatalf("failed to load certificates: %v", err)
	}
	if len(certificates) != 1 || certificates[0]["name"] != "gateway" {
		t.Fatalf("expected one persisted certificate, got %#v", certificates)
	}
}

func TestUploadCertificateRejectsDuplicateFieldsBeforePersist(t *testing.T) {
	api := newCertificateUploadTestAPI(t)
	certPEM, err := json.Marshal(testAdminStoreCertificatePEM(t))
	if err != nil {
		t.Fatalf("failed to marshal certificate PEM: %v", err)
	}
	body := `{"name":"gateway","name":"shadow","type":"server","cert_pem":` + string(certPEM) + `}`
	response := recordCertificateUpload(t, api, body, "application/json")

	requireCertificateUploadError(t, response, http.StatusBadRequest, coreerrors.CodeCertificateInvalidPayload)
	var payload ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if payload.Error.Details["issue"] != "duplicate_json_field" || payload.Error.Details["field"] != "name" {
		t.Fatalf("expected duplicate-field details, got %#v", payload.Error.Details)
	}
	requireNoPersistedCertificates(t, api)
}

func TestUploadCertificateRejectsUnknownFieldsBeforePersist(t *testing.T) {
	api := newCertificateUploadTestAPI(t)
	body := marshalCertificateUploadPayload(t, map[string]interface{}{
		"name":       "gateway",
		"type":       "server",
		"cert_pem":   testAdminStoreCertificatePEM(t),
		"unexpected": true,
	})
	response := recordCertificateUpload(t, api, body, "application/json")

	requireCertificateUploadError(t, response, http.StatusBadRequest, coreerrors.CodeCertificateInvalidPayload)
	requireNoPersistedCertificates(t, api)
}

func TestUploadCertificateRejectsUnsupportedMediaTypeBeforePersist(t *testing.T) {
	api := newCertificateUploadTestAPI(t)
	body := marshalCertificateUploadPayload(t, map[string]interface{}{
		"name":     "gateway",
		"type":     "server",
		"cert_pem": testAdminStoreCertificatePEM(t),
	})
	response := recordCertificateUpload(t, api, body, "text/plain")

	requireCertificateUploadError(t, response, http.StatusUnsupportedMediaType, coreerrors.CodeUnsupportedMediaType)
	requireNoPersistedCertificates(t, api)
}

func TestUploadCertificateRejectsOversizedBodyBeforePersist(t *testing.T) {
	api := newCertificateUploadTestAPI(t)
	body := strings.Repeat("a", int(maxCertificateUploadRequestBytes)+1)
	response := recordCertificateUpload(t, api, body, "application/json")

	requireCertificateUploadError(t, response, http.StatusRequestEntityTooLarge, coreerrors.CodeRequestBodyTooLarge)
	requireNoPersistedCertificates(t, api)
}

func newCertificateUploadTestAPI(t *testing.T) *ManagementAPI {
	t.Helper()

	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: t.TempDir()})(api)
	return api
}

func recordCertificateUpload(t *testing.T, api *ManagementAPI, body string, contentType string) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(http.MethodPost, "/api/v1/certificates", strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response := httptest.NewRecorder()

	api.uploadCertificate(response, request)
	return response
}

func marshalCertificateUploadPayload(t *testing.T, payload map[string]interface{}) string {
	t.Helper()

	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("failed to marshal certificate upload payload: %v", err)
	}
	return string(body)
}

func requireCertificateUploadError(t *testing.T, response *httptest.ResponseRecorder, wantStatus int, wantCode string) {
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

func requireNoPersistedCertificates(t *testing.T, api *ManagementAPI) {
	t.Helper()

	certificates, err := api.loadManagedCertificates()
	if err != nil {
		t.Fatalf("failed to load certificates: %v", err)
	}
	if len(certificates) != 0 {
		t.Fatalf("expected no persisted certificates, got %#v", certificates)
	}
}
