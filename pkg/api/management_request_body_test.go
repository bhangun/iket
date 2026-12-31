package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeLimitedManagementJSONBodyAcceptsJSONMediaTypes(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
	}{
		{name: "missing content type", contentType: ""},
		{name: "application json", contentType: "application/json"},
		{name: "application json charset", contentType: "application/json; charset=utf-8"},
		{name: "structured json", contentType: "application/vnd.iket.enrollment+json"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var payload struct {
				Name string `json:"name"`
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(`{"name":"laptop"}`))
			if tt.contentType != "" {
				request.Header.Set("Content-Type", tt.contentType)
			}
			response := httptest.NewRecorder()

			if err := decodeLimitedManagementJSONBody(response, request, 1024, &payload); err != nil {
				t.Fatalf("decode limited body: %v", err)
			}
			if payload.Name != "laptop" {
				t.Fatalf("expected decoded payload, got %+v", payload)
			}
		})
	}
}

func TestDecodeLimitedManagementJSONBodyRejectsDuplicateFields(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "top level", body: `{"name":"first","name":"second"}`},
		{name: "nested", body: `{"name":"laptop","metadata":{"owner":"a","owner":"b"}}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var payload struct {
				Name     string `json:"name"`
				Metadata struct {
					Owner string `json:"owner"`
				} `json:"metadata"`
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(tt.body))
			response := httptest.NewRecorder()

			err := decodeLimitedManagementJSONBody(response, request, 1024, &payload)
			if err == nil {
				t.Fatalf("expected duplicate field error")
			}
			if !strings.Contains(err.Error(), "duplicate JSON field") {
				t.Fatalf("expected duplicate field error, got %v", err)
			}
		})
	}
}
