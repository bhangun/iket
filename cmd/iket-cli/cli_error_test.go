package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/api_client"
)

func TestFormatCLIErrorReturnsPlainError(t *testing.T) {
	got := formatCLIError(fmt.Errorf("plain failure"))
	if got != "plain failure" {
		t.Fatalf("unexpected formatted error: %q", got)
	}
}

func TestFormatCLIErrorIncludesManagementAPIErrorMetadata(t *testing.T) {
	err := fmt.Errorf("failed to create enrollment token: %w", &api_client.ManagementAPIError{
		StatusCode: http.StatusConflict,
		Code:       "enrollment_token_limit_reached",
		Message:    "active enrollment token limit reached",
		Details: map[string]any{
			"max_active_allowed": 10,
		},
	})

	got := formatCLIError(err)
	for _, want := range []string{
		"failed to create enrollment token",
		"management API error (409): enrollment_token_limit_reached: active enrollment token limit reached",
		"Iket API error: status=409 code=enrollment_token_limit_reached message=\"active enrollment token limit reached\"",
		"Iket API error details: {\"max_active_allowed\":10}",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected formatted error to contain %q, got:\n%s", want, got)
		}
	}
}

func TestFormatCLIErrorIncludesDuplicateJSONFieldHint(t *testing.T) {
	err := fmt.Errorf("failed to redeem enrollment token: %w", &api_client.ManagementAPIError{
		StatusCode: http.StatusBadRequest,
		Code:       api_client.CodeEnrollmentRequestInvalid,
		Message:    "Invalid enrollment request",
		Details: map[string]any{
			api_client.ManagementAPIErrorDetailKeyIssue: api_client.ManagementAPIErrorIssueDuplicateJSONField,
			api_client.ManagementAPIErrorDetailKeyField: "token",
		},
	})

	got := formatCLIError(err)
	for _, want := range []string{
		"Iket API error: status=400 code=ENROLLMENT_REQUEST_INVALID message=\"Invalid enrollment request\"",
		"Iket API error hint: duplicate JSON field \"token\"",
		"Iket API error details: {\"field\":\"token\",\"issue\":\"duplicate_json_field\"}",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected formatted error to contain %q, got:\n%s", want, got)
		}
	}
}

func TestFormatCLIErrorIncludesRequestGuardHints(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		code       string
		message    string
		wantHint   string
	}{
		{
			name:       "body too large",
			statusCode: http.StatusRequestEntityTooLarge,
			code:       api_client.CodeRequestBodyTooLarge,
			message:    "Request body is too large",
			wantHint:   "Iket API error hint: reduce the request body size before retrying",
		},
		{
			name:       "unsupported media type",
			statusCode: http.StatusUnsupportedMediaType,
			code:       api_client.CodeUnsupportedMediaType,
			message:    "Unsupported media type",
			wantHint:   "Iket API error hint: send the request with Content-Type: application/json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := fmt.Errorf("management request failed: %w", &api_client.ManagementAPIError{
				StatusCode: tt.statusCode,
				Code:       tt.code,
				Message:    tt.message,
			})

			got := formatCLIError(err)
			if !strings.Contains(got, tt.wantHint) {
				t.Fatalf("expected formatted error to contain %q, got:\n%s", tt.wantHint, got)
			}
		})
	}
}

func TestFormatCLIErrorRedactsSensitiveManagementAPIErrorDetails(t *testing.T) {
	err := fmt.Errorf("management request failed: %w", &api_client.ManagementAPIError{
		StatusCode: http.StatusBadRequest,
		Code:       api_client.CodeValidationError,
		Message:    "Invalid payload",
		Details: map[string]any{
			"token":      "tok.secret",
			"password":   "p4ssw0rd",
			"token_id":   "tok",
			"request_id": "req-123",
			"nested": map[string]any{
				"authorization": "Bearer abc",
				"client_key":    "-----BEGIN PRIVATE KEY-----",
				"safe":          "kept",
			},
			"items": []any{
				map[string]any{
					"secret": "item-secret",
					"status": "failed",
				},
			},
		},
	})

	got := formatCLIError(err)
	for _, leaked := range []string{"tok.secret", "p4ssw0rd", "Bearer abc", "PRIVATE KEY", "item-secret"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("formatted error leaked sensitive detail %q:\n%s", leaked, got)
		}
	}
	for _, want := range []string{
		`"token":"[redacted]"`,
		`"password":"[redacted]"`,
		`"authorization":"[redacted]"`,
		`"client_key":"[redacted]"`,
		`"secret":"[redacted]"`,
		`"token_id":"tok"`,
		`"request_id":"req-123"`,
		`"safe":"kept"`,
		`"status":"failed"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected formatted error to contain %q, got:\n%s", want, got)
		}
	}
}

func TestFormatCLIErrorOmitsEmptyManagementAPIErrorFields(t *testing.T) {
	got := formatCLIError(&api_client.ManagementAPIError{StatusCode: 502})
	if got != "management API error (502)\nIket API error: status=502" {
		t.Fatalf("unexpected formatted error: %q", got)
	}
}
