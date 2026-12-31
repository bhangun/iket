package api_client

import (
	"fmt"
	"net/http"
	"testing"
)

func TestManagementAPIErrorHelpersMatchWrappedErrors(t *testing.T) {
	err := fmt.Errorf("create token failed: %w", &ManagementAPIError{
		StatusCode: http.StatusConflict,
		Code:       CodeEnrollmentTokenLimitReached,
		Message:    "active enrollment token limit reached",
	})

	apiErr, ok := ManagementAPIErrorFrom(err)
	if !ok {
		t.Fatalf("expected ManagementAPIError")
	}
	if apiErr.StatusCode != http.StatusConflict || apiErr.Code != CodeEnrollmentTokenLimitReached {
		t.Fatalf("unexpected API error: %+v", apiErr)
	}
	if !IsManagementAPIErrorCode(err, CodeEnrollmentTokenLimitReached) {
		t.Fatalf("expected code helper to match case-insensitively")
	}
	if !IsManagementAPIErrorStatus(err, http.StatusConflict) {
		t.Fatalf("expected status helper to match")
	}
}

func TestManagementAPIErrorHelpersRejectNonMatches(t *testing.T) {
	err := fmt.Errorf("plain error")
	if _, ok := ManagementAPIErrorFrom(err); ok {
		t.Fatalf("did not expect ManagementAPIError")
	}
	if IsManagementAPIErrorCode(err, CodeValidationError) {
		t.Fatalf("plain error should not match code")
	}
	if IsManagementAPIErrorStatus(err, http.StatusBadRequest) {
		t.Fatalf("plain error should not match status")
	}

	apiErr := &ManagementAPIError{StatusCode: http.StatusBadRequest, Code: CodeValidationError}
	if IsManagementAPIErrorCode(apiErr, "") {
		t.Fatalf("empty code should not match")
	}
	if IsManagementAPIErrorStatus(apiErr, 0) {
		t.Fatalf("empty status should not match")
	}
	if IsManagementAPIErrorIssue(apiErr, ManagementAPIErrorIssueDuplicateJSONField) {
		t.Fatalf("error without details should not match issue")
	}
	if field, ok := ManagementAPIErrorDuplicateJSONField(apiErr); ok || field != "" {
		t.Fatalf("error without details should not match duplicate JSON field, got field=%q ok=%t", field, ok)
	}
	if value, ok := ManagementAPIErrorDetailString(apiErr, ManagementAPIErrorDetailKeyIssue); ok || value != "" {
		t.Fatalf("expected missing detail, got value=%q ok=%t", value, ok)
	}
}

func TestManagementAPIErrorDetailHelpersMatchWrappedErrors(t *testing.T) {
	err := fmt.Errorf("redeem failed: %w", &ManagementAPIError{
		StatusCode: http.StatusBadRequest,
		Code:       CodeEnrollmentRequestInvalid,
		Message:    "invalid enrollment request",
		Details: map[string]any{
			ManagementAPIErrorDetailKeyIssue: " duplicate_json_field ",
			ManagementAPIErrorDetailKeyField: " token ",
			"max_active_allowed":             10,
		},
	})

	issue, ok := ManagementAPIErrorIssue(err)
	if !ok || issue != ManagementAPIErrorIssueDuplicateJSONField {
		t.Fatalf("expected duplicate issue, got issue=%q ok=%t", issue, ok)
	}
	field, ok := ManagementAPIErrorField(err)
	if !ok || field != "token" {
		t.Fatalf("expected token field, got field=%q ok=%t", field, ok)
	}
	if !IsManagementAPIErrorIssue(err, "DUPLICATE_JSON_FIELD") {
		t.Fatalf("expected issue helper to match case-insensitively")
	}
	duplicateField, ok := ManagementAPIErrorDuplicateJSONField(err)
	if !ok || duplicateField != "token" {
		t.Fatalf("expected duplicate JSON field helper to return token, got field=%q ok=%t", duplicateField, ok)
	}
	if value, ok := ManagementAPIErrorDetailString(err, "max_active_allowed"); ok || value != "" {
		t.Fatalf("expected non-string detail to be ignored, got value=%q ok=%t", value, ok)
	}
}

func TestManagementAPIErrorCodeConstantsExposeGovernedCodes(t *testing.T) {
	if CodeEnrollmentTokenLimitReached != "ENROLLMENT_TOKEN_LIMIT_REACHED" {
		t.Fatalf("unexpected enrollment limit code: %s", CodeEnrollmentTokenLimitReached)
	}
	if CodeValidationError != "VALIDATION_ERROR" {
		t.Fatalf("unexpected validation code: %s", CodeValidationError)
	}
	if CodeRequestBodyTooLarge != "REQUEST_BODY_TOO_LARGE" {
		t.Fatalf("unexpected request body too large code: %s", CodeRequestBodyTooLarge)
	}
	if CodeUnsupportedMediaType != "UNSUPPORTED_MEDIA_TYPE" {
		t.Fatalf("unexpected unsupported media type code: %s", CodeUnsupportedMediaType)
	}
	if ManagementAPIErrorIssueDuplicateJSONField != "duplicate_json_field" {
		t.Fatalf("unexpected duplicate JSON field issue: %s", ManagementAPIErrorIssueDuplicateJSONField)
	}
	if CodeUnauthorized != "UNAUTHORIZED" {
		t.Fatalf("unexpected unauthorized code: %s", CodeUnauthorized)
	}
}
