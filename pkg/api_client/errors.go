package api_client

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ManagementAPIError is returned when the management API responds with a
// non-success HTTP status.
type ManagementAPIError struct {
	StatusCode int
	Code       string
	Message    string
	Details    map[string]any
	RawBody    string
}

// Stable management API error detail keys and governed detail values.
const (
	ManagementAPIErrorDetailKeyIssue = "issue"
	ManagementAPIErrorDetailKeyField = "field"

	ManagementAPIErrorIssueDuplicateJSONField = "duplicate_json_field"
)

func (e *ManagementAPIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("management API error (%d): %s: %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("management API error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("management API error (%d)", e.StatusCode)
}

// ManagementAPIErrorFrom extracts a ManagementAPIError from a wrapped error.
func ManagementAPIErrorFrom(err error) (*ManagementAPIError, bool) {
	var apiErr *ManagementAPIError
	if errors.As(err, &apiErr) && apiErr != nil {
		return apiErr, true
	}
	return nil, false
}

// IsManagementAPIErrorCode reports whether err contains an Iket API error code.
func IsManagementAPIErrorCode(err error, code string) bool {
	apiErr, ok := ManagementAPIErrorFrom(err)
	code = strings.TrimSpace(code)
	return ok && code != "" && strings.EqualFold(strings.TrimSpace(apiErr.Code), code)
}

// IsManagementAPIErrorStatus reports whether err contains an HTTP status code.
func IsManagementAPIErrorStatus(err error, statusCode int) bool {
	apiErr, ok := ManagementAPIErrorFrom(err)
	return ok && statusCode > 0 && apiErr.StatusCode == statusCode
}

// ManagementAPIErrorDetailString returns a trimmed string detail from a wrapped
// management API error.
func ManagementAPIErrorDetailString(err error, key string) (string, bool) {
	apiErr, ok := ManagementAPIErrorFrom(err)
	key = strings.TrimSpace(key)
	if !ok || key == "" || len(apiErr.Details) == 0 {
		return "", false
	}
	value, ok := apiErr.Details[key].(string)
	if !ok {
		return "", false
	}
	value = strings.TrimSpace(value)
	return value, value != ""
}

// ManagementAPIErrorIssue returns the governed detail issue for errors that
// include one, such as duplicate_json_field.
func ManagementAPIErrorIssue(err error) (string, bool) {
	return ManagementAPIErrorDetailString(err, ManagementAPIErrorDetailKeyIssue)
}

// ManagementAPIErrorField returns the API field/path detail when the server
// includes one.
func ManagementAPIErrorField(err error) (string, bool) {
	return ManagementAPIErrorDetailString(err, ManagementAPIErrorDetailKeyField)
}

// IsManagementAPIErrorIssue reports whether err contains a governed detail
// issue value.
func IsManagementAPIErrorIssue(err error, issue string) bool {
	got, ok := ManagementAPIErrorIssue(err)
	issue = strings.TrimSpace(issue)
	return ok && issue != "" && strings.EqualFold(got, issue)
}

// ManagementAPIErrorDuplicateJSONField reports the offending field/path when
// err is a duplicate JSON field contract error.
func ManagementAPIErrorDuplicateJSONField(err error) (string, bool) {
	if !IsManagementAPIErrorIssue(err, ManagementAPIErrorIssueDuplicateJSONField) {
		return "", false
	}
	field, _ := ManagementAPIErrorField(err)
	return field, true
}

func managementAPIError(statusCode int, body []byte) error {
	apiErr := &ManagementAPIError{
		StatusCode: statusCode,
		RawBody:    string(body),
	}

	var envelope struct {
		Error struct {
			Code    string         `json:"code"`
			Message string         `json:"message"`
			Details map[string]any `json:"details"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil {
		apiErr.Code = strings.TrimSpace(envelope.Error.Code)
		apiErr.Message = strings.TrimSpace(envelope.Error.Message)
		apiErr.Details = envelope.Error.Details
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(envelope.Message)
		}
	}

	if apiErr.Message == "" {
		apiErr.Message = strings.TrimSpace(string(body))
	}
	return apiErr
}
