package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/bhangun/iket/pkg/api_client"
)

func formatCLIError(err error) string {
	if err == nil {
		return ""
	}

	var apiErr *api_client.ManagementAPIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		return err.Error()
	}

	parts := []string{fmt.Sprintf("status=%d", apiErr.StatusCode)}
	if strings.TrimSpace(apiErr.Code) != "" {
		parts = append(parts, "code="+strings.TrimSpace(apiErr.Code))
	}
	if strings.TrimSpace(apiErr.Message) != "" {
		parts = append(parts, fmt.Sprintf("message=%q", strings.TrimSpace(apiErr.Message)))
	}

	lines := []string{
		err.Error(),
		"Iket API error: " + strings.Join(parts, " "),
	}
	if hint := formatCLIManagementAPIErrorHint(err); hint != "" {
		lines = append(lines, hint)
	}
	if len(apiErr.Details) > 0 {
		if details, marshalErr := json.Marshal(redactCLIManagementAPIErrorDetails(apiErr.Details)); marshalErr == nil {
			lines = append(lines, "Iket API error details: "+string(details))
		}
	}
	return strings.Join(lines, "\n")
}

func formatCLIManagementAPIErrorHint(err error) string {
	if field, ok := api_client.ManagementAPIErrorDuplicateJSONField(err); ok {
		if strings.TrimSpace(field) != "" {
			return fmt.Sprintf("Iket API error hint: duplicate JSON field %q", field)
		}
		return "Iket API error hint: duplicate JSON field"
	}
	if api_client.IsManagementAPIErrorCode(err, api_client.CodeRequestBodyTooLarge) {
		return "Iket API error hint: reduce the request body size before retrying"
	}
	if api_client.IsManagementAPIErrorCode(err, api_client.CodeUnsupportedMediaType) {
		return "Iket API error hint: send the request with Content-Type: application/json"
	}
	return ""
}

func redactCLIManagementAPIErrorDetails(details map[string]any) map[string]any {
	redacted := make(map[string]any, len(details))
	for key, value := range details {
		redacted[key] = redactCLIManagementAPIErrorDetailValue(key, value)
	}
	return redacted
}

func redactCLIManagementAPIErrorDetailValue(key string, value any) any {
	if isSensitiveCLIManagementAPIErrorDetailKey(key) {
		return "[redacted]"
	}
	switch typed := value.(type) {
	case map[string]any:
		return redactCLIManagementAPIErrorDetails(typed)
	case []any:
		redacted := make([]any, len(typed))
		for index, item := range typed {
			redacted[index] = redactCLIManagementAPIErrorDetailValue("", item)
		}
		return redacted
	default:
		return value
	}
}

func isSensitiveCLIManagementAPIErrorDetailKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(normalized)
	switch normalized {
	case "token", "leasetoken", "accesstoken", "refreshtoken", "bearertoken", "apitoken",
		"secret", "signingsecret", "clientsecret",
		"password", "credential", "credentials",
		"authorization", "authheader",
		"apikey", "privatekey", "keypem", "clientkey":
		return true
	default:
		return strings.Contains(normalized, "password") ||
			strings.Contains(normalized, "secret") ||
			strings.Contains(normalized, "credential") ||
			strings.Contains(normalized, "privatekey") ||
			strings.Contains(normalized, "keypem")
	}
}
