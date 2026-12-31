package api

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

const (
	maxEnrollmentTokenCreateRequestBytes int64 = 16 << 10
	maxEnrollmentRedeemRequestBytes      int64 = 256 << 10
	maxCertificateUploadRequestBytes     int64 = 1 << 20
	maxClientMutationRequestBytes        int64 = 64 << 10
	maxRouteMutationRequestBytes         int64 = 256 << 10
	maxServiceMutationRequestBytes       int64 = 1 << 20
	maxPluginConfigRequestBytes          int64 = 1 << 20
	maxGatewayConfigRequestBytes         int64 = 2 << 20
)

func decodeLimitedManagementJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst interface{}) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("request body is required")
	}
	if err := validateManagementJSONContentType(r); err != nil {
		return err
	}
	data, err := readLimitedManagementRequestBody(w, r, limit)
	if err != nil {
		return err
	}
	return decodeManagementJSONData(data, limit, dst)
}

func decodeOptionalLimitedManagementJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst interface{}) error {
	if r == nil || r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	if err := validateManagementJSONContentType(r); err != nil {
		return err
	}
	data, err := readLimitedManagementRequestBody(w, r, limit)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return decodeManagementJSONData(data, limit, dst)
}

func readLimitedManagementRequestBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if limit > 0 && r.ContentLength > limit {
		return nil, managementRequestBodyTooLargeError(limit, nil)
	}

	body := r.Body
	if limit > 0 {
		body = http.MaxBytesReader(w, r.Body, limit)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, managementJSONDecodeError(err, limit)
	}
	return data, nil
}

func decodeManagementJSONData(data []byte, limit int64, dst interface{}) error {
	if err := rejectDuplicateManagementJSONFields(data); err != nil {
		return err
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return managementJSONDecodeError(err, limit)
	}

	var trailing struct{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("request body must contain a single JSON document")
		}
		return managementJSONDecodeError(err, limit)
	}
	return nil
}

func rejectDuplicateManagementJSONFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	return rejectDuplicateManagementJSONValue(decoder, "")
}

func rejectDuplicateManagementJSONValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}

	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("invalid JSON object key")
			}
			if _, exists := seen[key]; exists {
				return newDuplicateManagementJSONFieldError(path, key)
			}
			seen[key] = struct{}{}
			if err := rejectDuplicateManagementJSONValue(decoder, managementJSONFieldPath(path, key)); err != nil {
				return err
			}
		}
		return consumeManagementJSONDelim(decoder, '}')
	case '[':
		index := 0
		for decoder.More() {
			if err := rejectDuplicateManagementJSONValue(decoder, managementJSONArrayPath(path, index)); err != nil {
				return err
			}
			index++
		}
		return consumeManagementJSONDelim(decoder, ']')
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func consumeManagementJSONDelim(decoder *json.Decoder, want json.Delim) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); !ok || delim != want {
		return fmt.Errorf("expected JSON delimiter %q", want)
	}
	return nil
}

type duplicateManagementJSONFieldError struct {
	Path string
	Key  string
}

func newDuplicateManagementJSONFieldError(path string, key string) error {
	return &duplicateManagementJSONFieldError{
		Path: strings.TrimSpace(path),
		Key:  strings.TrimSpace(key),
	}
}

func (err *duplicateManagementJSONFieldError) Error() string {
	if err == nil {
		return "duplicate JSON field"
	}
	if err.Path == "" {
		return fmt.Sprintf("duplicate JSON field %q", err.Key)
	}
	return fmt.Sprintf("duplicate JSON field %q at %s", err.Key, err.Path)
}

func (err *duplicateManagementJSONFieldError) FieldPath() string {
	if err == nil {
		return ""
	}
	if err.Path == "" {
		return err.Key
	}
	return managementJSONFieldPath(err.Path, err.Key)
}

func managementJSONFieldPath(parent string, key string) string {
	if strings.TrimSpace(parent) == "" {
		return key
	}
	return parent + "." + key
}

func managementJSONArrayPath(parent string, index int) string {
	if strings.TrimSpace(parent) == "" {
		return fmt.Sprintf("[%d]", index)
	}
	return fmt.Sprintf("%s[%d]", parent, index)
}

func validateManagementJSONContentType(r *http.Request) error {
	raw := strings.TrimSpace(r.Header.Get("Content-Type"))
	if raw == "" {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return managementUnsupportedMediaTypeError(raw, err)
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		return nil
	}
	return managementUnsupportedMediaTypeError(raw, nil)
}

func managementJSONDecodeError(err error, limit int64) error {
	var maxBytesErr *http.MaxBytesError
	if stderrors.As(err, &maxBytesErr) {
		return managementRequestBodyTooLargeError(limit, err)
	}
	return err
}

func managementRequestBodyTooLargeError(limit int64, err error) error {
	return managedError(
		coreerrors.CodeRequestBodyTooLarge,
		fmt.Sprintf("Request body exceeds %d bytes", limit),
		err,
	)
}

func managementUnsupportedMediaTypeError(contentType string, err error) error {
	message := "Content-Type must be application/json"
	if strings.TrimSpace(contentType) != "" {
		message = fmt.Sprintf("Content-Type %q is not supported; use application/json", strings.TrimSpace(contentType))
	}
	return managedError(coreerrors.CodeUnsupportedMediaType, message, err)
}

func managementPayloadDecodeError(err error, code string, message string) error {
	if coreerrors.CodeOf(err) != "" {
		return err
	}
	var duplicateErr *duplicateManagementJSONFieldError
	if stderrors.As(err, &duplicateErr) {
		return coreerrors.NewCodeError(code, message, err).WithDetails(map[string]interface{}{
			"issue": "duplicate_json_field",
			"field": duplicateErr.FieldPath(),
		})
	}
	return managedError(code, message, err)
}
