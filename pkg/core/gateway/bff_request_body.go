package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"github.com/bhangun/iket/pkg/config"
)

func withBFFRequestBodyCache(r *http.Request) *http.Request {
	if r == nil {
		return nil
	}
	if _, ok := r.Context().Value(bffRequestBodyCacheContextKey{}).(*bffRequestBodyCache); ok {
		return r
	}
	ctx := context.WithValue(r.Context(), bffRequestBodyCacheContextKey{}, &bffRequestBodyCache{})
	return r.WithContext(ctx)
}

func bffRequestBodyBytes(r *http.Request) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if cache, ok := r.Context().Value(bffRequestBodyCacheContextKey{}).(*bffRequestBodyCache); ok && cache != nil {
		cache.bodyOnce.Do(func() {
			cache.body, cache.bodyErr = cloneRequestBody(r)
		})
		if cache.bodyErr != nil {
			return nil, cache.bodyErr
		}
		return cache.body, nil
	}
	return cloneRequestBody(r)
}

func bffRequestJSONPathValue(r *http.Request, path string) (interface{}, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false
	}
	parsed, ok := bffRequestJSONBody(r)
	if !ok {
		return nil, false
	}
	return bffJSONPathValue(parsed, path)
}

func bffRequestJSONBody(r *http.Request) (interface{}, bool) {
	parsed, err := bffRequestJSONBodyValue(r)
	return parsed, err == nil
}

func bffRequestJSONBodyValue(r *http.Request) (interface{}, error) {
	if r == nil {
		return nil, fmt.Errorf("BFF request body must contain valid JSON")
	}
	if cache, ok := r.Context().Value(bffRequestBodyCacheContextKey{}).(*bffRequestBodyCache); ok && cache != nil {
		cache.jsonOnce.Do(func() {
			cache.jsonBody, cache.jsonErr = parseBFFRequestJSONBody(r)
		})
		return cache.jsonBody, cache.jsonErr
	}
	return parseBFFRequestJSONBody(r)
}

func validateBFFRequestJSON(r *http.Request, route config.RouterConfig) error {
	if route.BFF == nil || (!route.BFF.RequireRequestJSON && len(route.BFF.RequiredRequestJSONPaths) == 0) {
		return nil
	}
	parsed, err := bffRequestJSONBodyValue(r)
	if err != nil {
		return err
	}
	for _, path := range route.BFF.RequiredRequestJSONPaths {
		if _, ok := bffJSONPathValue(parsed, path); !ok {
			return fmt.Errorf("BFF request body is missing required JSON path %q", path)
		}
	}
	return nil
}

func parseBFFRequestJSONBody(r *http.Request) (interface{}, error) {
	body, err := bffRequestBodyBytes(r)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("BFF request body must contain valid JSON")
	}
	var parsed interface{}
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return nil, fmt.Errorf("BFF request body must contain valid JSON: %w", err)
	}
	return parsed, nil
}

func bffJSONPathValue(value interface{}, path string) (interface{}, bool) {
	if value == nil {
		return nil, false
	}
	segments := parseJSONFieldPath(path)
	if len(segments) == 0 {
		return nil, false
	}
	values, ok := bffJSONPathValues(value, segments)
	if !ok {
		return nil, false
	}
	if bffJSONPathHasWildcard(segments) {
		return values, true
	}
	if len(values) == 0 {
		return nil, false
	}
	return values[0], true
}

func bffJSONPathValues(current interface{}, segments []jsonPathSegment) ([]interface{}, bool) {
	if len(segments) == 0 {
		return []interface{}{current}, true
	}
	obj, ok := current.(map[string]interface{})
	if !ok {
		return nil, false
	}
	segment := segments[0]
	next, ok := obj[segment.key]
	if !ok {
		return nil, false
	}
	if !segment.hasArray() {
		return bffJSONPathValues(next, segments[1:])
	}
	array, ok := next.([]interface{})
	if !ok {
		return nil, false
	}
	if !segment.append {
		if segment.index < 0 || segment.index >= len(array) {
			return nil, false
		}
		return bffJSONPathValues(array[segment.index], segments[1:])
	}
	values := make([]interface{}, 0, len(array))
	for _, item := range array {
		childValues, ok := bffJSONPathValues(item, segments[1:])
		if !ok {
			continue
		}
		values = append(values, childValues...)
	}
	return values, true
}

func bffJSONPathHasWildcard(segments []jsonPathSegment) bool {
	for _, segment := range segments {
		if segment.append {
			return true
		}
	}
	return false
}

func bffTemplateString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case nil:
		return ""
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return fmt.Sprint(typed)
		}
		return string(encoded)
	}
}

func bffTimeout(value string) time.Duration {
	if strings.TrimSpace(value) == "" {
		return 0
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || timeout <= 0 {
		return 0
	}
	return timeout
}

func writeBFFError(w http.ResponseWriter, r *http.Request, route config.RouterConfig, statusCode int, message, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Gateway", "Iket")
	w.Header().Set("X-Gateway-Route", route.Path)
	if requestID := GetRequestID(r); requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":   message,
		"message": detail,
	})
}
