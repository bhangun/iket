package upstream

import (
	"fmt"
	"net/http"
)

const maxConfiguredRetries = 5

func boundedRetryCount(retries int) (int, error) {
	if retries < 0 {
		return 0, fmt.Errorf("max_retries cannot be negative")
	}
	if retries > maxConfiguredRetries {
		return maxConfiguredRetries, nil
	}
	return retries, nil
}

// retrySafeMethod reports whether repeating a request is safe under HTTP method
// semantics. A replayable body alone does not make a non-idempotent operation safe.
func retrySafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace,
		http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}
