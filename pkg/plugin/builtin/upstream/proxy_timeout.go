package upstream

import (
	"fmt"
	"math"
	"time"
)

const maxProxyTimeout = 10 * time.Minute

// parseProxyDuration accepts Go duration strings. Numeric values are supported
// only for the legacy timeout setting and are interpreted as seconds.
func parseProxyDuration(value interface{}, allowNumericSeconds bool) (time.Duration, error) {
	var parsed time.Duration
	switch typed := value.(type) {
	case string:
		duration, err := time.ParseDuration(typed)
		if err != nil {
			return 0, err
		}
		parsed = duration
	case float64:
		if !allowNumericSeconds || math.IsNaN(typed) || math.IsInf(typed, 0) {
			return 0, fmt.Errorf("expected a Go duration string")
		}
		if typed <= 0 || typed > maxProxyTimeout.Seconds() {
			return 0, fmt.Errorf("duration must be greater than zero and at most %s", maxProxyTimeout)
		}
		parsed = time.Duration(typed * float64(time.Second))
	case int:
		if !allowNumericSeconds || typed <= 0 || int64(typed) > int64(maxProxyTimeout/time.Second) {
			return 0, fmt.Errorf("duration must be greater than zero and at most %s", maxProxyTimeout)
		}
		parsed = time.Duration(typed) * time.Second
	case int64:
		if !allowNumericSeconds {
			return 0, fmt.Errorf("expected a Go duration string")
		}
		if typed <= 0 || typed > int64(maxProxyTimeout/time.Second) {
			return 0, fmt.Errorf("duration must be greater than zero and at most %s", maxProxyTimeout)
		}
		parsed = time.Duration(typed) * time.Second
	default:
		return 0, fmt.Errorf("unsupported duration value %T", value)
	}
	if parsed <= 0 || parsed > maxProxyTimeout {
		return 0, fmt.Errorf("duration must be greater than zero and at most %s", maxProxyTimeout)
	}
	return parsed, nil
}
