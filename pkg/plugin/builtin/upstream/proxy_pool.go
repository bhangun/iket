package upstream

import (
	"fmt"
	"math"
)

// configuredPoolLimit reads a bounded integer setting without silently
// truncating fractional or out-of-range values from decoded configuration.
func configuredPoolLimit(config map[string]interface{}, key string, current, minimum, maximum int) (int, error) {
	value, ok := config[key]
	if !ok {
		return current, nil
	}
	var parsed int64
	switch typed := value.(type) {
	case int:
		parsed = int64(typed)
	case int64:
		parsed = typed
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return 0, fmt.Errorf("invalid upstream proxy %s: must be an integer between %d and %d", key, minimum, maximum)
		}
		if typed < float64(minimum) || typed > float64(maximum) {
			return 0, fmt.Errorf("invalid upstream proxy %s: must be an integer between %d and %d", key, minimum, maximum)
		}
		parsed = int64(typed)
	default:
		return 0, fmt.Errorf("invalid upstream proxy %s: must be an integer between %d and %d", key, minimum, maximum)
	}
	if parsed < int64(minimum) || parsed > int64(maximum) {
		return 0, fmt.Errorf("invalid upstream proxy %s: must be an integer between %d and %d", key, minimum, maximum)
	}
	return int(parsed), nil
}
