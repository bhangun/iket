package config

import "testing"

func TestServerConfigValidatesMaxInFlightRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		limit int
		wantError bool
	}{
		{name: "omitted uses runtime default", limit: 0},
		{name: "minimum", limit: 1},
		{name: "maximum", limit: 100000},
		{name: "negative", limit: -1, wantError: true},
		{name: "too large", limit: 100001, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&ServerConfigRule{}).Validate(&Config{Server: ServerConfig{Port: 8080, MaxInFlightRequests: tc.limit}})
			if (err != nil) != tc.wantError {
				t.Fatalf("Validate() error = %v, wantError %v", err, tc.wantError)
			}
		})
	}
}
