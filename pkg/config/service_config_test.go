package config

import "testing"

func TestFindServiceForRouteHandlesNilConfig(t *testing.T) {
	var cfg *Config

	if service := cfg.FindServiceForRoute("/orders", "GET", nil); service != nil {
		t.Fatalf("expected nil config to return no service, got %+v", service)
	}
}
