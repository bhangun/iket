package config

import (
	"strings"
	"testing"
)

func TestPluginsConfigRuleAllowsAPIKeyUsageObserverTimeout(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_timeout": "250ms",
			},
		},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected API-key usage observer timeout to validate, got %v", err)
	}
}

func TestPluginsConfigRuleAllowsAPIKeyUsageObserverAsync(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_async": true,
			},
		},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected API-key usage observer async flag to validate, got %v", err)
	}
}

func TestPluginsConfigRuleAllowsAPIKeyUsageObserverAsyncMaxInFlight(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_async":               true,
				"usage_observer_async_max_in_flight": 256,
			},
		},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected API-key usage observer async max in-flight to validate, got %v", err)
	}
}

func TestPluginsConfigRuleRejectsInvalidAPIKeyUsageObserverTimeout(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_timeout": "0s",
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "usage observer timeout") {
		t.Fatalf("expected usage observer timeout validation error, got %v", err)
	}
}

func TestPluginsConfigRuleRejectsInvalidAPIKeyUsageObserverAsync(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_async": "true",
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "usage observer async") {
		t.Fatalf("expected usage observer async validation error, got %v", err)
	}
}

func TestPluginsConfigRuleRejectsInvalidAPIKeyUsageObserverAsyncMaxInFlight(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"apikey": {
				"usage_observer_async":               true,
				"usage_observer_async_max_in_flight": 0,
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "usage observer async max in-flight") {
		t.Fatalf("expected usage observer async max in-flight validation error, got %v", err)
	}
}


func TestPluginsConfigRuleValidatesUpstreamProxyTimeouts(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"upstream_proxy": {
				"timeout":                 float64(30),
				"request_timeout":         "45s",
				"connect_timeout":         "750ms",
				"tls_handshake_timeout":   "2s",
				"response_header_timeout": "8s",
			},
		},
	}
	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected upstream proxy timeout settings to validate, got %v", err)
	}
}

func TestPluginsConfigRuleRejectsInvalidUpstreamProxyTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value interface{}
	}{
		{name: "zero", value: "0s"},
		{name: "negative", value: "-1s"},
		{name: "malformed", value: "soon"},
		{name: "too large", value: "11m"},
		{name: "wrong type", value: float64(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Server: ServerConfig{Port: 8080},
				Plugins: map[string]map[string]interface{}{
					"upstream_proxy": {"connect_timeout": tc.value},
				},
			}
			if err := NewConfigValidator().Validate(cfg); err == nil || !strings.Contains(err.Error(), "plugins.upstream_proxy.connect_timeout") {
				t.Fatalf("expected connect timeout validation error, got %v", err)
			}
		})
	}
}

func TestPluginsConfigRuleKeepsLegacyUpstreamTimeoutNumericSeconds(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"upstream_proxy": {"timeout": float64(5)},
		},
	}
	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected legacy numeric timeout to remain valid, got %v", err)
	}
}
