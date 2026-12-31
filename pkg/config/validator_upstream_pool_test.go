package config

import (
	"strings"
	"testing"
)

func TestPluginsConfigRuleValidatesUpstreamPoolLimits(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Plugins: map[string]map[string]interface{}{
			"upstream_proxy": {
				"max_idle_conns": float64(200),
				"max_idle_conns_per_host": float64(20),
				"max_conns_per_host": float64(100),
				"idle_conn_timeout": "90s",
			},
		},
	}
	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected pool settings to validate, got %v", err)
	}
}

func TestPluginsConfigRuleRejectsInvalidUpstreamPoolLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		key string
		value interface{}
	}{
		{name: "zero", key: "max_conns_per_host", value: float64(0)},
		{name: "fractional", key: "max_idle_conns", value: float64(1.5)},
		{name: "too large", key: "max_idle_conns_per_host", value: float64(1001)},
		{name: "string", key: "max_conns_per_host", value: "100"},
		{name: "bad idle timeout", key: "idle_conn_timeout", value: "0s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Server: ServerConfig{Port: 8080},
				Plugins: map[string]map[string]interface{}{
					"upstream_proxy": {tc.key: tc.value},
				},
			}
			err := NewConfigValidator().Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "plugins.upstream_proxy."+tc.key) {
				t.Fatalf("expected validation error for %s, got %v", tc.key, err)
			}
		})
	}
}
