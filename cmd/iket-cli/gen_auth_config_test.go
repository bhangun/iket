package main

import "testing"

func TestApplyGeneratedAuthConfig(t *testing.T) {
	tests := []struct {
		name string
		answers dockerWizardAnswers
		wantPlugin string
		wantKey string
		wantValue interface{}
		wantSecurity bool
	}{
		{
			name: "public clears plugin configuration",
			answers: dockerWizardAnswers{AuthMode: "public"},
		},
		{
			name: "api key preserves client serialization",
			answers: dockerWizardAnswers{
				AuthMode: "apikey", APIKeyHeaderName: "X-Partner-Key",
				APIKeyClientID: "partner", APIKeyClientName: "Partner",
				APIKeyClientKey: "secret", APIKeyClientGroup: "partners",
				APIKeyScopes: []string{"orders:read"},
			},
			wantPlugin: "apikey", wantKey: "header_name", wantValue: "X-Partner-Key",
		},
		{
			name: "jwt HS256 writes plugin and security secrets",
			answers: dockerWizardAnswers{AuthMode: "jwt", JWTAlgorithm: "HS256", JWTSecret: "jwt-secret"},
			wantPlugin: "jwt", wantKey: "secret", wantValue: "jwt-secret", wantSecurity: true,
		},
		{
			name: "jwt RS256 writes public key file",
			answers: dockerWizardAnswers{AuthMode: "jwt", JWTAlgorithm: "RS256", JWTPublicKeyFile: "/run/secrets/jwt.pem"},
			wantPlugin: "jwt", wantKey: "public_key_file", wantValue: "/run/secrets/jwt.pem", wantSecurity: true,
		},
		{
			name: "oauth2 writes introspection client settings",
			answers: dockerWizardAnswers{AuthMode: "oauth2", OAuth2IntrospectURL: "https://id.example/introspect", OAuth2ClientID: "iket", OAuth2ClientSecret: "secret"},
			wantPlugin: "oauth2", wantKey: "introspect_url", wantValue: "https://id.example/introspect",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := map[string]interface{}{
				"plugins": map[string]interface{}{"stale": map[string]interface{}{"enabled": true}},
				"security": map[string]interface{}{"custom": "preserved"},
			}
			applyGeneratedAuthConfig(cfg, tt.answers)

			plugins := cfg["plugins"].(map[string]interface{})
			if tt.wantPlugin == "" {
				if len(plugins) != 0 {
					t.Fatalf("expected stale plugins to be cleared, got %#v", plugins)
				}
			} else {
				plugin, ok := plugins[tt.wantPlugin].(map[string]interface{})
				if !ok {
					t.Fatalf("expected %q plugin map, got %#v", tt.wantPlugin, plugins[tt.wantPlugin])
				}
				if got := plugin[tt.wantKey]; got != tt.wantValue {
					t.Fatalf("plugin %q field %q = %#v, want %#v", tt.wantPlugin, tt.wantKey, got, tt.wantValue)
				}
			}

			security := cfg["security"].(map[string]interface{})
			if security["custom"] != "preserved" {
				t.Fatalf("expected unrelated security field to remain, got %#v", security)
			}
			if tt.wantSecurity {
				jwt := security["jwt"].(map[string]interface{})
				if jwt["enabled"] != true {
					t.Fatalf("expected security.jwt enabled, got %#v", jwt)
				}
				securityKey := "secret"
				if tt.answers.JWTAlgorithm == "RS256" {
					securityKey = "publicKeyFile"
				}
				if jwt[securityKey] != tt.wantValue {
					t.Fatalf("security.jwt %q = %#v, want %#v", securityKey, jwt[securityKey], tt.wantValue)
				}
			}
		})
	}
}
