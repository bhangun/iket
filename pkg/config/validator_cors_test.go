package config

import (
	"strings"
	"testing"
)

func TestSecurityCORSValidation(t *testing.T) {
	tests := []struct {
		name string
		security SecurityConfig
		wantErr string
	}{
		{
			name: "accepts explicit management and enrollment origins",
			security: SecurityConfig{
				ManagementCORS: &CORSConfig{AllowedOrigins: []string{"https://console.example.com"}, AllowedMethods: []string{"GET", "POST"}, AllowedHeaders: []string{"Authorization", "Content-Type"}, MaxAge: 600},
				EnrollmentCORS: &CORSConfig{AllowedOrigins: []string{"https://enroll.example.com"}, AllowedMethods: []string{"POST"}, AllowedHeaders: []string{"Content-Type"}},
			},
		},
		{name: "rejects wildcard management origin", security: SecurityConfig{ManagementCORS: &CORSConfig{AllowedOrigins: []string{"*"}}}, wantErr: "allowedOrigins"},
		{name: "rejects wildcard subdomain origin", security: SecurityConfig{ManagementCORS: &CORSConfig{AllowedOrigins: []string{"https://*.example.com"}}}, wantErr: "allowedOrigins"},
		{name: "rejects path in origin", security: SecurityConfig{ManagementCORS: &CORSConfig{AllowedOrigins: []string{"https://console.example.com/app"}}}, wantErr: "allowedOrigins"},
		{name: "rejects enrollment GET", security: SecurityConfig{EnrollmentCORS: &CORSConfig{AllowedOrigins: []string{"https://enroll.example.com"}, AllowedMethods: []string{"GET"}}}, wantErr: "allowedMethods"},
		{name: "rejects wildcard headers", security: SecurityConfig{ManagementCORS: &CORSConfig{AllowedOrigins: []string{"https://console.example.com"}, AllowedHeaders: []string{"*"}}}, wantErr: "headers"},
		{name: "rejects excessive max age", security: SecurityConfig{ManagementCORS: &CORSConfig{AllowedOrigins: []string{"https://console.example.com"}, MaxAge: 86401}}, wantErr: "maxAge"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSecurityCORS(tt.security)
			if tt.wantErr == "" {
				if err != nil { t.Fatalf("expected valid CORS config, got %v", err) }
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}
