package main

import (
	"strings"
	"testing"
)

func TestFormatAdvancedDockerSummaryDoesNotExposeCredentialValues(t *testing.T) {
	tests := []struct {
		name string
		answers dockerWizardAnswers
		secrets []string
	}{
		{
			name: "api key",
			answers: dockerWizardAnswers{
				AuthMode: "apikey", APIKeyClientKey: "api-key-super-secret",
				APIKeyClientID: "bootstrap-client", APIKeyHeaderName: "X-API-Key",
			},
			secrets: []string{"api-key-super-secret"},
		},
		{
			name: "jwt",
			answers: dockerWizardAnswers{
				AuthMode: "jwt", JWTAlgorithm: "HS256", JWTSecret: "jwt-super-secret",
			},
			secrets: []string{"jwt-super-secret"},
		},
		{
			name: "oauth2",
			answers: dockerWizardAnswers{
				AuthMode: "oauth2", OAuth2IntrospectURL: "https://auth.example.com/introspect",
				OAuth2ClientID: "iket-client", OAuth2ClientSecret: "oauth-super-secret",
			},
			secrets: []string{"oauth-super-secret"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			answers := newDefaultDockerWizardAnswers()
			answers.AuthMode = tt.answers.AuthMode
			answers.APIKeyClientKey = tt.answers.APIKeyClientKey
			answers.APIKeyClientID = tt.answers.APIKeyClientID
			answers.APIKeyHeaderName = tt.answers.APIKeyHeaderName
			answers.JWTAlgorithm = tt.answers.JWTAlgorithm
			answers.JWTSecret = tt.answers.JWTSecret
			answers.OAuth2IntrospectURL = tt.answers.OAuth2IntrospectURL
			answers.OAuth2ClientID = tt.answers.OAuth2ClientID
			answers.OAuth2ClientSecret = tt.answers.OAuth2ClientSecret

			summary := formatAdvancedDockerSummary(answers)
			for _, secret := range tt.secrets {
				if strings.Contains(summary, secret) {
					t.Fatalf("summary must not expose credential value %q", secret)
				}
			}
		})
	}
}
