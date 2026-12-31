package main

import (
	"strings"
	"testing"
)

func TestValidateDockerWizardAnswersRejectsInvalidServiceAndRouteConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*dockerWizardAnswers)
		wantErr string
	}{
		{
			name: "service name required",
			mutate: func(a *dockerWizardAnswers) {
				a.Services = []generatedServiceAnswers{{Host: "http://orders:8080"}}
			},
			wantErr: "each service requires a name and host",
		},
		{
			name: "service host required",
			mutate: func(a *dockerWizardAnswers) {
				a.Services = []generatedServiceAnswers{{Name: "Orders"}}
			},
			wantErr: "each service requires a name and host",
		},
		{
			name: "route method required",
			mutate: func(a *dockerWizardAnswers) {
				a.Services = []generatedServiceAnswers{{
					Name: "Orders", Host: "http://orders:8080",
					Routes: []generatedRouteAnswers{{Path: "/list"}},
				}}
			},
			wantErr: "each route requires at least one method",
		},
		{
			name: "protected route auth plugin required",
			mutate: func(a *dockerWizardAnswers) {
				a.Services = []generatedServiceAnswers{{
					Name: "Orders", Host: "http://orders:8080",
					Routes: []generatedRouteAnswers{{
						Path: "/list", Methods: []string{"GET"}, RequireAuth: true,
					}},
				}}
			},
			wantErr: "protected routes require an auth plugin",
		},
		{
			name: "unsupported auth mode rejected",
			mutate: func(a *dockerWizardAnswers) {
				a.AuthMode = "custom"
			},
			wantErr: "unsupported auth mode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			answers := newDefaultDockerWizardAnswers()
			tt.mutate(&answers)
			err := validateDockerWizardAnswers(answers)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestValidateDockerWizardAnswersAcceptsDefaultConfiguration(t *testing.T) {
	if err := validateDockerWizardAnswers(newDefaultDockerWizardAnswers()); err != nil {
		t.Fatalf("expected default generator answers to be valid, got %v", err)
	}
}
