package main

import (
	"fmt"
	"strconv"
	"strings"
)

func validateDockerWizardAnswers(answers dockerWizardAnswers) error {
	if answers.EnableBasicAuth {
		if _, err := resolveScaffoldAdminPassword(answers.AdminPassword, true); err != nil {
			return fmt.Errorf("generator validation: %w", err)
		}
	}
	if strings.TrimSpace(answers.ImageName) == "" {
		return fmt.Errorf("generator validation: image name is required")
	}
	ports := []string{
		strings.TrimSpace(answers.HTTPPort),
		strings.TrimSpace(answers.HTTPSPort),
		strings.TrimSpace(answers.EnrollmentPort),
	}
	seenPorts := map[string]struct{}{}
	for _, port := range ports {
		if port == "" {
			return fmt.Errorf("generator validation: http, https, and enrollment ports are required")
		}
		if _, err := strconv.Atoi(port); err != nil {
			return fmt.Errorf("generator validation: port %q must be numeric", port)
		}
		if _, exists := seenPorts[port]; exists {
			return fmt.Errorf("generator validation: ports must be unique; %s is duplicated", port)
		}
		seenPorts[port] = struct{}{}
	}

	switch strings.ToLower(strings.TrimSpace(answers.AuthMode)) {
	case "public":
	case "apikey":
		if strings.TrimSpace(answers.APIKeyHeaderName) == "" {
			return fmt.Errorf("generator validation: api key auth requires api-key-header-name")
		}
		if strings.TrimSpace(answers.APIKeyClientID) == "" || strings.TrimSpace(answers.APIKeyClientKey) == "" {
			return fmt.Errorf("generator validation: api key auth requires api-key-client-id and api-key-client-key")
		}
	case "jwt":
		algorithm := strings.ToUpper(strings.TrimSpace(answers.JWTAlgorithm))
		if algorithm != "HS256" && algorithm != "RS256" {
			return fmt.Errorf("generator validation: jwt auth requires jwt-algorithm to be HS256 or RS256")
		}
		if algorithm == "HS256" && strings.TrimSpace(answers.JWTSecret) == "" {
			return fmt.Errorf("generator validation: jwt HS256 auth requires jwt-secret")
		}
		if algorithm == "RS256" && strings.TrimSpace(answers.JWTPublicKeyFile) == "" {
			return fmt.Errorf("generator validation: jwt RS256 auth requires jwt-public-key-file")
		}
	case "oauth2":
		if strings.TrimSpace(answers.OAuth2IntrospectURL) == "" || strings.TrimSpace(answers.OAuth2ClientID) == "" || strings.TrimSpace(answers.OAuth2ClientSecret) == "" {
			return fmt.Errorf("generator validation: oauth2 auth requires oauth2-introspect-url, oauth2-client-id, and oauth2-client-secret")
		}
	default:
		return fmt.Errorf("generator validation: unsupported auth mode %q", answers.AuthMode)
	}

	services := answers.Services
	if len(services) == 0 {
		services = []generatedServiceAnswers{defaultGeneratedService(answers)}
	}
	for _, service := range services {
		if strings.TrimSpace(service.Name) == "" || strings.TrimSpace(service.Host) == "" {
			return fmt.Errorf("generator validation: each service requires a name and host")
		}
		routes := service.Routes
		if len(routes) == 0 {
			routes = []generatedRouteAnswers{defaultGeneratedRoute(answers, service.AuthMode)}
		}
		for _, route := range routes {
			if len(route.Methods) == 0 {
				return fmt.Errorf("generator validation: each route requires at least one method")
			}
			if route.RequireAuth && strings.TrimSpace(route.AuthPlugin) == "" {
				return fmt.Errorf("generator validation: protected routes require an auth plugin")
			}
		}
	}

	return nil
}

