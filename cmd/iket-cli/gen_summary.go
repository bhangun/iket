package main

import (
	"fmt"
	"strings"
)

func printAdvancedDockerSummary(answers dockerWizardAnswers) {
	fmt.Println()
	fmt.Println("Generation summary")
	fmt.Println("------------------")
	fmt.Print(formatAdvancedDockerSummary(answers))
	fmt.Println()
}

func formatAdvancedDockerSummary(answers dockerWizardAnswers) string {
	var builder strings.Builder

	fmt.Fprintf(&builder, "Output\n")
	fmt.Fprintf(&builder, "  mode: %s\n", normalizeOutputMode(answers.OutputMode))
	fmt.Fprintf(&builder, "  directory: %s\n", strings.TrimSpace(answers.OutputDir))
	fmt.Fprintf(&builder, "  overwrite: %t\n", answers.Overwrite)

	fmt.Fprintf(&builder, "Deployment\n")
	fmt.Fprintf(&builder, "  name: %s\n", normalizeDeploymentName(answers.DeploymentName))
	fmt.Fprintf(&builder, "  image: %s\n", strings.TrimSpace(answers.ImageName))
	fmt.Fprintf(&builder, "  timezone: %s\n", strings.TrimSpace(answers.Timezone))
	fmt.Fprintf(&builder, "  ports: http=%s https=%s enrollment=%s\n", strings.TrimSpace(answers.HTTPPort), strings.TrimSpace(answers.HTTPSPort), strings.TrimSpace(answers.EnrollmentPort))
	fmt.Fprintf(&builder, "  port requirements: http/https/enrollment ports must be numeric and unique\n")
	fmt.Fprintf(&builder, "  env file: %t\n", answers.WithEnv)
	fmt.Fprintf(&builder, "  systemd: %t\n", answers.WithSystemd)
	if answers.WithSystemd {
		fmt.Fprintf(&builder, "  systemd file: %s\n", normalizeSystemdName(answers.SystemdName, "docker"))
	}

	fmt.Fprintf(&builder, "Security\n")
	fmt.Fprintf(&builder, "  auth mode: %s\n", strings.TrimSpace(answers.AuthMode))
	fmt.Fprintf(&builder, "  global basic auth: %t\n", answers.EnableBasicAuth)
	fmt.Fprintf(&builder, "  governance: %s\n", strings.TrimSpace(answers.GovernancePreset))
	fmt.Fprintf(&builder, "  tls names: %s\n", strings.Join(answers.ServerNames, ", "))
	fmt.Fprintf(&builder, "  tls ips: %s\n", strings.Join(answers.ServerIPs, ", "))
	fmt.Fprintf(&builder, "  requirements: %s\n", dockerAuthRequirementSummary(strings.TrimSpace(answers.AuthMode)))

	switch strings.TrimSpace(answers.AuthMode) {
	case "apikey":
		fmt.Fprintf(&builder, "  api key header: %s\n", strings.TrimSpace(answers.APIKeyHeaderName))
		fmt.Fprintf(&builder, "  bootstrap client: %s (%s)\n", strings.TrimSpace(answers.APIKeyClientID), strings.TrimSpace(answers.APIKeyClientGroup))
		if len(answers.APIKeyScopes) > 0 {
			fmt.Fprintf(&builder, "  scopes: %s\n", strings.Join(answers.APIKeyScopes, ", "))
		}
	case "jwt":
		fmt.Fprintf(&builder, "  jwt algorithm: %s\n", strings.TrimSpace(answers.JWTAlgorithm))
		if strings.EqualFold(strings.TrimSpace(answers.JWTAlgorithm), "HS256") {
			fmt.Fprintf(&builder, "  jwt secret: configured\n")
		} else {
			fmt.Fprintf(&builder, "  jwt public key file: %s\n", strings.TrimSpace(answers.JWTPublicKeyFile))
		}
		if len(answers.APIKeyScopes) > 0 {
			fmt.Fprintf(&builder, "  scopes: %s\n", strings.Join(answers.APIKeyScopes, ", "))
		}
	case "oauth2":
		fmt.Fprintf(&builder, "  oauth2 introspection: %s\n", strings.TrimSpace(answers.OAuth2IntrospectURL))
		fmt.Fprintf(&builder, "  oauth2 client id: %s\n", strings.TrimSpace(answers.OAuth2ClientID))
		if len(answers.APIKeyScopes) > 0 {
			fmt.Fprintf(&builder, "  scopes: %s\n", strings.Join(answers.APIKeyScopes, ", "))
		}
	}

	services := answers.Services
	if len(services) == 0 {
		services = []generatedServiceAnswers{defaultGeneratedService(answers)}
	}
	fmt.Fprintf(&builder, "Services (%d)\n", len(services))
	fmt.Fprintf(&builder, "  requirements: each service needs a name and host; each route needs methods; protected routes need auth_plugin\n")
	for idx, service := range services {
		fmt.Fprintf(&builder, "  %d. %s -> %s%s\n", idx+1, strings.TrimSpace(service.Name), strings.TrimSpace(service.Host), normalizePath(service.BasePath, true))
		if strings.TrimSpace(service.Group) != "" {
			fmt.Fprintf(&builder, "     group: %s\n", strings.TrimSpace(service.Group))
		}
		if len(service.Scopes) > 0 {
			fmt.Fprintf(&builder, "     scopes: %s\n", strings.Join(service.Scopes, ", "))
		}

		routes := service.Routes
		if len(routes) == 0 {
			routes = []generatedRouteAnswers{defaultGeneratedRoute(answers, service.AuthMode)}
		}
		for routeIdx, route := range routes {
			fmt.Fprintf(&builder, "     route %d: %s %s", routeIdx+1, strings.Join(route.Methods, ","), normalizePath(route.Path, true))
			if protocol := strings.TrimSpace(route.Protocol); protocol != "" && protocol != "http" {
				fmt.Fprintf(&builder, " [%s]", protocol)
			}
			if route.RequireAuth && strings.TrimSpace(route.AuthPlugin) != "" {
				fmt.Fprintf(&builder, " auth=%s", strings.TrimSpace(route.AuthPlugin))
			}
			if route.EnableRateLimit {
				fmt.Fprintf(&builder, " ratelimit=%.0frps/%d", route.RateLimitRPS, route.RateLimitBurst)
			}
			if route.EnableConcurrencyLimit {
				fmt.Fprintf(&builder, " concurrency=%d", route.ConcurrencyMaxInFlight)
			}
			if route.EnableCORS {
				fmt.Fprintf(&builder, " cors")
			}
			fmt.Fprintf(&builder, "\n")
		}
	}

	warnings := collectDockerWizardWarnings(answers)
	if len(warnings) > 0 {
		fmt.Fprintf(&builder, "Warnings (%d)\n", len(warnings))
		grouped := groupDockerWizardWarnings(warnings)
		for _, category := range supportedDockerWarningCategories {
			items := grouped[category]
			if len(items) == 0 {
				continue
			}
			fmt.Fprintf(&builder, "  %s (%d)\n", category, len(items))
			for _, warning := range items {
				fmt.Fprintf(&builder, "    - %s\n", warning.Message)
			}
		}
	}

	return builder.String()
}

func dockerAuthRequirementSummary(authMode string) string {
	switch strings.ToLower(strings.TrimSpace(authMode)) {
	case "public":
		return "no extra auth fields required"
	case "apikey":
		return "requires api-key-header-name, api-key-client-id, and api-key-client-key"
	case "jwt":
		return "requires jwt-algorithm plus jwt-secret for HS256 or jwt-public-key-file for RS256"
	case "oauth2":
		return "requires oauth2-introspect-url, oauth2-client-id, and oauth2-client-secret"
	default:
		return "unsupported auth mode"
	}
}

