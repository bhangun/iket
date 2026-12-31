package main

import (
	"strings"

	"gopkg.in/yaml.v3"
)

func buildGeneratedServiceYAML(answers dockerWizardAnswers) (string, error) {
	services := buildGeneratedServices(answers)

	payload := map[string]interface{}{
		"version":  1,
		"services": services,
	}

	bytes, err := yaml.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func buildGeneratedServices(answers dockerWizardAnswers) []map[string]interface{} {
	serviceAnswers := answers.Services
	if len(serviceAnswers) == 0 {
		serviceAnswers = []generatedServiceAnswers{defaultGeneratedService(answers)}
	}

	services := make([]map[string]interface{}, 0, len(serviceAnswers))
	for _, svc := range serviceAnswers {
		routeAnswers := svc.Routes
		if len(routeAnswers) == 0 {
			routeAnswers = []generatedRouteAnswers{defaultGeneratedRoute(answers, svc.AuthMode)}
		}

		routes := make([]map[string]interface{}, 0, len(routeAnswers))
		for _, routeAnswer := range routeAnswers {
			route := map[string]interface{}{
				"path":    normalizePath(routeAnswer.Path, true),
				"methods": routeAnswer.Methods,
			}
			if protocol := strings.TrimSpace(strings.ToLower(routeAnswer.Protocol)); protocol != "" && protocol != "http" {
				route["protocol"] = protocol
			}
			if timeout := strings.TrimSpace(routeAnswer.Timeout); timeout != "" {
				route["timeout"] = timeout
			}
			if routeAnswer.StripPath {
				route["stripPath"] = true
			}

			if routeAnswer.RequireAuth {
				route["requireAuth"] = true
				if strings.TrimSpace(routeAnswer.AuthPlugin) != "" {
					route["auth_plugin"] = routeAnswer.AuthPlugin
				}
				if len(routeAnswer.Scopes) > 0 {
					route["scopes"] = routeAnswer.Scopes
				}
			} else {
				route["requireAuth"] = false
			}

			if routeAnswer.EnableCORS {
				allowedHeaders := []string{"Content-Type", "Authorization"}
				if answers.AuthMode == "apikey" && strings.TrimSpace(answers.APIKeyHeaderName) != "" {
					allowedHeaders = append(allowedHeaders, answers.APIKeyHeaderName)
				}
				route["cors"] = map[string]interface{}{
					"allowedOrigins": routeAnswer.CORSOrigins,
					"allowedMethods": routeAnswer.Methods,
					"allowedHeaders": allowedHeaders,
					"maxAge":         600,
				}
			}

			if routeAnswer.EnableRateLimit {
				route["rateLimitPolicy"] = map[string]interface{}{
					"requestsPerSecond": routeAnswer.RateLimitRPS,
					"burst":             routeAnswer.RateLimitBurst,
				}
			}
			if routeAnswer.EnableConcurrencyLimit {
				route["concurrencyLimitPolicy"] = map[string]interface{}{
					"maxInFlight":   routeAnswer.ConcurrencyMaxInFlight,
					"queueTimeout":  routeAnswer.ConcurrencyQueueTimeout,
					"maxQueueDepth": routeAnswer.ConcurrencyMaxQueueDepth,
				}
			}

			routes = append(routes, route)
		}

		service := map[string]interface{}{
			"name":      svc.Name,
			"host":      svc.Host,
			"base_path": normalizePath(svc.BasePath, true),
			"routes":    routes,
		}

		if strings.TrimSpace(svc.Group) != "" {
			service["group"] = svc.Group
		}
		if len(svc.Scopes) > 0 {
			service["scopes"] = svc.Scopes
		}

		services = append(services, service)
	}

	return services
}

func defaultGeneratedService(answers dockerWizardAnswers) generatedServiceAnswers {
	service := generatedServiceAnswers{
		Name:     answers.ServiceName,
		Host:     answers.ServiceHost,
		BasePath: answers.ServiceBasePath,
		AuthMode: answers.AuthMode,
	}
	if authModeUsesServiceIdentity(answers.AuthMode) {
		service.Group = answers.APIKeyClientGroup
		service.Scopes = append([]string(nil), answers.APIKeyScopes...)
	}
	return service
}

func defaultGeneratedRoute(answers dockerWizardAnswers, authMode string) generatedRouteAnswers {
	route := generatedRouteAnswers{
		Path:                     answers.RoutePath,
		Methods:                  append([]string(nil), answers.RouteMethods...),
		Protocol:                 "http",
		RequireAuth:              authModeRequiresRouteAuth(authMode),
		Timeout:                  "15s",
		StripPath:                false,
		EnableCORS:               answers.EnableCORS,
		CORSOrigins:              append([]string(nil), answers.CORSOrigins...),
		EnableRateLimit:          answers.EnableRateLimit,
		RateLimitRPS:             answers.RateLimitRPS,
		RateLimitBurst:           answers.RateLimitBurst,
		EnableConcurrencyLimit:   false,
		ConcurrencyMaxInFlight:   10,
		ConcurrencyQueueTimeout:  "250ms",
		ConcurrencyMaxQueueDepth: 20,
	}
	switch authMode {
	case "apikey":
		route.AuthPlugin = "apikey"
		route.Scopes = append([]string(nil), answers.APIKeyScopes...)
	case "jwt":
		route.AuthPlugin = "jwt"
		route.Scopes = append([]string(nil), answers.APIKeyScopes...)
	case "oauth2":
		route.AuthPlugin = "oauth2"
		route.Scopes = append([]string(nil), answers.APIKeyScopes...)
	}
	return route
}

func authModeRequiresRouteAuth(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "apikey", "jwt", "oauth2":
		return true
	default:
		return false
	}
}

func authModeUsesServiceIdentity(mode string) bool {
	return authModeRequiresRouteAuth(mode)
}

func normalizePath(value string, allowRoot bool) string {
	value = strings.TrimSpace(value)
	if value == "" {
		if allowRoot {
			return "/"
		}
		return ""
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	if value != "/" {
		value = strings.TrimRight(value, "/")
	}
	return value
}
