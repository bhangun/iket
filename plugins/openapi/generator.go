package openapi

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/bhangun/iket/pkg/app"
	"github.com/bhangun/iket/pkg/config"
	"gopkg.in/yaml.v3"
)

type GeneratorOptions struct {
	Title       string
	Version     string
	Description string
	ServerURL   string
	EnabledOnly bool
}

type openAPIDocument struct {
	OpenAPI    string                                 `yaml:"openapi" json:"openapi"`
	Info       openAPIInfo                            `yaml:"info" json:"info"`
	Servers    []openAPIServer                        `yaml:"servers,omitempty" json:"servers,omitempty"`
	Tags       []openAPITag                           `yaml:"tags,omitempty" json:"tags,omitempty"`
	Paths      map[string]map[string]openAPIOperation `yaml:"paths" json:"paths"`
	Components openAPIComponents                      `yaml:"components,omitempty" json:"components,omitempty"`
}

type openAPIInfo struct {
	Title       string `yaml:"title" json:"title"`
	Version     string `yaml:"version" json:"version"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

type openAPIServer struct {
	URL string `yaml:"url" json:"url"`
}

type openAPITag struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

type openAPIComponents struct {
	SecuritySchemes map[string]openAPISecurityScheme `yaml:"securitySchemes,omitempty" json:"securitySchemes,omitempty"`
}

type openAPISecurityScheme struct {
	Type         string `yaml:"type" json:"type"`
	Scheme       string `yaml:"scheme,omitempty" json:"scheme,omitempty"`
	BearerFormat string `yaml:"bearerFormat,omitempty" json:"bearerFormat,omitempty"`
	In           string `yaml:"in,omitempty" json:"in,omitempty"`
	Name         string `yaml:"name,omitempty" json:"name,omitempty"`
	Description  string `yaml:"description,omitempty" json:"description,omitempty"`
}

type openAPIOperation struct {
	OperationID string                     `yaml:"operationId,omitempty" json:"operationId,omitempty"`
	Summary     string                     `yaml:"summary,omitempty" json:"summary,omitempty"`
	Description string                     `yaml:"description,omitempty" json:"description,omitempty"`
	Tags        []string                   `yaml:"tags,omitempty" json:"tags,omitempty"`
	Parameters  []openAPIParameter         `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	Security    []map[string][]string      `yaml:"security,omitempty" json:"security,omitempty"`
	Responses   map[string]openAPIResponse `yaml:"responses" json:"responses"`
	Extensions  map[string]interface{}     `yaml:",inline" json:"-"`
}

type openAPIParameter struct {
	Name        string                 `yaml:"name" json:"name"`
	In          string                 `yaml:"in" json:"in"`
	Required    bool                   `yaml:"required,omitempty" json:"required,omitempty"`
	Description string                 `yaml:"description,omitempty" json:"description,omitempty"`
	Schema      map[string]interface{} `yaml:"schema,omitempty" json:"schema,omitempty"`
}

type openAPIResponse struct {
	Description string `yaml:"description" json:"description"`
}

var (
	openAPIPathParamPattern = regexp.MustCompile(`\{([^}:]+)(:[^}]+)?\}`)
	openAPIUnsafePathChars  = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// GenerateOpenAPISpec builds an OpenAPI document from Iket service routes.
func GenerateOpenAPISpec(cfg *config.Config, options GeneratorOptions) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}

	doc := openAPIDocument{
		OpenAPI: "3.1.0",
		Info: openAPIInfo{
			Title:       defaultString(options.Title, "Iket Generated API"),
			Version:     defaultString(options.Version, app.Version),
			Description: defaultString(options.Description, "Generated from active Iket service routes."),
		},
		Servers: []openAPIServer{{URL: defaultString(options.ServerURL, "/")}},
		Paths:   make(map[string]map[string]openAPIOperation),
		Components: openAPIComponents{
			SecuritySchemes: make(map[string]openAPISecurityScheme),
		},
	}

	tagDescriptions := make(map[string]string)
	for _, serviceConfig := range cfg.Services {
		for _, service := range serviceConfig.Services {
			tagName := serviceTag(service)
			if strings.TrimSpace(service.Description) != "" {
				tagDescriptions[tagName] = strings.TrimSpace(service.Description)
			}

			for _, route := range service.Routes {
				if options.EnabledOnly && !route.IsEnabled() {
					continue
				}
				addRouteOperation(&doc, service, route, tagName)
			}
		}
	}

	for tagName, description := range tagDescriptions {
		doc.Tags = append(doc.Tags, openAPITag{Name: tagName, Description: description})
	}
	for _, tagName := range tagsFromPaths(doc.Paths) {
		if _, ok := tagDescriptions[tagName]; !ok {
			doc.Tags = append(doc.Tags, openAPITag{Name: tagName})
		}
	}
	sort.Slice(doc.Tags, func(i, j int) bool { return doc.Tags[i].Name < doc.Tags[j].Name })

	if len(doc.Components.SecuritySchemes) == 0 {
		doc.Components.SecuritySchemes = nil
	}

	return yaml.Marshal(doc)
}

func addRouteOperation(doc *openAPIDocument, service config.Service, route config.RouterConfig, tagName string) {
	pathValue := openAPIPathForRoute(service.EffectiveRoutePath(route))
	if pathValue == "" {
		return
	}
	if doc.Paths[pathValue] == nil {
		doc.Paths[pathValue] = make(map[string]openAPIOperation)
	}

	for _, method := range openAPIMethods(route) {
		operation := openAPIOperation{
			OperationID: operationID(method, service, route, pathValue),
			Summary:     operationSummary(method, service, route, pathValue),
			Description: operationDescription(service, route),
			Tags:        []string{tagName},
			Parameters:  pathParameters(pathValue),
			Responses: map[string]openAPIResponse{
				"200":     {Description: "Proxied upstream response."},
				"default": {Description: "Gateway or upstream error response."},
			},
			Extensions: map[string]interface{}{
				"x-iket-service": service.Name,
				"x-iket-enabled": route.IsEnabled(),
			},
		}

		if protocol := strings.TrimSpace(route.Protocol); protocol != "" {
			operation.Extensions["x-iket-protocol"] = protocol
		}
		if len(route.Backends) > 0 {
			operation.Extensions["x-iket-backends"] = route.Backends
		}
		if route.RequireAuth || route.RequireJwt || strings.TrimSpace(route.AuthPlugin) != "" || strings.TrimSpace(route.AuthStrategy) != "" {
			operation.Extensions["x-iket-require-auth"] = route.RequireAuth || route.RequireJwt
			if pluginName := strings.TrimSpace(route.AuthPlugin); pluginName != "" {
				operation.Extensions["x-iket-auth-plugin"] = pluginName
			}
			if strategy := strings.TrimSpace(route.AuthStrategy); strategy != "" {
				operation.Extensions["x-iket-auth-strategy"] = strategy
			}
			operation.Security = securityForRoute(doc, route)
		}
		if len(route.Roles) > 0 {
			operation.Extensions["x-iket-roles"] = route.Roles
		}
		if len(route.Scopes) > 0 {
			operation.Extensions["x-iket-scopes"] = route.Scopes
		}

		doc.Paths[pathValue][strings.ToLower(method)] = operation
	}
}

func openAPIPathForRoute(pathValue string) string {
	pathValue = strings.TrimSpace(pathValue)
	if pathValue == "" {
		return ""
	}
	if !strings.HasPrefix(pathValue, "/") {
		pathValue = "/" + pathValue
	}
	pathValue = openAPIPathParamPattern.ReplaceAllString(pathValue, `{$1}`)
	if strings.Contains(pathValue, "*") {
		pathValue = strings.ReplaceAll(pathValue, "*", "{wildcard}")
	}
	return pathValue
}

func openAPIMethods(route config.RouterConfig) []string {
	methods := route.EffectiveMethods()
	if len(methods) == 0 {
		methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	}

	seen := make(map[string]struct{}, len(methods))
	out := make([]string, 0, len(methods))
	for _, method := range methods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" || method == http.MethodOptions {
			continue
		}
		if _, ok := seen[method]; ok {
			continue
		}
		seen[method] = struct{}{}
		out = append(out, method)
	}
	sort.Strings(out)
	return out
}

func pathParameters(pathValue string) []openAPIParameter {
	matches := openAPIPathParamPattern.FindAllStringSubmatch(pathValue, -1)
	if len(matches) == 0 {
		return nil
	}
	params := make([]openAPIParameter, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		name := strings.TrimSpace(match[1])
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		params = append(params, openAPIParameter{
			Name:     name,
			In:       "path",
			Required: true,
			Schema:   map[string]interface{}{"type": "string"},
		})
	}
	return params
}

func securityForRoute(doc *openAPIDocument, route config.RouterConfig) []map[string][]string {
	pluginName := strings.ToLower(strings.TrimSpace(route.AuthPlugin))
	strategy := strings.ToLower(strings.TrimSpace(route.AuthStrategy))

	switch {
	case pluginName == "apikey" || strategy == "apikey":
		doc.Components.SecuritySchemes["apiKeyAuth"] = openAPISecurityScheme{
			Type:        "apiKey",
			In:          "header",
			Name:        "X-API-Key",
			Description: "API key header used by Iket API key routes.",
		}
		return []map[string][]string{{"apiKeyAuth": []string{}}}
	case pluginName == "jwt" || strategy == "jwt" || route.RequireJwt:
		doc.Components.SecuritySchemes["bearerAuth"] = openAPISecurityScheme{
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "JWT",
		}
		return []map[string][]string{{"bearerAuth": []string{}}}
	case pluginName == "oauth2" || strategy == "oauth2" || strategy == "oauth2_introspection":
		doc.Components.SecuritySchemes["bearerAuth"] = openAPISecurityScheme{
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "OAuth2 access token",
		}
		return []map[string][]string{{"bearerAuth": []string{}}}
	default:
		doc.Components.SecuritySchemes["basicAuth"] = openAPISecurityScheme{
			Type:   "http",
			Scheme: "basic",
		}
		return []map[string][]string{{"basicAuth": []string{}}}
	}
}

func serviceTag(service config.Service) string {
	if strings.TrimSpace(service.Group) != "" {
		return strings.TrimSpace(service.Group)
	}
	if strings.TrimSpace(service.Name) != "" {
		return strings.TrimSpace(service.Name)
	}
	return "Gateway Routes"
}

func tagsFromPaths(paths map[string]map[string]openAPIOperation) []string {
	seen := map[string]struct{}{}
	for _, operations := range paths {
		for _, operation := range operations {
			for _, tag := range operation.Tags {
				if strings.TrimSpace(tag) != "" {
					seen[tag] = struct{}{}
				}
			}
		}
	}
	tags := make([]string, 0, len(seen))
	for tag := range seen {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

func operationID(method string, service config.Service, route config.RouterConfig, pathValue string) string {
	base := strings.TrimSpace(route.Name)
	if base == "" {
		base = strings.TrimSpace(service.Name) + " " + pathValue
	} else {
		base = trimLeadingMethod(base, method)
	}
	return lowerFirst(strings.ToLower(method) + titleIdentifier(base))
}

func trimLeadingMethod(value, method string) string {
	parts := strings.Fields(value)
	if len(parts) < 2 || !strings.EqualFold(parts[0], method) {
		return value
	}
	return strings.Join(parts[1:], " ")
}

func operationSummary(method string, service config.Service, route config.RouterConfig, pathValue string) string {
	if strings.TrimSpace(route.Description) != "" {
		return strings.TrimSpace(route.Description)
	}
	serviceName := strings.TrimSpace(service.Name)
	if serviceName == "" {
		serviceName = "route"
	}
	return fmt.Sprintf("%s %s via %s", strings.ToUpper(method), pathValue, serviceName)
}

func operationDescription(service config.Service, route config.RouterConfig) string {
	parts := make([]string, 0, 2)
	if strings.TrimSpace(service.Description) != "" {
		parts = append(parts, strings.TrimSpace(service.Description))
	}
	if strings.TrimSpace(route.Description) != "" {
		parts = append(parts, strings.TrimSpace(route.Description))
	}
	return strings.Join(parts, "\n\n")
}

func titleIdentifier(value string) string {
	value = openAPIUnsafePathChars.ReplaceAllString(value, " ")
	parts := strings.Fields(value)
	if len(parts) == 0 {
		return "Route"
	}
	for i, part := range parts {
		runes := []rune(strings.ToLower(part))
		if len(runes) == 0 {
			continue
		}
		runes[0] = unicode.ToUpper(runes[0])
		parts[i] = string(runes)
	}
	return strings.Join(parts, "")
}

func lowerFirst(value string) string {
	if value == "" {
		return value
	}
	runes := []rune(value)
	runes[0] = unicode.ToLower(runes[0])
	return string(runes)
}

func defaultString(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}
