package openapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/app"
	"github.com/bhangun/iket/pkg/config"
	"gopkg.in/yaml.v3"
)

func TestGenerateOpenAPISpecIncludesEnabledRoutes(t *testing.T) {
	disabled := false
	cfg := &config.Config{
		Services: []config.ServiceConfig{{
			Services: []config.Service{{
				Name:        "Orders API",
				Description: "Order service routes.",
				BasePath:    "/api",
				Group:       "commerce",
				Routes: []config.RouterConfig{
					{
						Name:        "Get order",
						Path:        "/orders/{id:[0-9]+}",
						Methods:     []string{"GET"},
						RequireAuth: true,
						AuthPlugin:  "apikey",
						Backends: []config.Backend{{
							URLPattern: "/orders/{id}",
						}},
					},
					{
						Path:    "/disabled",
						Method:  "GET",
						Enabled: &disabled,
					},
				},
			}},
		}},
	}

	data, err := GenerateOpenAPISpec(cfg, GeneratorOptions{
		Title:       "Generated",
		Version:     "test",
		ServerURL:   "https://api.example.com",
		EnabledOnly: true,
	})
	if err != nil {
		t.Fatalf("GenerateOpenAPISpec returned error: %v", err)
	}

	doc := decodeYAMLDocument(t, data)
	if got := doc["openapi"]; got != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %#v", got)
	}

	paths := doc["paths"].(map[string]interface{})
	if _, ok := paths["/api/disabled"]; ok {
		t.Fatalf("disabled route should not be included when EnabledOnly is true")
	}

	ordersPath, ok := paths["/api/orders/{id}"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected normalized parameterized route, got paths %#v", paths)
	}
	getOperation := ordersPath["get"].(map[string]interface{})
	if got := getOperation["operationId"]; got != "getOrder" {
		t.Fatalf("expected route-name-based operationId, got %#v", got)
	}
	if got := getOperation["x-iket-auth-plugin"]; got != "apikey" {
		t.Fatalf("expected auth plugin extension, got %#v", got)
	}

	params := getOperation["parameters"].([]interface{})
	if got := params[0].(map[string]interface{})["name"]; got != "id" {
		t.Fatalf("expected path parameter id, got %#v", got)
	}

	components := doc["components"].(map[string]interface{})
	securitySchemes := components["securitySchemes"].(map[string]interface{})
	if _, ok := securitySchemes["apiKeyAuth"]; !ok {
		t.Fatalf("expected apiKeyAuth security scheme, got %#v", securitySchemes)
	}
}

func TestGenerateOpenAPISpecCanIncludeDisabledRoutes(t *testing.T) {
	disabled := false
	cfg := &config.Config{
		Services: []config.ServiceConfig{{
			Services: []config.Service{{
				Name: "Orders",
				Routes: []config.RouterConfig{{
					Path:    "/disabled",
					Method:  "GET",
					Enabled: &disabled,
				}},
			}},
		}},
	}

	data, err := GenerateOpenAPISpec(cfg, GeneratorOptions{EnabledOnly: false})
	if err != nil {
		t.Fatalf("GenerateOpenAPISpec returned error: %v", err)
	}

	doc := decodeYAMLDocument(t, data)
	paths := doc["paths"].(map[string]interface{})
	if _, ok := paths["/disabled"]; !ok {
		t.Fatalf("expected disabled route when EnabledOnly is false, got %#v", paths)
	}
}

func TestGenerateOpenAPISpecDefaultsVersionToAppVersion(t *testing.T) {
	cfg := &config.Config{
		Services: []config.ServiceConfig{{
			Services: []config.Service{{
				Name: "Orders",
				Routes: []config.RouterConfig{{
					Path:   "/orders",
					Method: "GET",
				}},
			}},
		}},
	}

	data, err := GenerateOpenAPISpec(cfg, GeneratorOptions{})
	if err != nil {
		t.Fatalf("GenerateOpenAPISpec returned error: %v", err)
	}

	doc := decodeYAMLDocument(t, data)
	info := doc["info"].(map[string]interface{})
	if got := info["version"]; got != app.Version {
		t.Fatalf("expected info.version to default to app version %q, got %#v", app.Version, got)
	}
}

func TestOpenAPIPluginGeneratedModeServesJSON(t *testing.T) {
	cfg := &config.Config{
		Services: []config.ServiceConfig{{
			Services: []config.Service{{
				Name: "Orders",
				Routes: []config.RouterConfig{{
					Path:   "/orders",
					Method: "GET",
				}},
			}},
		}},
	}

	plugin := NewOpenAPIPlugin()
	plugin.SetGatewayConfig(cfg)
	if err := plugin.Initialize(map[string]interface{}{
		"mode":   "generated",
		"format": "json",
		"path":   "/openapi",
	}); err != nil {
		t.Fatalf("Initialize returned error: %v", err)
	}
	if err := plugin.Health(); err != nil {
		t.Fatalf("Health returned error: %v", err)
	}

	handler := plugin.Middleware(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/openapi", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "application/json") {
		t.Fatalf("expected JSON content type, got %q", got)
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	if got := doc["openapi"]; got != "3.1.0" {
		t.Fatalf("expected generated OpenAPI document, got %#v", got)
	}
}

func decodeYAMLDocument(t *testing.T, data []byte) map[string]interface{} {
	t.Helper()
	var doc map[string]interface{}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("failed to unmarshal generated YAML: %v\n%s", err, string(data))
	}
	return doc
}
