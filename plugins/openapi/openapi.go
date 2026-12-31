package openapi

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/app"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
	"gopkg.in/yaml.v3"
)

//go:embed swaggerui/*
var swaggerUIFS embed.FS

// OpenAPIPlugin implements OpenAPI documentation and Swagger UI
type OpenAPIPlugin struct {
	name            string
	priority        int
	timeout         time.Duration
	failure         engine.FailureMode
	specPath        string
	specData        []byte
	enabled         bool
	servePath       string
	format          string // "yaml" or "json"
	swaggerUI       bool
	mode            string // "static" or "generated"
	gatewayConfig   *config.Config
	logger          *logging.Logger
	lastHealthCheck time.Time
	isHealthy       bool
	loadTime        time.Time
}

// NewOpenAPIPlugin creates a new OpenAPI Documentation plugin
func NewOpenAPIPlugin(logger *logging.Logger) *OpenAPIPlugin {
	return &OpenAPIPlugin{
		name:     "openapi",
		priority: 0, // Documentation, runs at the end or in Rewrite phase
		timeout:  1 * time.Second,
		failure:  engine.FailureModeFailOpen,
		logger:   logger,
	}
}

func (p *OpenAPIPlugin) Name() string { return p.name }

func (p *OpenAPIPlugin) Phase() engine.Phase {
	return engine.PhaseRewrite // Catch doc requests early
}

func (p *OpenAPIPlugin) Priority() int {
	return p.priority
}

func (p *OpenAPIPlugin) Timeout() time.Duration {
	return p.timeout
}

// Health implements HealthChecker interface
func (p *OpenAPIPlugin) Health() error {
	p.lastHealthCheck = time.Now()

	if !p.enabled {
		return nil // Disabled plugins are considered healthy
	}

	if p.mode == "generated" {
		if p.gatewayConfig == nil {
			p.isHealthy = false
			return fmt.Errorf("openapi generated mode not ready: missing active gateway config")
		}
		if len(p.specData) == 0 {
			p.isHealthy = false
			return fmt.Errorf("openapi generated spec data is empty")
		}
		p.isHealthy = true
		return nil
	}

	if p.specPath == "" {
		p.isHealthy = false
		return fmt.Errorf("openapi plugin not properly configured: missing spec_path")
	}

	// Check if spec file still exists and is readable
	if _, err := os.Stat(p.specPath); err != nil {
		p.isHealthy = false
		return fmt.Errorf("openapi spec file not accessible: %w", err)
	}

	// Check if spec data is valid
	if len(p.specData) == 0 {
		p.isHealthy = false
		return fmt.Errorf("openapi spec data is empty")
	}

	p.isHealthy = true
	return nil
}

func (p *OpenAPIPlugin) OnFailure() engine.FailureMode {
	return p.failure
}

// SetGatewayConfig allows the gateway runtime to provide the active config for
// generated mode without changing the shared engine.PhasePlugin interface.
func (p *OpenAPIPlugin) SetGatewayConfig(cfg *config.Config) {
	p.gatewayConfig = cfg
}

// Config options:
//
//	spec_path: string (required)
//	enabled: bool (optional, default true)
//	path: string (optional, default "/openapi")
//	format: string ("yaml" or "json", default "yaml")
//	swagger_ui: bool (optional, default false)
//	mode: string ("static" or "generated", default "static")
//	enabled_only: bool (generated mode only, default true)
//	title: string (generated mode only)
//	version: string (generated mode only)
//	description: string (generated mode only)
//	server_url: string (generated mode only)
func (p *OpenAPIPlugin) Initialize(config map[string]interface{}) error {
	enabled := true
	if v, ok := config["enabled"].(bool); ok {
		enabled = v
	}
	p.enabled = enabled
	if !enabled {
		return nil
	}
	p.servePath = "/openapi"
	if v, ok := config["path"].(string); ok && v != "" {
		p.servePath = v
	}
	p.format = "yaml"
	if v, ok := config["format"].(string); ok && (v == "yaml" || v == "json") {
		p.format = v
	}
	p.swaggerUI = false
	if v, ok := config["swagger_ui"].(bool); ok {
		p.swaggerUI = v
	}
	p.mode = "static"
	if v, ok := config["mode"].(string); ok && strings.TrimSpace(v) != "" {
		p.mode = strings.ToLower(strings.TrimSpace(v))
	}

	if p.mode == "generated" {
		if p.gatewayConfig == nil {
			p.isHealthy = false
			return fmt.Errorf("openapi generated mode requires active gateway config")
		}
		enabledOnly := true
		if v, ok := config["enabled_only"].(bool); ok {
			enabledOnly = v
		}
		specData, err := GenerateOpenAPISpec(p.gatewayConfig, GeneratorOptions{
			Title:       stringConfig(config, "title", "Iket Generated API"),
			Version:     stringConfig(config, "version", app.Version),
			Description: stringConfig(config, "description", "Generated from active Iket service routes."),
			ServerURL:   stringConfig(config, "server_url", "/"),
			EnabledOnly: enabledOnly,
		})
		if err != nil {
			p.isHealthy = false
			return err
		}
		p.specPath = ""
		p.specData = specData
		p.isHealthy = true
		p.loadTime = time.Now()
		return nil
	}

	if p.mode != "static" {
		p.isHealthy = false
		return fmt.Errorf("unsupported openapi mode %q", p.mode)
	}

	pathVal, ok := config["spec_path"].(string)
	if !ok || pathVal == "" {
		p.isHealthy = false
		return nil // no spec path, plugin is a no-op
	}
	p.specPath = pathVal
	data, err := os.ReadFile(pathVal)
	if err != nil {
		p.isHealthy = false
		return err
	}
	p.specData = data
	p.isHealthy = true
	p.loadTime = time.Now()

	if p.logger != nil {
		p.logger.Info("OpenAPI plugin initialized",
			logging.String("spec_path", p.specPath),
			logging.String("serve_path", p.servePath),
		)
	}
	return nil
}

func (p *OpenAPIPlugin) Execute(ctx *engine.ExecutionContext) error {
	if !p.enabled {
		return nil
	}

	// Extract HTTP request and response
	reqVal, ok := ctx.GetState("http_request")
	if !ok {
		return fmt.Errorf("http request not found in context")
	}
	r := reqVal.(*http.Request)

	respVal, ok := ctx.GetState("http_response")
	if !ok {
		return fmt.Errorf("http response not found in context")
	}
	w := respVal.(http.ResponseWriter)

	if r.URL.Path == p.servePath {
		if p.format == "json" {
			var y interface{}
			err := yaml.Unmarshal(p.specData, &y)
			if err != nil {
				return fmt.Errorf("failed to parse OpenAPI YAML: %w", err)
			}
			j, err := json.MarshalIndent(y, "", "  ")
			if err != nil {
				return fmt.Errorf("failed to convert OpenAPI to JSON: %w", err)
			}
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			w.Write(j)
			ctx.SetState("response_written", true)
			return nil
		}
		w.Header().Set("Content-Type", "application/yaml; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		w.Write(p.specData)
		ctx.SetState("response_written", true)
		return nil
	}
	if p.swaggerUI && (r.URL.Path == "/swagger-ui/" || strings.HasPrefix(r.URL.Path, "/swagger-ui/") || r.URL.Path == "/swagger-ui") {
		if r.URL.Path == "/swagger-ui/" || r.URL.Path == "/swagger-ui" {
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(swaggerUIHTML(p.servePath, p.format)))
			ctx.SetState("response_written", true)
			return nil
		}
		// Serve static assets from embedded FS
		assetPath := strings.TrimPrefix(r.URL.Path, "/swagger-ui/")
		if assetPath == "" {
			assetPath = "index.html"
		}
		f, err := swaggerUIFS.Open(path.Join("swaggerui", assetPath))
		if err != nil {
			return fmt.Errorf("swagger UI asset not found: %w", err)
		}
		defer f.Close()
		stat, _ := f.Stat()
		http.ServeContent(w, r, assetPath, stat.ModTime(), f.(io.ReadSeeker))
		ctx.SetState("response_written", true)
		return nil
	}

	return nil
}

func swaggerUIHTML(specPath, format string) string {
	return `<!DOCTYPE html>
<html>
<head>
  <title>Swagger UI</title>
  <link rel="stylesheet" href="/swagger-ui/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="/swagger-ui/swagger-ui-bundle.js"></script>
  <script src="/swagger-ui/swagger-ui-standalone-preset.js"></script>
  <script>
    window.onload = function() {
      window.ui = SwaggerUIBundle({
        url: '` + specPath + `?format=` + format + `',
        dom_id: '#swagger-ui',
        presets: [
          SwaggerUIBundle.presets.apis,
          SwaggerUIStandalonePreset
        ],
        layout: "StandaloneLayout"
      });
    };
  </script>
</body>
</html>`
}

func stringConfig(config map[string]interface{}, key string, fallback string) string {
	if value, ok := config[key].(string); ok && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}
