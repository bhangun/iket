# OpenAPI Plugin

This is an external plugin that provides OpenAPI specification serving and Swagger UI integration for the Iket gateway.

## Features

- **OpenAPI Specification Serving**: Serve OpenAPI specs in YAML or JSON format
- **Generated OpenAPI Mode**: Generate OpenAPI from active Iket service routes
- **Swagger UI Integration**: Embedded Swagger UI for interactive API documentation
- **Flexible Configuration**: Configurable paths, formats, and features
- **Middleware Integration**: Works seamlessly with the new middleware plugin system

## Configuration

The OpenAPI plugin supports the following configuration options:

```yaml
plugins:
  openapi:
    mode: "static"              # "static" or "generated" (default: "static")
    spec_path: "openapi.yaml"  # Path to your OpenAPI specification file (required)
    enabled: true              # Enable/disable the plugin (default: true)
    path: "/openapi"           # Path where the spec will be served (default: "/openapi")
    format: "yaml"             # Output format: "yaml" or "json" (default: "yaml")
    swagger_ui: true           # Enable Swagger UI (default: false)
```

### Configuration Options

| Option | Type | Required | Default | Description |
|--------|------|----------|---------|-------------|
| `mode` | string | No | `"static"` | Use `"static"` to serve `spec_path`, or `"generated"` to generate from active Iket service routes |
| `spec_path` | string | Static mode only | - | Path to the OpenAPI specification file |
| `enabled` | boolean | No | `true` | Enable or disable the plugin |
| `path` | string | No | `"/openapi"` | URL path where the spec will be served |
| `format` | string | No | `"yaml"` | Output format: `"yaml"` or `"json"` |
| `swagger_ui` | boolean | No | `false` | Enable Swagger UI interface |
| `enabled_only` | boolean | Generated mode only | `true` | Include only enabled routes in the generated spec |
| `title` | string | Generated mode only | `"Iket Generated API"` | OpenAPI `info.title` |
| `version` | string | Generated mode only | Iket version | OpenAPI `info.version` |
| `description` | string | Generated mode only | Generated route description | OpenAPI `info.description` |
| `server_url` | string | Generated mode only | `"/"` | OpenAPI server URL |

## Usage

### Basic Usage

```go
package main

import (
    "net/http"
    "iket/pkg/plugin"
    "iket/plugins/openapi"
)

func main() {
    // Create registry
    registry := plugin.NewRegistry()
    
    // Register OpenAPI plugin
    openAPIPlugin := openapi.NewOpenAPIPlugin()
    registry.Register(openAPIPlugin)
    
    // Initialize with configuration
    configs := map[string]map[string]interface{}{
        "openapi": {
            "spec_path":  "api/openapi.yaml",
            "enabled":    true,
            "swagger_ui": true,
        },
    }
    registry.Initialize(configs)
    
    // Build middleware chain
    finalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Your API"))
    })
    
    chain, _ := registry.BuildMiddlewareChain([]string{"openapi"}, finalHandler)
    http.ListenAndServe(":8080", chain)
}
```

### With Other Plugins

```go
// Register multiple plugins
registry.Register(openapi.NewOpenAPIPlugin())
registry.Register(auth.NewAuthPlugin())

// Build chain with multiple middleware
chain, _ := registry.BuildMiddlewareChain([]string{"cors", "openapi", "auth"}, finalHandler)
```

## Endpoints

When enabled, the plugin creates the following endpoints:

- **`/openapi`** (or configured path) - Serves the OpenAPI specification
- **`/swagger-ui/`** - Swagger UI interface (if enabled)
- **`/swagger-ui/*`** - Static assets for Swagger UI

## Examples

### YAML Specification

```yaml
# config.yaml
plugins:
  openapi:
    mode: "static"
    spec_path: "api/openapi.yaml"
    format: "yaml"
    swagger_ui: true
```

### Generated From Active Routes

```yaml
# config.yaml
plugins:
  openapi:
    mode: "generated"
    path: "/openapi"
    format: "yaml"
    swagger_ui: true
    enabled_only: true
    title: "Orders Gateway API"
    version: "v1"
    server_url: "https://api.example.com"
```

Generated mode inspects the active Iket service routes and emits an OpenAPI
document with:

- one path item per enabled route
- one operation per configured HTTP method
- normalized OpenAPI path parameters, including Iket patterns such as `{id:[0-9]+}`
- service names or groups as OpenAPI tags
- route auth hints mapped to OpenAPI security schemes when possible
- Iket-specific metadata under `x-iket-*` extension fields

### CLI Generation

Use the CLI when you want the same generated spec in CI without running a
gateway process:

```bash
iket gen api --spec openapi \
  --config ./config/config.yaml \
  --services ./config/service.yaml \
  --enabled-only \
  --validate-config \
  --lint \
  --server-url https://api.example.com \
  --output ./openapi.yaml
```

JSON output is also supported:

```bash
iket gen api --spec openapi --format json --output ./openapi.json
```

The explicit `iket openapi generate` command is kept as a compatibility alias for scripts that prefer an OpenAPI-specific command group.

Omit `--validate-config` when you only want route documentation from the files; keep it in CI when OpenAPI generation should also prove the full gateway config is valid. Keep `--lint` in CI when generation should reject invalid OpenAPI before writing it.

Lint an existing document before publishing it:

```bash
iket openapi lint --input ./openapi.yaml
```

For published management API contracts, the linter also protects enrollment
onboarding fields, token syntax, closed request schemas, the structured
`details.issue=duplicate_json_field` / `details.field` error contract, and the
`413` / `415` request-guard responses used by secure client registration.

Machine-readable lint reports are available for CI parsers:

```bash
iket openapi lint --input ./openapi.yaml --format json
```

Write the report to a CI artifact path:

```bash
iket openapi lint --input ./openapi.yaml --format json --output ./reports/openapi-lint.json
```

Measure schema coverage before tightening generic request or response schemas:

```bash
iket openapi coverage \
  --input ./openapi.yaml \
  --format json \
  --max-generic-request-bodies 0 \
  --max-generic-success-responses 0 \
  --output ./reports/openapi-coverage.json
```

Omit the max-budget flags for an advisory report only. Keep them in CI as
ratchets: lower the numbers whenever generic request bodies or responses are
replaced with typed schemas.

For the static Iket management API contract, compare the published OpenAPI file
against the Go route registrations:

```bash
iket openapi route-check \
  --input ../iket-website/assets/openapi/management-api.openapi.yaml \
  --source ./pkg/api/management_routing.go \
  --format json \
  --output ./reports/management-openapi-route-check.json
```

From the Iket repository, the same lint and route drift checks are wrapped for
CI-friendly local use:

```bash
IKET_WEBSITE_DIR=../iket-website make openapi-contract-check
```

### JSON Specification

```yaml
# config.yaml
plugins:
  openapi:
    mode: "static"
    spec_path: "api/openapi.json"
    format: "json"
    swagger_ui: true
```

### Custom Path

```yaml
# config.yaml
plugins:
  openapi:
    mode: "static"
    spec_path: "docs/api.yaml"
    path: "/api/docs"
    format: "yaml"
    swagger_ui: true
```

## Integration with Existing System

The OpenAPI plugin can be used alongside existing internal plugins through the adapter system:

```go
// Create adapter for backward compatibility
adapter := plugin.NewRegistryAdapter()
adapter.RegisterAllInternalPlugins()  // Register existing plugins

// Register external OpenAPI plugin
adapter.GetRegistry().Register(openapi.NewOpenAPIPlugin())

// Use both old and new plugins
chain, _ := adapter.GetRegistry().BuildMiddlewareChain(
    []string{"cors", "rate_limit", "openapi", "auth"}, finalHandler)
```

## Migration from Internal Plugin

If you were using the internal OpenAPI plugin, you can migrate by:

1. **Remove internal plugin registration** (if any)
2. **Import the external plugin**: `"iket/plugins/openapi"`
3. **Register the plugin**: `registry.Register(openapi.NewOpenAPIPlugin())`
4. **Use the same configuration** - the external plugin is compatible

The external plugin provides the same functionality as the internal one but with enhanced middleware integration capabilities.
