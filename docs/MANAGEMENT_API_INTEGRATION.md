# Iket Management API Integration Guide

This guide explains how to integrate and secure the management API of the Iket API Gateway, including the use of `iket` for secure remote administration via mTLS.

## Overview

The Iket Management API provides REST endpoints and WebSocket connections for:
- Gateway status monitoring
- Plugin management (enable/disable/config)
- Service and Route configuration
- Real-time metrics and logs
- Configuration reloading

All management operations are secured by default using **mTLS (Mutual TLS)** and **HTTP Basic Authentication**.

---

## 🔒 Security Configuration

### 1. Enable mTLS in Gateway

To secure the management endpoints, you must configure TLS and client certificate verification in your `config.yaml`:

```yaml
security:
  tls:
    enabled: true
    certFile: "/app/certs/server.crt"
    keyFile: "/app/certs/server.key"
    clientCAFile: "/app/certs/ca.crt"
    clientAuthType: "RequireAndVerifyClientCert" # MANDATORY for secure admin

  enableBasicAuth: true
  basicAuthUsers:
    admin: "your-secure-password"
```

### 2. Management Authentication Flow

1. **Transport Layer**: The client must provide a certificate signed by the `clientCAFile` configured on the server.
2. **Application Layer**: The client must provide valid Basic Auth credentials (username/password) defined in `basicAuthUsers`.

---

## 🛠️ Administrative Tool: `iket`

The `iket` client is the recommended way to interact with the Management API. It handles the mTLS handshake and credential management automatically.

### Installation
```bash
# Using the ultimate installer
curl -fsSL https://raw.githubusercontent.com/bhangun/iket/main/scripts/install.sh | bash
```

### Configuration (`cli-config.yaml`)
`iket` manages its settings in `~/.iket/cli-config.yaml`. The easiest way to configure it is via the guided setup:
```bash
iket setup
```

Alternatively, you can manage multiple **Contexts** manually:
```bash
# Add a remote production context
iket context add prod \
  --url https://api.yourdomain.com:8443 \
  --ca ~/.iket/certs/ca.crt \
  --cert ~/.iket/certs/client.crt \
  --key ~/.iket/certs/client.key
```

---

## API Endpoints

All Management API endpoints are prefixed with `/api/v1`.

### Gateway Management

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/gateway/status` | Get gateway health, uptime, and request stats |
| GET | `/api/v1/gateway/config` | Get current configuration (secrets redacted) |
| PUT | `/api/v1/gateway/config` | Update gateway configuration |
| POST | `/api/v1/gateway/reload` | Trigger a hot-reload of services and routes |

Gateway config update requests use the strict JSON request guard before
merge/replace validation: JSON media types only, duplicate-field rejection, one
JSON document per request, and a 2 MiB body cap.

### Service & Route Management

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/services` | List all services and their defined routes |
| POST | `/api/v1/services` | Register a new service definition |
| PUT | `/api/v1/services/{id}` | Update an existing service |
| DELETE | `/api/v1/services/{id}` | Remove a service |
| POST | `/api/v1/routes` | Create a route on an existing service |
| PUT/PATCH | `/api/v1/routes/{id}` | Update a route |
| DELETE | `/api/v1/routes/{id}` | Delete a route |
| POST | `/api/v1/routes/{id}/enable` | Enable a specific route |
| POST | `/api/v1/routes/{id}/disable` | Disable a specific route |

Service create/update requests use the same strict JSON request guard as other
management mutations: JSON media types only, duplicate-field rejection, unknown
field rejection, one JSON document per request, and a 1 MiB body cap. Create
requests accept a `{ "services": [...] }` bundle; update requests accept a
single service object.

Route create/update requests use the same strict JSON request guard as other
management mutations: JSON media types only, duplicate-field rejection, one JSON
document per request, and a 256 KiB body cap. Create requests reject unknown
top-level fields; update requests preserve legacy route-field compatibility but
still reject duplicate fields before any configuration change is applied.

### Plugin Management

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/plugins` | List all active and available plugins |
| PUT | `/api/v1/plugins/{name}/config` | Update a plugin's global configuration |
| POST | `/api/v1/plugins/{name}/enable` | Enable a plugin globally |
| POST | `/api/v1/plugins/{name}/disable` | Disable a plugin globally |

Plugin config update requests keep plugin-defined keys flexible, but still use
the strict JSON request guard: JSON media types only, duplicate-field rejection,
one JSON document per request, and a 1 MiB body cap. Guard failures happen
before plugin runtime reloads or stored plugin configuration changes.

---

## Programmatic Integration (Go)

If you are building a custom management dashboard in Go, use the `pkg/api_client` SDK package. It shares the same mTLS behavior as the CLI and can also reuse an enrolled CLI context so your application inherits `instance_id` and `server_fingerprint` verification.

```go
package main

import (
    "context"
    "fmt"

    "github.com/bhangun/iket/pkg/api_client"
)

func main() {
    // Reuse and verify the current iket CLI context from ~/.iket/cli-config.yaml.
    // UseEnvOverrides honors IKET_SERVER_URL, IKET_CERT_FILE, IKET_KEY_FILE,
    // IKET_CA_FILE, IKET_SKIP_VERIFY, IKET_INSTANCE_ID, and
    // IKET_SERVER_FINGERPRINT just like the CLI.
    // UseBasicAuthEnv applies IKET_ADMIN_USER[_CONTEXT] /
    // IKET_ADMIN_PASSWORD[_CONTEXT] without storing credentials in config.
    client, err := api_client.NewVerifiedFromCLIContextOptions(context.Background(), api_client.CLIContextClientOptions{
        UseEnvOverrides: true,
        UseBasicAuthEnv: true,
    })
    if err != nil {
        panic(err)
    }

    status, err := client.GatewayStatus(context.Background())
    if err != nil {
        panic(err)
    }
    fmt.Printf("gateway=%s instance=%s\n", status.Status, status.InstanceID)
}
```

The SDK can also manage the same local CLI context registry used by `iket context`:

```go
contexts, err := api_client.ListCLIContexts()
if err != nil {
    panic(err)
}
for _, ctx := range contexts.Contexts {
    fmt.Printf("name=%s active=%t url=%s\n", ctx.Name, ctx.Active, ctx.Context.ServerURL)
}

_, err = api_client.UseCLIContext("prod")
if err != nil {
    panic(err)
}

// Delete only removes the CLI config entry, matching `iket context delete`.
// Certificate material on disk is left untouched.
_, err = api_client.DeleteCLIContext("old-staging")
```

If your integration obtains Basic Auth credentials from another secret store, create the client with `NewVerifiedFromCLIContext` and attach credentials explicitly with `client.SetBasicAuth(user, password)`.

To report auth readiness safely, use `api_client.BasicAuthEnvStatusLine(contextName)`. It prints only env var names and configuration state, never credential values.

For applications that do not use CLI contexts, construct the client directly and pass the expected identity metadata:

```go
client, err := api_client.New(api_client.Options{
    BaseURL:                   "https://iket-server:8443",
    CAFile:                    "/path/to/ca.crt",
    CertFile:                  "/path/to/client.crt",
    KeyFile:                   "/path/to/client.key",
    BasicAuthUsername:         "admin", // if security.enableBasicAuth is enabled
    BasicAuthPassword:         "your-secure-password",
    ExpectedInstanceID:        "iket-prod",
    ExpectedServerFingerprint: "sha256:<ca-fingerprint>",
})
```

The SDK also provides typed helpers for enrollment workflows so integrations do not need to hand-build the security-sensitive JSON contract:

```go
bundle, err := client.CreateEnrollmentToken(context.Background(), api_client.CreateEnrollmentTokenRequest{
    Name:       "dashboard-admin",
    TTLMinutes: 15,
    ServerURL:  "https://iket-server:8443",
    EnrollURL:  "https://iket-server:9443/api/v1/enroll",
    ClientCN:   "dashboard-admin",
})
if err != nil {
    panic(err)
}
fmt.Println(bundle.Token, bundle.InstanceID, bundle.ServerFingerprint)

tokens, err := client.ListEnrollmentTokens(context.Background())
if err != nil {
    panic(err)
}
fmt.Println(tokens.ActiveCount, tokens.InstanceID, tokens.ServerFingerprint)

_, err = client.RevokeEnrollmentToken(context.Background(), "token-id")
```

For a bootstrap client that should register a usable local Iket CLI context, use the one-shot helper. It reads the token bundle, verifies instance/fingerprint metadata and response `server_url` consistency, generates the client key and CSR, redeems the token, verifies that the returned client certificate matches the generated key/CSR and chains to the enrollment CA, persists material with strict modes, and saves the CLI context:

```go
installed, err := api_client.EnrollAndInstallCLIContextFromTokenBundleFile(context.Background(), api_client.EnrollAndInstallCLIContextFromTokenBundleFileRequest{
    Path:      "enrollment-token.json",
    Name:      "dashboard-admin",
    Activate:  true,
    Overwrite: false,
})
if err != nil {
    panic(err)
}
fmt.Println(installed.ConfigPath, installed.Context.ServerURL)
```

If an integration receives only a raw enrollment token and a management server URL, SDK enrollment helpers infer the conventional redemption endpoint with `api_client.InferEnrollmentURL(serverURL)` when `EnrollURL` is not set; custom deployments can pass `EnrollURL` explicitly on the request or bundle. CLI context install helpers require `server_url` before redeeming the single-use token so local context registration cannot fail after token consumption, and redemption rejects responses that name a different management `server_url` than the bundle or explicit override. Complete enrollment helpers also reject malformed or multi-block PEM fields, expired, wrong-key, wrong-CA, invalid-CA-profile, invalid-CA-validity, CA-capable, missing-clientAuth-EKU, missing-digitalSignature, mismatched-subject, or mismatched-expiry client certificates before returning material to persist; the returned material subject and validity are derived from the verified certificate, not blindly from response metadata.

For custom storage or non-CLI integrations, use the bundle's dedicated enrollment URL and persist the returned material yourself:

```go
enrolled, err := api_client.EnrollFromTokenBundleFile(context.Background(), api_client.EnrollFromTokenBundleFileRequest{
    Path:       "enrollment-token.json",
    CommonName: "dashboard-admin",
})
if err != nil {
    panic(err)
}
fmt.Println(enrolled.Subject, enrolled.TrustMetadata.InstanceID, enrolled.TrustMetadata.ServerFingerprint)
```

Persist custom enrolled identities with the SDK helper so key material gets strict permissions and accidental overwrites stay opt-in:

```go
files, err := api_client.WriteEnrolledClientMaterial(api_client.WriteEnrolledClientMaterialRequest{
    Material: enrolled,
    Dir:      "/secure/iket/context",
})
if err != nil {
    panic(err)
}
fmt.Println(files.CAFile, files.CertFile, files.KeyFile)
```

`WriteEnrolledClientMaterial` creates or tightens the material directory to `0700`, writes `client.key` as `0600`, writes certificates as `0644`, rejects symlink destinations, and refuses to replace existing files unless `Overwrite` is set. Store `enrolled.KeyPEM` securely with `enrolled.CertPEM`; it is the private key for the enrolled client identity.

If an integration already has enrolled material and only needs to register a local Iket CLI context, use the install helper directly:

```go
installed, err := api_client.InstallEnrolledCLIContext(api_client.InstallEnrolledCLIContextRequest{
    Name:     "dashboard-admin",
    Material: enrolled,
    Activate: true,
})
if err != nil {
    panic(err)
}
fmt.Println(installed.ConfigPath, installed.Context.ServerURL)
```

`EnrollAndInstallCLIContextFromTokenBundleFile` and `InstallEnrolledCLIContext` store material under `~/.iket/certs/contexts/<name>` by default, save `instance_id` and `server_fingerprint` into `~/.iket/cli-config.yaml`, and require `Overwrite` before replacing an existing context or material files.

Set `ServerURL` on `EnrollAndInstallCLIContextFromTokenBundleFileRequest` or `EnrollFromTokenBundleFileRequest` when the stored bundle should be saved or used with another gateway URL. Set `EnrollURL` when the token should be redeemed through a nonstandard enrollment endpoint.
Enrollment token bundle files are bearer secrets; the SDK rejects malformed token syntax, symlinks, oversized files over 1 MiB, and group/world-readable files by default. Token values must use exactly `id.secret` with safe non-empty components up to 128 characters each. Use `chmod 600 enrollment-token.json`, or set `AllowInsecureFilePermissions` only for a deliberate file-mode exception. Symlinked and oversized token bundle files remain rejected even when that option is set.
Enrollment endpoints and client mutation endpoints reject non-JSON media types, oversized request bodies, duplicate JSON fields, and unknown JSON fields so custom integrations fail fast on contract drift instead of silently ignoring ambiguous or misspelled fields. Duplicate-field responses include `details.issue=duplicate_json_field` and the offending `details.field`. Client add/update/rotate requests are capped at 64 KiB; rotate still accepts an empty body to generate a new one-time API key.
Enrollment lifecycle events emit structured management webhook events when notification webhooks subscribe to `enrollment.token_created`, `enrollment.token_redeemed`, `enrollment.token_revoked`, `enrollment.token_redeem_failed`, or `*`. Payloads include token id, metadata, reason fields for failures, safe decode diagnostics such as `details.issue=duplicate_json_field` and `details.field`, and client IP, but never the bearer token secret.

SDK calls return `*api_client.ManagementAPIError` for non-success HTTP responses, so integrations can inspect governed Iket error codes without parsing strings:

```go
if err != nil {
    if apiErr, ok := api_client.ManagementAPIErrorFrom(err); ok {
        fmt.Println(apiErr.StatusCode, apiErr.Code, apiErr.Message)
    }
    if api_client.IsManagementAPIErrorCode(err, api_client.CodeEnrollmentTokenLimitReached) {
        // Prompt the operator to revoke old tokens or increase the configured limit.
    }
    if api_client.IsManagementAPIErrorCode(err, api_client.CodeRequestBodyTooLarge) {
        // Reduce enrollment payload size before retrying.
    }
    if api_client.IsManagementAPIErrorCode(err, api_client.CodeUnsupportedMediaType) {
        // Send enrollment requests as application/json.
    }
    if field, ok := api_client.ManagementAPIErrorDuplicateJSONField(err); ok {
        fmt.Println("duplicate JSON field:", field)
    }
}
```

---

## WebSocket for Real-time Monitoring

Iket provides WebSockets for real-time streaming of events and metrics.

| Endpoint | Description |
|----------|-------------|
| `/api/v1/logs/stream` | Stream server logs in real-time |
| `/api/v1/metrics/system` | Get live system resource usage (CPU/Mem) |

---

## Troubleshooting

### 1. "TLS handshake error: remote error: tls: bad certificate"
- **Cause**: The client did not provide a certificate, or the certificate is not signed by the CA configured in `clientCAFile`.
- **Solution**: Ensure your `cli-config.yaml` points to the correct `cert_file` and `key_file`.

### 2. "401 Unauthorized"
- **Cause**: mTLS succeeded, but the Basic Auth credentials provided in the header are invalid.
- **Solution**: Check your `basicAuthUsers` in the server `config.yaml`. For the `iket` CLI, provide credentials through `IKET_ADMIN_USER` / `IKET_ADMIN_PASSWORD`, or context-specific env vars such as `IKET_ADMIN_USER_PROD` / `IKET_ADMIN_PASSWORD_PROD`.

### 3. "Connection refused"
- **Cause**: The server is not listening on the expected port or TLS is not enabled.
- **Solution**: Verify the `port` and `security.tls.enabled` settings in `config.yaml`.
