# Iket Management API Integration Guide

This guide is for operators and developers integrating an external dashboard or automation client with Iket's Management API. For the complete current route inventory and minimum role requirements, see the [Management API reference](API_SPECIFICATION.md).

## Management API boundary

The management API is mounted below `/api/v1` on the configured management listener. Use HTTPS with both a trusted client certificate and HTTP Basic Auth. The management middleware checks the verified client certificate chain on the TLS connection received by Iket itself. A reverse proxy that terminates mTLS and forwards plain HTTP to Iket does not satisfy this requirement.

The enrollment endpoint is different: `POST /api/v1/enroll` is registered on a separate enrollment listener and uses a one-time enrollment token plus a CSR. Do not assume that it shares the management listener's authentication flow.

## Configure management authentication

Example configuration:

```yaml
security:
  tls:
    enabled: true
    certFile: "/etc/iket/tls/server.crt"
    keyFile: "/etc/iket/tls/server.key"
    clientCAFile: "/etc/iket/tls/client-ca.crt"
    clientAuthType: RequireAndVerifyClientCert
  enableBasicAuth: true
  basicAuthUsers:
    observer: "${IKET_OBSERVER_PASSWORD}"
    operator: "${IKET_OPERATOR_PASSWORD}"
    administrator: "${IKET_ADMIN_PASSWORD}"
  basicAuthRoles:
    observer: viewer
    operator: operator
    administrator: admin
```

The supported roles are:

- `viewer`: gateway and proposal read permissions.
- `operator`: viewer permissions plus operational gateway actions, proposal management, and notification replay/management.
- `admin`: all management permissions, including gateway configuration, plugins, clients, certificates, enrollment, backups, revisions, audit, logs, and proposal approval.

A configured role map is deny-by-default for missing or unknown assignments. If no role map exists, legacy authenticated-admin behavior remains for compatibility; explicitly configure roles instead.

See [Management RBAC](security/management-rbac.md) and [Management route permissions](security/management-route-permissions.md) for the full contract.

## Connect with mTLS and Basic Auth

Use a client that presents its certificate and key and validates the server certificate against the trusted CA.

```bash
curl --fail --silent --show-error \
  --cacert ./ca.crt \
  --cert ./operator.crt \
  --key ./operator.key \
  --user "$IKET_MANAGEMENT_USER:$IKET_MANAGEMENT_PASSWORD" \
  https://localhost:8443/api/v1/gateway/status
```

Use protected secret injection or a credential helper for production automation. Avoid literal passwords in shell history, process listings, source control, or logs.

### Configure an Iket CLI context

The `iket` CLI can store remote connection contexts and use the selected client certificate material. Install and configure the CLI using the [installation guide](INSTALL.md) and [CLI command reference](CLI_COMMANDS.md). The CLI reference is authoritative for exact flags and subcommands.

## API coverage

The Management API includes:

- Gateway status, edition, capabilities, extensions, configuration, reload, telemetry, limit/policy diagnostics, and shadow reports.
- Plugin inventory, details, health, status, configuration, enable, and disable.
- Service and route CRUD plus route enable/disable.
- Logs, SSE log streaming, system/process metrics, and WebSocket channels.
- Managed certificates and enrollment-token lifecycle.
- Configuration audit verification, backups, revisions, restore, and proposal/canary workflows.
- Client API-key lifecycle and notification-delivery replay.

The full method/path list and minimum role for every route are in the [API specification](API_SPECIFICATION.md). Do not infer that an endpoint accepts generic pagination, a universal request envelope, or a fixed rate limit; these behaviors are endpoint- and deployment-specific.

## Browser integration

Management CORS is disabled by default. If a browser application must call the API cross-origin, configure explicit trusted origins, methods, and headers. Do not use wildcard origins. WebSocket connections also follow the WebSocket origin policy.

A same-origin dashboard or a separately secured backend-for-frontend is generally preferable to exposing management credentials to browser code. Never embed a reusable Basic Auth password or private client key in frontend assets.

## Real-time interfaces

- `GET /api/v1/logs/stream` is an SSE stream. It sends a `connected` event, optional recent-log backlog events, and subsequent `log` events. Supported filters include `level`, `service`, `route`, `request_id`, and `backlog`.
- `GET /api/v1/ws/logs` upgrades to WebSocket and streams recent and live log entries; `level` is an optional filter.
- `GET /api/v1/ws/status` and `GET /api/v1/ws/metrics` are registered WebSocket channels, but their current broadcast handlers contain fixed sample values. Do not use them as authoritative runtime telemetry until the implementation is connected to live measurements.
- `GET /api/v1/metrics/system` currently reports process/runtime data (goroutines, CPU count, memory allocation values) and the admin storage directory. It is not a host monitoring endpoint for CPU utilization, disk capacity, or network throughput.

## Error handling

Check HTTP status and content type before decoding. Handler validation and resource errors generally use a structured JSON envelope:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid request",
    "details": {}
  }
}
```

Authentication and authorization middleware failures may be plain-text HTTP errors. Common statuses include:

| Status | Meaning |
|---:|---|
| 400 | Invalid request |
| 401 | Invalid Basic Auth credentials (or invalid enrollment token) |
| 403 | Missing verified client certificate or insufficient permission |
| 404 | Resource not found |
| 409 | Conflict, including already-used enrollment token |
| 503 | Management authentication is disabled/unconfigured or a dependency is unavailable |

## Related documentation

- [Management API specification](API_SPECIFICATION.md)
- [CLI command reference](CLI_COMMANDS.md)
- [Production operations](README-PRODUCTION.md)
- [Secure bootstrap](security/secure-bootstrap.md)
- [Management RBAC](security/management-rbac.md)
- [Management route permissions](security/management-route-permissions.md)
- [Configuration reload governance](security/configuration-reload-governance.md)
