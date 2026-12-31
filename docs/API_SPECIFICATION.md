# Iket Management API

This reference describes the Management API routes registered by the current Iket implementation. The route inventory is derived from `pkg/api/management_routing.go`; authorization requirements are derived from `pkg/api/management_route_policy.go`. Handler implementations remain authoritative for endpoint-specific payload details.

## Base URL and listener

The management API is mounted under:

```text
https://<management-host>:<management-port>/api/v1
```

The host and port are deployment configuration. The examples below use `https://localhost:8443` only as a local illustration.

The API server must itself receive a TLS connection with a verified client certificate. The management middleware checks the TLS connection's verified certificate chain; terminating mTLS at an upstream reverse proxy and forwarding plain HTTP to Iket does not satisfy this check. If a proxy is used, configure the deployment so Iket can perform and verify client-certificate authentication at its own TLS boundary.

## Authentication and authorization

Every matched management REST, Server-Sent Events (SSE), and WebSocket endpoint is protected by both:

1. **Mutual TLS:** the client certificate must be verified by the CA configured for the Iket management listener.
2. **HTTP Basic Auth:** the username and password must match a configured `security.basicAuthUsers` entry.

Example:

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

Do not put credentials in URLs, source control, shell history, or logs. Supply them through a secret manager or protected environment/configuration mechanism.

### Roles and minimum permissions

Roles are mapped to the minimum role for each permission; admin can access every declared permission.

| Role | Effective access |
|---|---|
| `viewer` | `gateway.read`, `proposals.read` |
| `operator` | Viewer access plus `gateway.operate`, `proposals.manage`, and `notifications.manage` |
| `admin` | All permissions, including configuration, plugins, clients, certificates, enrollment, backups, revisions, audit, logs, notification reads, and proposal approval |

Important consequences of the current permission map:

- Gateway status, capabilities, telemetry, route/service inventory, and system metrics are viewer-readable.
- Gateway configuration read/write and self-test are admin-only.
- Plugin inventory, detail, health, status, configuration, and lifecycle are admin-only.
- Route and service mutations, gateway reload, and gateway operational alert actions require operator or admin.
- Client lifecycle, certificate operations, and enrollment-token management are admin-only.
- Logs and configuration-audit endpoints are admin-only.
- Proposal reads are viewer-accessible; proposal management actions require operator or admin; approve/apply/promote/reject and queue approve/apply actions are admin-only.
- Notification delivery reads are admin-only; replay actions require operator or admin.

When `basicAuthRoles` is configured, a missing, empty, or unknown role assignment is denied. For compatibility, installations with no role map retain authenticated-admin behavior. Explicitly assign least-privilege roles in production.

Every registered endpoint must have an explicit method-and-path permission declaration. Undeclared routes are denied. Extension routes must use `RegisterManagementRouteWithPermission`; startup validation checks the route table. See [Management RBAC](security/management-rbac.md) and [Management route permissions](security/management-route-permissions.md).

### Authentication and authorization failures

| Condition | HTTP status | Notes |
|---|---:|---|
| Basic Auth disabled or no usable management account configured | 503 | Management API fails closed |
| Missing or invalid Basic Auth credentials | 401 | Includes a Basic authentication challenge |
| Verified client certificate absent | 403 | TLS must be verified by Iket |
| Route has no declared permission or role lacks permission | 403 | Denied by management middleware |
| Handler validation or resource error | Varies | Usually a structured JSON error; see Error format |

CORS preflight is handled before management authentication for explicitly allowed origins. It does not grant access to management resources. Browser CORS is not enabled by default; configure explicit origins and methods if a browser dashboard is required. WebSocket upgrades use the WebSocket origin policy; do not use wildcard origins.

## Endpoint inventory

All paths in the tables are relative to `/api/v1`. The listed method/path pairs are the routes registered by the current Management API. A route's presence does not imply that every deployment edition or plugin has the backing capability enabled.

### Gateway status, configuration, and diagnostics

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/gateway/status` | viewer | Gateway status |
| GET | `/gateway/edition` | viewer | Edition information |
| GET | `/gateway/capabilities` | viewer | List runtime capabilities |
| GET | `/gateway/capabilities/{key}` | viewer | Read one capability |
| GET | `/gateway/extensions` | viewer | List extensions |
| GET | `/gateway/extensions/{name}` | viewer | Read extension details |
| GET | `/gateway/config` | admin | Read redacted gateway configuration |
| PUT | `/gateway/config` | admin | Update gateway configuration |
| GET | `/gateway/config/self-test` | admin | Validate/self-test configuration |
| POST | `/gateway/reload` | operator | Reload gateway configuration |
| GET | `/gateway/metrics` | viewer | Gateway metrics |
| GET | `/gateway/admission` | viewer | Upstream admission state |
| GET | `/gateway/telemetry/requests` | viewer | Request telemetry |
| GET | `/gateway/telemetry/rate-limits` | viewer | Rate-limit telemetry |
| GET | `/gateway/telemetry/policies` | viewer | Policy telemetry |
| GET | `/gateway/telemetry/backends` | viewer | Backend telemetry |
| GET | `/gateway/backends` | viewer | Backend inventory |
| GET | `/gateway/route-policy` | viewer | Route policy view |
| GET | `/gateway/route-policy/diff` | viewer | Route policy diff |

### Limit, policy, and shadow diagnostics

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/gateway/limit-class-digest-profile` | viewer | Read limit-class digest profile |
| GET | `/gateway/limit-class-digest-profile/diff` | viewer | Diff digest profile |
| GET | `/gateway/limit-class-digest-profile/explain` | viewer | Explain digest profile |
| GET | `/gateway/limit-class-digest-profile/explain/diff` | viewer | Diff profile explanation |
| GET | `/gateway/limit-class-digest-profile/explain/bundle` | viewer | Explain profile bundle |
| GET | `/gateway/limit-class-digest-profile/explain/bundle/diff` | viewer | Diff profile explanation bundle |
| GET | `/gateway/limit-class-digest-assertion-preset` | viewer | Read assertion preset |
| GET | `/gateway/limit-class-digest-assertion-preset/diff` | viewer | Diff assertion preset |
| GET | `/gateway/limit-class-digest-assertion-preset/explain` | viewer | Explain assertion preset |
| GET | `/gateway/limit-class-digest-assertion-preset/explain/diff` | viewer | Diff assertion explanation |
| GET | `/gateway/limit-class-digest-assertion-preset/explain/bundle` | viewer | Explain assertion preset bundle |
| GET | `/gateway/limit-class-digest-assertion-preset/explain/bundle/diff` | viewer | Diff assertion explanation bundle |
| GET | `/gateway/limit-class-digest-assertion-group-preset` | viewer | Read assertion-group preset |
| GET | `/gateway/limit-class-digest-assertion-group-preset/diff` | viewer | Diff assertion-group preset |
| GET | `/gateway/limit-class-digest-assertion-group-preset/explain` | viewer | Explain assertion-group preset |
| GET | `/gateway/limit-class-digest-assertion-group-preset/explain/diff` | viewer | Diff assertion-group explanation |
| GET | `/gateway/limit-class-digest-assertion-group-preset/explain/bundle` | viewer | Explain assertion-group bundle |
| GET | `/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff` | viewer | Diff assertion-group explanation bundle |
| GET | `/gateway/limit-hits` | viewer | Limit hits |
| GET | `/gateway/limit-buckets` | viewer | Limit buckets |
| GET | `/gateway/limit-classes` | viewer | Limit classes |
| GET | `/gateway/limit-class-alerts` | viewer | Limit-class alerts |
| GET | `/gateway/limit-class-incidents` | viewer | Limit-class incidents |
| GET | `/gateway/limit-class-snoozes` | viewer | Limit-class snoozes |
| POST | `/gateway/limit-class-snoozes/notify` | operator | Notify limit-class snoozes |
| POST | `/gateway/limit-class-incidents/{id}/acknowledge` | operator | Acknowledge an incident |
| POST | `/gateway/limit-class-incidents/{id}/snooze` | operator | Snooze an incident |
| POST | `/gateway/limit-class-alerts/notify` | operator | Notify limit-class alerts |
| GET | `/gateway/limit-alerts` | viewer | Limit alerts |
| POST | `/gateway/limit-alerts/notify` | operator | Notify limit alerts |
| GET | `/gateway/policy-hits` | viewer | Policy hits |
| GET | `/gateway/policy-alerts` | viewer | Policy alerts |
| POST | `/gateway/policy-alerts/notify` | operator | Notify policy alerts |
| GET | `/gateway/shadow-report` | viewer | Shadow report |
| GET | `/gateway/shadow-evaluate` | viewer | Evaluate shadow policy |

### Plugins, routes, and services

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/plugins` | admin | List plugins |
| GET | `/plugins/{name}` | admin | Plugin details |
| PUT | `/plugins/{name}/config` | admin | Update plugin configuration |
| POST | `/plugins/{name}/enable` | admin | Enable plugin |
| POST | `/plugins/{name}/disable` | admin | Disable plugin |
| GET | `/plugins/{name}/health` | admin | Plugin health |
| GET | `/plugins/{name}/status` | admin | Plugin status |
| GET | `/routes` | viewer | List routes |
| POST | `/routes` | operator | Create route |
| GET | `/routes/{id}` | viewer | Route details |
| PUT | `/routes/{id}` | operator | Update route |
| DELETE | `/routes/{id}` | operator | Delete route |
| POST | `/routes/{id}/enable` | operator | Enable route |
| POST | `/routes/{id}/disable` | operator | Disable route |
| GET | `/services` | viewer | List services |
| POST | `/services` | operator | Create service |
| PUT | `/services/{name}` | operator | Update service |
| DELETE | `/services/{name}` | operator | Delete service |

### Logs, metrics, and real-time connections

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/logs` | admin | Read recent logs |
| GET | `/logs/stream` | admin | Stream logs using SSE |
| GET | `/metrics/system` | viewer | Read process/runtime resource metrics |
| GET | `/ws/status` | viewer | WebSocket status channel |
| GET | `/ws/metrics` | viewer | WebSocket metrics channel |
| GET | `/ws/logs` | admin | WebSocket log channel |

The log list handler currently reads from a bounded in-memory recent-log buffer. Supported query filters are `limit`, `level`, `service`, `route`, and `request_id`. The SSE handler supports `level`, `service`, `route`, `request_id`, and `backlog`; it emits an initial `connected` event, optional backlog `log` events, then live `log` events.

The system metrics handler currently reports process/runtime values (goroutine count, CPU count, allocated/system/heap memory) and the admin storage directory. It does not currently report host CPU utilization, disk capacity, or network throughput.

The WebSocket log channel sends recent log entries followed by matching live entries; its optional `level` query filters the stream. The current status and metrics broadcast implementations contain fixed sample values; do not treat those channels as authoritative live operational telemetry until their producers are connected to runtime measurements.

### Certificates and enrollment tokens

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/certificates` | admin | List managed certificates |
| POST | `/certificates` | admin | Store a managed certificate |
| DELETE | `/certificates/{id}` | admin | Delete a managed certificate |
| GET | `/enrollment/tokens` | admin | List enrollment tokens |
| POST | `/enrollment/tokens` | admin | Create an enrollment token |
| DELETE | `/enrollment/tokens/{id}` | admin | Revoke an enrollment token |

Certificate upload currently accepts JSON, not multipart form data:

```http
POST /api/v1/certificates
Content-Type: application/json
```

```json
{
  "name": "backend-client",
  "type": "tls",
  "cert_pem": "-----BEGIN CERTIFICATE-----...",
  "key_pem": "-----BEGIN PRIVATE KEY-----..."
}
```

The private key is sensitive input; send it only over the verified management TLS connection and do not log request bodies. The certificate inventory response never returns private-key material. Iket stores uploaded private keys separately with owner-only file permissions; older certificate records are permission-tightened when loaded and their `key_pem` field is omitted from API responses.

Enrollment-token creation accepts JSON fields `name`, `ttl_minutes`, `server_url`, `enroll_url`, and `client_cn`. A non-positive `ttl_minutes` defaults to 15; values above 1440 are rejected. The creation response includes the one-time token secret and CA PEM. The list endpoint does not return the token secret. Treat the creation response as a secret and deliver it securely.

Certificate enrollment redemption is a separate listener route, `POST /api/v1/enroll`, registered by `RegisterEnrollmentRoutes`; it is not part of the normal management router. It accepts JSON containing `token`, `name`, `csr_pem`, and optional `server_url`. The one-time token is consumed on successful redemption. Malformed, unknown, incorrect, expired, revoked, and already-consumed tokens all return HTTP 401 with `ENROLLMENT_TOKEN_INVALID` and the same `Invalid enrollment token` message; detailed rejection reasons are retained only in server logs. Invalid CSR data remains a request-validation error after a valid token is verified. Configure and expose this enrollment listener separately from the management listener.

### Audit, backups, revisions, and proposals

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/configuration-audit` | admin | List configuration activation audit events |
| GET | `/configuration-audit/verify` | admin | Verify audit hash-chain integrity |
| POST | `/backup` | admin | Create backup |
| GET | `/backup` | admin | List backups |
| POST | `/backup/{id}/restore` | admin | Restore backup |
| GET | `/revisions` | admin | List configuration revisions |
| GET | `/revisions/diff` | admin | Diff revisions |
| GET | `/revisions/{id}` | admin | Read a revision |
| POST | `/revisions/{id}/restore` | admin | Restore a revision |

Revision snapshots retain credential values internally so restore operations remain lossless. The `GET /revisions/{id}` response applies the same secret redaction as `GET /gateway/config`: JWT and webhook signing secrets are masked; Basic Auth users and client credentials are omitted; PostgreSQL connection strings are masked; and sensitive credential fields nested in plugin configuration (for example passwords, tokens, API keys, and private keys) are masked. Redaction affects only the response copy; it does not alter the stored revision.
| GET | `/proposals` | viewer | List proposals |
| GET | `/proposals/queue` | viewer | Read proposal queue |
| GET | `/proposals/queue/blocked-report` | viewer | Read blocked queue report |
| POST | `/proposals/queue/notify-digest` | operator | Send queue digest |
| POST | `/proposals/queue/approve-ready` | admin | Approve ready proposals |
| POST | `/proposals/queue/apply-ready` | admin | Apply ready proposals |
| GET | `/proposals/{id}` | viewer | Proposal details |
| GET | `/proposals/{id}/verify` | viewer | Verify proposal |
| GET | `/proposals/{id}/readiness` | viewer | Read proposal readiness |
| GET | `/proposals/{id}/explain-blocked` | viewer | Explain proposal blockers |
| GET | `/proposals/{id}/canary` | viewer | Canary status |
| GET | `/proposals/{id}/canary/evaluate` | viewer | Evaluate canary |
| POST | `/proposals/{id}/canary/advance` | operator | Advance canary |
| POST | `/proposals/{id}/canary/reconcile` | operator | Reconcile canary |
| POST | `/proposals/{id}/canary/expand` | operator | Expand canary |
| POST | `/proposals/{id}/canary/complete` | operator | Complete canary |
| POST | `/proposals/{id}/approve` | admin | Approve proposal |
| POST | `/proposals/{id}/apply` | admin | Apply proposal |
| POST | `/proposals/{id}/promote` | admin | Promote proposal |
| POST | `/proposals/{id}/reject` | admin | Reject proposal |
| GET | `/notifications/deliveries` | admin | List notification deliveries |
| GET | `/notifications/deliveries/{id}` | admin | Read delivery details |
| POST | `/notifications/deliveries/{id}/replay` | operator | Replay one delivery |
| POST | `/notifications/deliveries/replay-failed` | operator | Replay failed deliveries |

Configuration activation audit listing supports `status`, `action`, `revision_id`, `since`, `until`, `limit`, and `offset`. Timestamps must be RFC3339/RFC3339Nano values; `since` must not be later than `until`. The default limit is 100 and the maximum is 1000. This pagination contract is specific to the configuration-audit endpoint.

### Client credentials

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/clients` | admin | List clients |
| POST | `/clients` | admin | Add a client |
| GET | `/clients/{key}` | admin | Get a client |
| PATCH | `/clients/{key}` | admin | Update a client |
| PUT | `/clients/{key}` | admin | Update a client (same handler as PATCH) |
| DELETE | `/clients/{key}` | admin | Remove a client |
| POST | `/clients/{key}/enable` | admin | Enable a client |
| POST | `/clients/{key}/disable` | admin | Disable a client |
| POST | `/clients/{key}/rotate` | admin | Rotate a client key |

Client keys are secrets. The add and rotate handlers can generate keys; responses that contain a newly generated key must be handled as secret material. Use the CLI reference for supported command workflows and request options.

## Request examples

### Read gateway status

```bash
curl --fail --silent --show-error \
  --cacert ./ca.crt \
  --cert ./operator.crt \
  --key ./operator.key \
  --user "$IKET_MANAGEMENT_USER:$IKET_MANAGEMENT_PASSWORD" \
  https://localhost:8443/api/v1/gateway/status
```

The client certificate and key must form a valid client identity trusted by Iket. Avoid passing passwords literally on the command line in production; use a protected credential helper or client that reads secrets from a secure source.

### Create a route

The current handler requires a service name and a route configuration. A route can be supplied under the `route` property:

```http
POST /api/v1/routes
Content-Type: application/json
```

```json
{
  "service_name": "inventory",
  "route": {
    "path": "/api/v1/items",
    "methods": ["GET", "POST"],
    "requireAuth": true,
    "stripPath": false,
    "requireJwt": false,
    "enabled": true
  }
}
```

The handler also accepts the legacy flattened route fields alongside `service_name`, but new clients should use the nested `route` form. A successful response includes `success`, `message`, and `data.route_id`/summary. For a non-mutating validation, append `?dry_run=true` to route create/update. The dry-run option is endpoint-specific; do not assume it applies to other mutations.

Managed configuration changes may accept revision metadata as query parameters: `label`, `note`, and `change_ref`. Whether those fields are required depends on the configured mutation policy and action impact. See [Configuration reload governance](security/configuration-reload-governance.md).

## Response and error formats

Successful handlers do not all use one universal envelope. Some return resource objects or collection maps; others return the common shape:

```json
{
  "success": true,
  "message": "Operation completed",
  "data": {}
}
```

Structured handler errors use:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid request",
    "details": {}
  }
}
```

Authentication and authorization middleware failures may be plain-text HTTP errors rather than the JSON handler envelope. Clients should always inspect the HTTP status and content type before decoding a response body.

Common outcomes include 400 for malformed/invalid input, 401 for invalid Basic Auth or enrollment token credentials, 403 for failed mTLS or authorization, 404 for missing resources, 409 for conflicts or one-time token reuse, and 503 when management authentication is not configured or a dependency is unavailable. The exact status and error code are handler-specific.

## Pagination, rate limiting, and versioning

Do not assume a common pagination contract. The configuration-audit endpoint has documented `limit`/`offset` behavior; other list handlers may return bounded collections or have endpoint-specific filters.

Management API rate limits are not a fixed universal constant in this specification. They depend on the deployed configuration and applicable policies.

The current route prefix is `/api/v1`. A future API version is not implied by the existence of this prefix; only routes actually registered by a release are supported.

## Source of truth and extension guidance

- Route inventory: `pkg/api/management_routing.go`.
- Permission declarations and minimum roles: `pkg/api/management_route_policy.go`.
- Authentication, RBAC, and enforcement: `pkg/api/management_security.go`.
- Handler-specific payloads and validation: the handler implementation for each route.

Every core route must have an explicit permission entry and pass startup route-policy validation. Extensions must register through `RegisterManagementRouteWithPermission`; do not register raw management routes. Update this document and the security contract whenever the route table or permission map changes.
