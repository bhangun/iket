# Management route permissions

Iket management endpoints use explicit permission declarations keyed by HTTP
method and Gorilla Mux path template. There is no default permission based on
HTTP method or URL prefix. An endpoint without a declaration is denied.

## Role model

| Role | Effective access |
| --- | --- |
| viewer | Read-only gateway and proposal views |
| operator | Viewer access plus operational mutations |
| admin | All management permissions |

A user with no role assignment is denied when RBAC is configured. Legacy
installations with no role map retain the existing authenticated-admin
compatibility behavior.

## Permission minimums

The permission-to-role mapping is explicit in
`managementPermissionMinimumRole`. The complete current minimums are:

| Permission | Minimum role | Typical endpoint family |
| --- | --- | --- |
| `gateway.read` | viewer | Status, capabilities, telemetry, route/service inventory, limit and policy diagnostics, system metrics, status/metrics WebSockets |
| `proposals.read` | viewer | Proposal inventory, details, verification, readiness, blocked explanations, canary inspection |
| `gateway.operate` | operator | Gateway reload, route/service mutations, alert notifications, incident acknowledge/snooze |
| `proposals.manage` | operator | Queue digest and canary advance/reconcile/expand/complete |
| `notifications.manage` | operator | Replay one or more notification deliveries |
| `gateway.config.read`, `gateway.config.write` | admin | Configuration read/write and self-test |
| `plugins.manage` | admin | Plugin inventory, health, status, configuration and lifecycle |
| `clients.manage` | admin | Client credential lifecycle |
| `certificates.manage` | admin | Managed certificates |
| `enrollment.manage` | admin | Enrollment-token lifecycle |
| `backup.manage` | admin | Backup create/list/restore |
| `revisions.read`, `revisions.restore` | admin | Configuration revision inspection and restore |
| `audit.read` | admin | Configuration activation audit and integrity verification |
| `logs.read` | admin | Recent logs, SSE log stream, and log WebSocket |
| `notifications.read` | admin | Notification delivery inventory and details |
| `proposals.approve` | admin | Proposal approve/apply/promote/reject and queue approve/apply |

This distinction matters: operator is not a general write role. It receives
only the operational permissions listed above; sensitive configuration,
credentials, logs, audit, backups, revision restore, and approval operations
remain admin-only.

## Extension routes

Management route extensions must use the exported
`api.RegisterManagementRouteWithPermission` helper instead of raw
`router.HandleFunc(...).Methods(...)` registration:

```go
api.RegisterManagementRouteWithPermission(
    router,
    http.MethodGet,
    "/enterprise/status",
    "gateway.read",
    handler,
)
```

The helper registers the permission as route metadata. Only the permission
keys declared in `managementPermissionMinimumRole` are accepted. Extensions
that register raw routes remain unclassified and cause startup validation to
fail.

## Startup validation

The gateway validates the complete management route table immediately after
route registration via `api.ValidateManagementRoutePolicies`. Adding a core
endpoint requires an exact entry in `managementEndpointPermissions`; adding
an extension endpoint requires the helper above. Keep validation in startup
and in tests so missing or unknown policy declarations cannot silently ship.
