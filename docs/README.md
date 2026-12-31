# Iket documentation

This directory contains the source documentation maintained alongside the Iket implementation. Start with the guide that matches the task:

## Operators

- [Installation](INSTALL.md) — host and Docker setup, generated deployment scaffolds, and initial configuration.
- [Production operations](README-PRODUCTION.md) — security posture, remote administration, recovery, observability, and readiness checks.
- [CLI commands](CLI_COMMANDS.md) — command families and operational syntax.
- [Management API specification](API_SPECIFICATION.md) — registered REST route inventory, minimum RBAC roles, transport security, and representative request contracts.
- [Management API integration](MANAGEMENT_API_INTEGRATION.md) — secure integration patterns for external clients and dashboards.
- [API key management](API_KEY_MANAGEMENT.md) — API-key lifecycle and usage.
- [Configuration storage](CONFIG_STORAGE.md) — storage modes and persistence behavior.

## Security

- [Secure bootstrap](security/secure-bootstrap.md) — management credential requirements and fail-closed startup; see the production guide for the current CLI scaffold password/file-permission caveat.
- [Management RBAC](security/management-rbac.md) — viewer, operator, and admin roles.
- [Management route permissions](security/management-route-permissions.md) — explicit method/route policy declarations and startup validation.
- [Certificate enrollment hardening](security/enrollment-hardening.md) — one-time enrollment tokens, storage, and multi-replica constraints.
- [Enrollment ingress rate limiting](security/enrollment-ingress-rate-limiting.md) — reverse-proxy rate limits and network isolation for the separate enrollment listener.
- [CORS for management](security/management-cors.md)
- [Configuration revisions](security/configuration-revisions.md)
- [Configuration reload governance](security/configuration-reload-governance.md)
- [Transactional configuration writes](security/transactional-config-writes.md)
- [Audit archival](security/audit-archival.md), [integrity](security/audit-archive-integrity.md), [checkpoints](security/audit-archive-checkpoints.md), and [S3 archival](security/audit-archival-s3.md).

## Architecture and integrations

- [Repository structure](structure.md)
- [Architecture skeleton](skeleton.md)
- [Management runtime contract](architecture/management-runtime-contract.md)
- [Upstream admission](architecture/upstream-admission.md)
- [Upstream retry contract](architecture/upstream-retry-contract.md)
- [Upstream latency outlier detection](architecture/upstream-outlier-detection.md)
- [Telemetry runtime contract](telemetry-runtime-contract.md)
- [Numou identity machine-token integration](integrations/NUMOU-IDENTITY-MACHINE-TOKEN.md)

## Plugin developers

- [Plugin quickstart](PLUGIN_QUICKSTART.md)
- [Plugin development](PLUGIN_DEVELOPMENT.md)
- [Plugin examples](PLUGIN_EXAMPLES.md)

## Documentation maintenance

Treat implementation, tests, CLI help, generated configuration, and docs as one contract. When a behavior changes, update the relevant operator guide and security/architecture contract in the same change. Do not document a capability as available merely because a legacy implementation or test fixture contains it; document the active runtime behavior and its explicit limitations.
