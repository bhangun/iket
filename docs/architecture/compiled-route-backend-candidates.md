# Compiled route backend candidates

Route configuration may provide a backend list when an individual route needs
more than the service-wide upstream host.

```yaml
services:
  - name: catalog
    routes:
      - name: list-items
        path: /items
        methods: [GET]
        backend:
          - id: catalog-primary
            host: http://catalog-a.internal
            weight: 3
            failureThreshold: 5
            cooldown: 30s
            halfOpenMaxRequests: 2
            recoverySuccessThreshold: 3
            healthCheckPath: /readyz
            healthInterval: 10s
            healthTimeout: 2s
          - id: catalog-secondary
            host: http://catalog-b.internal
            weight: 1
```

## Identity and validation

- Each backend in a multi-backend route must have a unique, explicit `id`.
- Each backend must provide its own `host` endpoint.
- IDs are logical identities. Do not derive them from hostnames or URLs; endpoint
  rotation must not reset backend health or selection state. IDs are unique
  across distinct backend endpoints in the compiled gateway; reusing an ID for
  the same endpoint across routes intentionally shares health and scheduling state.
- A zero or omitted weight defaults to 1. Negative weights are rejected.
- A route is limited to 128 backend candidates to bound selection, health-permit
  acquisition, and failover work on the request path.
- A service-wide `host` remains required by the current runtime as the
  compatibility upstream; routes without candidates continue to use it.
- A single configured backend may omit its ID and host to use a deterministic
  route-scoped ID and the service host for compatibility.

## Runtime boundary

The compiler retains candidates as runtime-neutral
`backendpool.Backend` descriptors on `CompiledRoute`. HTTP middleware publishes
a defensive copy in the execution state key `upstream_backends`. This keeps
upstream plugins independent of compiler and configuration package types.

## Active proxy behavior

The active upstream proxy consumes `upstream_backends` when present:

- Smooth weighted round-robin selects among candidates whose health permits can
  be acquired. Open circuits and exhausted half-open permits are excluded.
- A final 5xx response or transport failure marks that backend as failed and
  allows the proxy to try another eligible candidate only for idempotent HTTP
  methods with a replayable body (or no body). POST/PATCH and one-shot request
  bodies are never replayed across backends. Each candidate response is
  buffered up to 64 KiB before it is exposed, so small intermediate failures
  are not sent to the client. Larger or flushed responses are committed and
  disable failover to avoid retaining unbounded response bodies.
- If every candidate is circuit-open, the gateway returns `503 Service
  Unavailable` with `Retry-After: 1`. If all candidates were attempted and
  failed, the final backend response is returned.
- HTTP upgrades select one healthy backend without response-buffered failover,
  preserving the existing hijack/upgrade path.
- Routes without `upstream_backends` retain the existing single
  `upstream_url` behavior.

The proxy health policy is process-local and configurable through upstream
plugin settings:

| Setting | Default | Meaning |
|---|---:|---|
| `backend_health_failure_threshold` | `3` | Consecutive failures before opening a circuit |
| `backend_health_cooldown` | `15s` | Time before a circuit can enter half-open |
| `backend_health_half_open_max_requests` | `1` | Concurrent half-open requests |
| `backend_health_recovery_success_threshold` | `2` | Consecutive half-open successes to close |

These settings are defaults for the plugin's backend registry. A route backend may
override individual circuit fields with `failureThreshold`, `cooldown`,
`halfOpenMaxRequests`, and `recoverySuccessThreshold`. Omitted or zero numeric
values and an omitted cooldown inherit the plugin default; a configured cooldown
must be a positive Go duration (for example, `30s` or `1m`). Negative numeric
values and invalid/non-positive cooldowns are rejected during compilation.

Per-backend circuit overrides affect request-driven circuit admission and
outcomes. Active HTTP probes are enabled by setting `healthCheckPath`; the path
must be origin-relative (for example, `/readyz`) and cannot contain a scheme,
host, query, or fragment. `healthInterval` defaults to `10s` and must be at
least `1s`; `healthTimeout` defaults to `2s` and must be positive and shorter
than the interval. Supplying an interval or timeout without a path is rejected.

Circuit membership and active-probe registrations are reconciled from the complete
compiled backend set before that configuration is atomically published. The runtime
invokes the upstream plugin through a narrow optional reconciliation contract; it
does not import upstream implementation types or create a plugin solely for
reconciliation. Circuit membership includes backends without active probes; the
probe checker independently filters to backends that configure `healthCheckPath`.
Removed backends are evicted, freeing the bounded registry. Stale requests that
attempt to use a backend removed by the active configuration are rejected. Once
a registry is managed by reconciliation, request admission and completion must
use endpoint-aware backend permits; ID-only legacy health methods fail closed so
an old route snapshot cannot update a replacement endpoint.
Endpoint changes retire and reinitialize circuit state. Registry-wide monotonic
generations fence late request permits across removal/re-addition and endpoint
rotation. Probe-definition changes independently reset probe eligibility and use
generation fencing so an old in-flight probe cannot update the replacement backend.
Probe registration remains lazy when the upstream plugin has not yet been
created: the first request that reaches a configured route registers its
backends and starts the plugin scheduler. A configured backend is
not eligible for traffic until its first successful probe, so that first request
may receive 503 while the initial probes complete. Probes use GET, accept only
2xx responses, and do not follow redirects. The probe sends no application
credentials or custom headers, so the configured health endpoint must be
reachable without authentication using the plugin's transport.
A failed probe immediately removes that backend from selection; a later
successful probe makes it probe-eligible again. Request-driven circuit state
remains independent: an open circuit still observes its cooldown and half-open
recovery rules after probe recovery.

The upstream plugin owns one scheduler per instance, with at most 16 concurrent
probes, at most 4096 tracked probe identities, and at most 4096 circuit
identities. Probe requests have their own timeout, share the plugin's HTTP transport, bypass data-plane concurrency
admission, and are cancelled and joined during plugin shutdown. Reusing a
backend ID across routes requires identical endpoint and active probe settings.
Backend health and probe observations are process-local and are not persisted or
distributed. Outlier latency detection remains unimplemented.


## Backend health diagnostics

The upstream plugin's management diagnostics expose active-probe and request-driven circuit signals independently. Each configured backend entry is keyed by its stable logical backend ID and contains:

- Probe state (`unknown`, `healthy`, or `unhealthy`), in-flight status, last check/success/failure timestamps, last state-transition timestamp, and consecutive success/failure counts.
- Circuit state (`closed`, `open`, or `half_open`), consecutive outcome counts, half-open in-flight count, and the circuit cooldown deadline.

A successful active probe does not close an open request circuit. The circuit must still pass its own cooldown and half-open recovery policy. Conversely, a healthy request circuit does not override a failed active probe. Consumers must not collapse these signals into one health boolean.

Diagnostics contain stable backend IDs and fixed error codes only. They never include endpoint authorities, credentials, or raw network errors. Aggregate counts are provided separately from per-backend details. Probe and circuit observations remain process-local and are not durable history.


Configuration reload reconciles complete circuit membership and probe registrations before publishing the new compiled configuration. Invalid or over-capacity desired sets reject the reload, leaving the active compiled configuration unchanged. Reconciliation is also applied on rollback. Circuit and probe state are process-local; a process restart begins with closed request circuits and unknown probe state, requiring fresh successful checks for probe-gated backends.
