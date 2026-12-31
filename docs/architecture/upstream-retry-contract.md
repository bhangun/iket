# Upstream Proxy Retry Contract

Iket retries are a resilience mechanism, not a general-purpose request replay facility. They must not duplicate non-idempotent operations or allow a retry policy to consume unbounded memory, time, or upstream capacity.

## Retry eligibility

Automatic retries are limited to HTTP methods with idempotent semantics:

- GET
- HEAD
- OPTIONS
- TRACE
- PUT
- DELETE

POST, PATCH, CONNECT, and unknown methods are not retried automatically. A replayable request body is not sufficient evidence that repeating the operation is safe. If a future API supports application-defined idempotency keys, that must be an explicit, separately reviewed contract.

The request body must also be replayable. A bodyless request (including Go's http.NoBody) is replay-safe. When a non-empty body exists but the request has no GetBody function, Iket makes only one attempt.

## Bounds

- Configured retries are capped at five (six total attempts including the first request).
- Negative retry counts fail the request rather than producing a zero-attempt loop.
- Retry backoff is exponential, starts at 100 ms, and is bounded by the retry-count cap.
- Each attempt buffers at most 1 MiB of response data while deciding whether to retry.
- If a response exceeds the buffer limit, Iket commits the buffered prefix and streams the remainder. That response is not retried.
- An explicit response flush commits the response and disables retries for that attempt.

The response buffer is per in-flight request. The 1 MiB limit is not a global memory budget; operators should still size concurrency limits and process memory for expected traffic.

## Streaming and protocol upgrades

- The retry response writer must preserve http.Flusher behavior. A flush commits the buffered response before forwarding the flush, after which retries are disabled.
- The retry response writer must preserve http.Hijacker for HTTP protocol upgrades. It delegates connection ownership directly and does not commit an ordinary HTTP response before the upgrade handshake is written to the hijacked connection.
- Request sanitization must preserve the Upgrade protocol token until httputil.ReverseProxy has identified the upgrade. Restore Connection: Upgrade and Upgrade inside the ReverseProxy Director, after its request-header sanitization.
- For a 101 Switching Protocols response, ModifyResponse must preserve Connection and Upgrade so ReverseProxy can validate and forward the handshake. It may still remove unrelated hop-by-hop response headers.
- Validate both directions through a real HTTP server/client integration test (for example, a WebSocket echo), not only a mock response-writer unit test.

## Configuration reload and transport lifecycle

- Proxy configuration reads and transport replacement are synchronized.
- Each request captures the active transport when its reverse proxy is constructed. A concurrent reload affects newly created requests; an in-flight request may finish using the transport it already captured.
- Replacing a transport closes idle connections on the retired transport only. Active requests are not intentionally interrupted by a reload.
- Retry count and retryable status policy are snapshotted for the duration of an individual request so a reload cannot change its retry budget halfway through that request.
- Shutdown closes idle connections on the active transport. The runtime must stop accepting new work and drain in-flight requests before plugin teardown if graceful shutdown is required.

## Connection pool limits

The proxy uses one reusable Go HTTP transport per plugin instance. Pool limits are applied per upstream host:

| Setting | Default | Accepted range | Meaning |
| --- | ---: | ---: | --- |
| `max_idle_conns` | `100` | 1–10000 | Maximum idle connections retained across all hosts |
| `max_idle_conns_per_host` | `10` | 1–1000 | Maximum idle connections retained for one host |
| `max_conns_per_host` | `100` | 1–10000 | Maximum total connections per host, including dialing, active, and idle connections |
| `idle_conn_timeout` | `90s` | positive, at most 10m | How long an idle connection may remain pooled |

The total connection limit is enforced by Go's `http.Transport`; requests that exceed a host's limit wait for a connection slot and remain bounded by `request_timeout`. The idle connection cap is global to the transport, while the per-host limits apply independently to each upstream origin. These are per-plugin-instance limits, not a process-wide admission-control budget. If an installation configures many distinct upstream hosts or many proxy instances, it must still size overall request concurrency and file-descriptor limits.

Example:

```yaml
plugins:
  upstream_proxy:
    max_idle_conns: 200
    max_idle_conns_per_host: 20
    max_conns_per_host: 100
    idle_conn_timeout: 90s
```

Values are validated before transport replacement. Invalid pool settings fail initialization rather than silently converting fractional, negative, or excessively large values. A config reload creates a replacement transport and closes idle connections on the retired transport; active requests already using the previous transport may complete.

## Connection observations

The proxy attaches a bounded `httptrace.ClientTrace` to each upstream attempt and exposes cumulative, process-local observations through the plugin's `GetStats()` result under `transport_observations`:

- `connections_new_total` and `connections_reused_total` count connections returned by `GotConn`, classified by Go's `GotConnInfo.Reused`.
- `connect_attempts_total`, `connect_succeeded_total`, and `connect_failed_total` count dial callbacks.
- `tls_handshakes_total` and `tls_handshake_failed_total` count completed TLS handshake callbacks.
- `connection_acquisitions_total` counts `GotConn` callbacks.
- `connection_acquire_duration_ns_total` accumulates time between `GetConn` and `GotConn`; divide by acquisitions for a lifetime mean.

Counters are cumulative for the lifetime of one plugin instance and include retry attempts. They are not reset by config reload. These observations do not expose active/idle pool occupancy: Go's `http.Transport` does not provide a supported public API for exact pool counts. Do not infer pool occupancy from reuse counters. The counters are suitable for operational diagnostics and later Prometheus export, but are not yet a Prometheus collector.

## Upstream timeout policy

The upstream proxy exposes independent, positive duration settings:

| Setting | Default | Scope |
| --- | --- | --- |
| `request_timeout` | `30s` | Total plugin execution budget, including upstream I/O and retry backoff |
| `connect_timeout` | `10s` | Establishing a new upstream connection |
| `tls_handshake_timeout` | `10s` | TLS handshake on a new TLS connection |
| `response_header_timeout` | `30s` | Waiting for upstream response headers after the request is written |

Use Go duration strings such as `750ms`, `5s`, or `1m`. Each value must be greater than zero and no greater than `10m`. Connection and TLS settings apply when a new connection is needed; pooled connection reuse does not repeat those phases. Example:

```yaml
plugins:
  upstream_proxy:
    enabled: true
    request_timeout: 30s
    connect_timeout: 5s
    tls_handshake_timeout: 5s
    response_header_timeout: 10s
```


The legacy numeric `timeout` setting remains supported as seconds. It sets both `request_timeout` and `response_header_timeout`; explicitly supplied new settings override the corresponding legacy value. This preserves existing deployments while allowing operators to tune the phases independently.

The request timeout is exposed through the plugin's existing `Timeout()` contract. The proxy binds each upstream attempt to the engine execution context, so the engine's plugin deadline cancels transport I/O and retry backoff rather than merely stopping the engine's wait.

## Cancellation and errors

The original request context is propagated to every attempt and to the backoff wait. A canceled request stops before another attempt. If cancellation occurs while an upstream attempt is in progress, Iket returns the context error without committing the reverse proxy's synthetic transport-error response as a misleading 502. Upstream transport failures are translated by the reverse proxy into a gateway-owned HTTP 502 response. If that response is committed successfully, proxy execution returns normally: the HTTP status and bounded telemetry represent the upstream failure, rather than reporting a second plugin execution error after the client has already received a response.

Errors that prevent a response from being produced or committed (for example, request cancellation, request replay setup failure, or response-writer failure) remain execution errors.

Retry decisions are made before committing a buffered response. Once a response has been committed or streamed, no further attempt is allowed. Backend failover follows the same replay-safety rule: it is limited to idempotent methods with a replayable body (or no body). A replayable POST is still not automatically failover-safe; the proxy does not repeat non-idempotent operations against another backend.

## Security and observability

- Do not retry non-idempotent methods solely because their bodies can be replayed.
- Do not log request bodies, authorization headers, credentials, or idempotency material.
- Keep retry telemetry low-cardinality; never add full upstream URLs or raw transport errors as dimensions.
- Retry policy must not perform database, control-plane, or other network lookups on the proxy hot path.

## Validation

Focused tests should cover retryable status recovery, exhausted retries, one-shot body handling, bodyless retries, replayable POST rejection, response-buffer overflow, method classification, retry-count bounds, transport failures translated to gateway responses, cancellation during upstream I/O and backoff, response flushing, and end-to-end protocol upgrades. Run:

```bash
go test ./pkg/plugin/builtin/upstream
go test ./...
```


### Protocol upgrade header ordering

Go's `httputil.ReverseProxy` removes hop-by-hop headers before invoking its legacy `Director`. The proxy therefore restores the negotiated `Connection: Upgrade` and `Upgrade` headers inside the Director, after the standard sanitization step. Restoring them only on the request before `ServeHTTP` is insufficient and causes WebSocket handshakes to be forwarded as ordinary HTTP requests. The end-to-end WebSocket echo test guards this ordering.
