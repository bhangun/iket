# Runtime upstream admission control

Iket applies a process-local admission limit to matched proxy routes before executing the request pipeline.

## Configuration

Set `server.maxInFlightRequests` to bound the number of concurrently executing proxy requests in one gateway process:

```yaml
server:
  port: 8080
  maxInFlightRequests: 1000
```

If omitted or set to zero, Iket uses 1000. Valid explicit values are 1–100000; negative and larger values fail configuration validation.

## Overload behavior

Admission is non-blocking. When the process reaches its limit, new proxy requests receive HTTP 503 with `Retry-After: 1`. Iket deliberately does not queue requests in memory: an unbounded waiter queue would retain request bodies, goroutines, and connection state while the gateway is already saturated.

Health, readiness, metrics, and management routes are registered outside the proxy fallback handler and remain available during proxy saturation.

The budget covers the matched proxy route's full execution pipeline, not just the upstream socket. It is independent of `max_conns_per_host`, which limits connections in each upstream proxy transport.

## Graceful shutdown

Shutdown first closes the admission gate. Existing requests retain their leases and may complete. The HTTP server then stops accepting new connections and waits for active handlers. The graceful wait is bounded to 30 seconds when the caller does not supply a deadline; after that, the server is force-closed.

Each Gateway runtime instance enforces its own limit (normally one instance per process). Multiple Gateway instances in one process do not share this budget, and replicas do not share a distributed cluster-wide quota. Operators should size the per-replica value together with replica count, upstream connection limits, CPU, memory, and file-descriptor capacity.


## Per-upstream bulkheads

The upstream proxy plugin also applies a separate, non-blocking concurrency limit per normalized upstream authority (host and port). Configure it in the upstream proxy plugin settings:

```yaml
plugins:
  - name: upstream_proxy
    config:
      max_in_flight_per_host: 100
```

The default is 100; valid values are 1–10000. This limit covers the complete proxy operation, including retries and retry backoff. When one authority reaches its limit, only new requests to that authority are rejected with HTTP 503 and `Retry-After: 1`; requests to other authorities can continue, subject to the gateway-wide admission limit.

The per-plugin host registry is bounded to 1024 simultaneously active authorities. Idle entries are removed when their last lease is released. If that bound is reached, a new authority is rejected rather than expanding memory without limit. Authorities come from configured upstream targets, not request headers. The counters are local to one upstream proxy plugin instance and are not distributed across replicas.

This is fail-fast bulkhead isolation, not a queued fair scheduler: there is no waiter queue and therefore no queue-wait latency or starvation guarantee. The aggregate operational snapshot exposes configured limit, active leases, tracked authorities, and rejected admissions without exposing hostnames.


## Admission diagnostics

The upstream proxy implements the plugin diagnostics contract. The existing plugin detail and status management responses expose an aggregate snapshot containing:

- configured per-authority concurrency limit, current active leases, and active tracked-authority count
- cumulative rejected admissions split into per-authority saturation, bounded-registry exhaustion, and invalid/empty authority
- bounded transport observations (new/reused connections, dial/TLS outcomes, and connection-acquisition duration)

Diagnostic status is `saturated` while active leases meet or exceed the configured limit, `degraded` after rejections have been observed, and `healthy` otherwise. Warning codes are stable machine-readable values. These counters are process-local and cumulative for the plugin instance; they are not per-host breakdowns, durable totals, or cluster-wide values. Hostnames, URLs, request identifiers, and raw transport errors are never included.


## Gateway-wide admission diagnostics

The authenticated management endpoint `GET /api/v1/gateway/admission` returns a point-in-time snapshot of the runtime-wide proxy admission gate. It includes the configured limit, current in-flight leases, currently available slots, drain state, and cumulative accepted/capacity-rejected/drain-rejected totals.

The status is `healthy`, `saturated`, `draining`, or `unavailable`. Stable warning codes distinguish current saturation and drain state from historical rejection observations. The counters are protected by the limiter's admission mutex, so each snapshot is internally consistent. This adds no telemetry recorder writes, allocations, or network calls to the request admission path beyond incrementing the corresponding bounded counters under the existing lock.

The snapshot is local to one Gateway runtime instance and is not durable or cluster-wide. It contains no per-request, per-route, client, or upstream identifiers. Management access is governed by the existing `gateway.read` permission.


## Prometheus admission metrics

The runtime's existing /metrics endpoint exports gateway-wide admission metrics from the same limiter snapshot as the management diagnostics endpoint:

- gateway_admission_limit, gateway_admission_in_flight, and gateway_admission_available are point-in-time gauges.
- gateway_admission_draining is a 0/1 gauge.
- gateway_admission_status{status="healthy|saturated|draining|unavailable"} is a one-hot status gauge with a fixed label set.
- gateway_admission_accepted_total, gateway_admission_rejected_capacity_total, and gateway_admission_rejected_draining_total are cumulative counters.

The metrics are refreshed when /metrics is scraped, so gauge values represent the latest scrape-time snapshot. Counter deltas are applied exactly once per observed snapshot; if a runtime limiter is replaced and its cumulative values restart lower, the exported Prometheus counters remain monotonic. Metrics are process-local. No route, host, client, tenant, request, or error labels are added.


## Upstream proxy Prometheus metrics

The runtime `/metrics` scrape also publishes aggregate metrics for an already-created `upstream_proxy` plugin instance. Scraping never creates or initializes a plugin.

- `gateway_upstream_admission_limit`, `gateway_upstream_admission_in_flight`, and `gateway_upstream_admission_tracked_authorities` expose the per-plugin bulkhead snapshot.
- `gateway_upstream_admission_rejected_total{reason="capacity|registry_capacity|invalid_authority"}` separates the bounded rejection classes.
- `gateway_upstream_connections_total{result="reused|new"}`, `gateway_upstream_connects_total{result="succeeded|failed"}`, and `gateway_upstream_tls_handshakes_total{result="succeeded|failed"}` expose transport outcomes.
- `gateway_upstream_connection_acquisitions_total` and `gateway_upstream_connection_acquire_duration_seconds_total` expose aggregate connection acquisition count and cumulative duration.

All labels are fixed enums. No hostnames, URLs, route IDs, tenants, clients, request IDs, or raw errors are exported. Counters are plugin-instance-local cumulative observations translated to Prometheus deltas; they remain monotonic if the plugin instance is replaced and its local counters restart. Gauges refresh at scrape time. The Go HTTP transport does not expose exact idle/active pool occupancy, so Iket does not claim to measure it.
