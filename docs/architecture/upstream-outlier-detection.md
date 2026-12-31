# Upstream latency outlier detection

Iket can temporarily remove a consistently slow backend from route-scoped upstream candidate selection. This mechanism is independent of circuit breaking and active health probes: latency outlier state does not open or close a circuit and does not change probe health.

## Configuration

The upstream proxy plugin accepts:

| Setting | Type | Default | Meaning |
| --- | --- | --- | --- |
| `outlier_latency_threshold` | duration | `0` (disabled) | A completed upstream response is slow when its measured duration is greater than or equal to this threshold. |
| `outlier_consecutive_slow_responses` | integer | `3` | Consecutive slow completed responses required to exclude a backend. |
| `outlier_cooldown` | duration | `30s` | How long an excluded backend is skipped before it becomes eligible again. |

Example:

```yaml
plugins:
  upstream_proxy:
    outlier_latency_threshold: 750ms
    outlier_consecutive_slow_responses: 3
    outlier_cooldown: 30s
```

The threshold defaults to zero, so existing deployments retain their previous selection behavior unless detection is explicitly enabled. The consecutive-response count must be positive. When detection is enabled, cooldown must be positive.

## Measurement and selection semantics

- Measurements are taken around an individual backend proxy attempt, not the whole route request. The duration includes response-body transfer, so thresholds should account for payload size and streaming workloads; it is not a pure time-to-first-byte metric.
- Only completed upstream responses contribute observations. Canceled requests, transport failures, and local admission rejections are excluded.
- HTTP responses, including server-error responses, are completed response observations; circuit-breaker outcome handling remains separate.
- The comparison is inclusive: duration equal to the configured threshold is slow.
- A fast completed response resets the consecutive-slow counter.
- Reaching the configured consecutive-slow count starts the cooldown. Expired exclusions are cleared lazily during selection or diagnostics; no background timer is required.
- Protocol upgrades are excluded because their proxy call can span the lifetime of a long-lived stream and is not a meaningful request-latency sample.

## Bounded state and lifecycle

The runtime-independent `backendpool.OutlierRegistry` stores at most 32 latency samples per backend and at most 4096 backend states. It is reconciled from the complete compiled backend set. Removed backends are retired; a stable ID whose endpoint changes receives fresh outlier state. State is keyed by stable backend ID and validated against the active endpoint, never inferred from a URL alone.

The upstream proxy diagnostics include bounded sample counts, last and average latency, consecutive slow responses, exclusion state, and exclusion expiry. The warning code `upstream_backend_latency_outliers_excluded` indicates at least one currently excluded backend. Backend IDs are logical configuration identities; endpoint authorities and credentials are not exposed.

## Operational guidance

Start with a conservative threshold based on observed service latency and enable the feature for a limited route/backend set. Tune threshold and cooldown against normal traffic variance, request type, and tail latency. Do not use this mechanism as a substitute for active probes, circuit breakers, request timeouts, or service-level monitoring.
