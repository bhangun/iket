# Runtime telemetry contract

The phase-based runtime owns operational telemetry. Management APIs and runtime
phases consume the shared `pkg/core/telemetry` package; they must not depend on
the legacy `pkg/core/gateway` implementation.

## Recorder guarantees

- Concurrent `Record` and `Snapshot` calls are safe.
- Event history is bounded. The oldest event is overwritten when capacity is
  reached, while lifetime totals and per-kind counters continue increasing.
- Snapshots are copies, ordered oldest-to-newest, and safe for callers to mutate.
- A time-filtered snapshot filters retained events only; aggregate counters
  remain lifetime counters.
- Non-positive capacity selects a default capacity of 10,000 events.

## Event dimensions and data handling

Events currently support request, rate-limit, policy, shadow, and backend kinds.
The common event shape uses stable service/route identifiers and bounded
operational values. Producers must not record credentials, authorization
headers, raw client identifiers, raw rate-limit bucket keys, request bodies,
or arbitrary untrusted values. If a future use case needs richer dimensions,
add an explicitly reviewed, low-cardinality field rather than an open-ended
attributes map.

## Integration status

The phase-based `runtime.Gateway` owns a recorder and exposes
`RecordTelemetryEvent` and `TelemetrySnapshot`. Its HTTP access-log middleware
records request outcome, status code, duration, and—when a compiled route
matches—its stable service name and route ID. It intentionally does not copy
raw URL paths, query strings, client addresses, or request identifiers into
telemetry events.

The HTTP middleware now injects the runtime-owned recorder into each engine
execution context. The built-in rate-limit plugin records allowed/limited
outcomes, and the OPA policy plugin records allowed/denied/evaluation-error
outcomes, including evaluation duration. Cached OPA decisions are recorded as
policy decisions with zero evaluation duration. Event dimensions contain the
stable route ID and bounded reason/outcome values only; bucket keys, client
identifiers, policy input, and policy-provided reason text are excluded.

Recorder failures are best-effort and do not alter request execution.

## Management summaries

The management API exposes read-only request, rate-limit, and policy summaries.
Request summaries include outcome and status-code counts, aggregate latency,
and per-service/route counts with error and latency statistics. Requests that
do not match a compiled service route remain included in global totals but are
not assigned to a fabricated route bucket.

All summaries are derived from bounded retained event history. A `since`
filter narrows that retained history; it cannot recover overwritten events.
These APIs are not durable or lifetime accounting systems.

## Remaining integration sequence

1. Instrument shadow evaluation and backend selection/health paths using
   bounded, stable operational dimensions.
2. Add management summaries for shadow and backend events once their producer
   semantics are defined and tested.
3. Move alert aggregation and notification lifecycle state to dedicated
   services consuming the same event contract.
4. Retire legacy gateway telemetry only after equivalent runtime behavior and
   API compatibility tests are in place.
