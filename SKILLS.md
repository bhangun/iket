# Iket Skills

This file catalogs repo-specific working skills for agents operating inside the Iket codebase.

It is intentionally lightweight and follows the spirit of [skills.md](https://skills.md):
- keep the local contract thin
- describe when a skill should be used
- keep only the relevant instructions in context
- prefer concrete workflows and validation steps over long explanations

## Remote Skill Model

If an agent is connected to `skills.md`, treat that as a remote skill registry:
- discover skills remotely
- load only the selected skill contract
- keep local repo state focused on code, tests, and generated artifacts
- do not copy unrelated skill source into this repository

For this repo, `SKILLS.md` is the local routing layer that tells an agent which Iket-specific workflow to apply.

## Skill: Local Server Lifecycle

Use this when touching:
- `cmd/iket/main.go`
- `cmd/iket-cli/run.go`
- first-run scaffold generation
- `iket server run`
- daemon/log/pid behavior
- scaffold backup or restore flows

Checklist:
- keep plain `iket server run` file-backed by default
- keep `--database` as explicit opt-in
- keep scaffold-local defaults under `config/`, `docker-compose.yaml`, and `logs/`
- verify `--log-dir` / `--pid-dir` overrides still work
- verify restore preview, confirmation, and `--force` behavior
- update CLI docs when user-facing flags or defaults change

## Skill: Routing Rewrite Work

Use this when touching:
- `pkg/core/gateway/rewrite.go`
- route matching
- `url_pattern`
- `stripPath`
- `service.base_path`
- `simulate`

Checklist:
- verify mux vars are used consistently
- test `stripPath=true/false`
- test `{rest:.*}` routes
- test joined upstream paths for double-slash regressions
- verify CLI simulation and management self-test still agree

## Skill: Remote Admin TLS Work

Use this when touching:
- TLS bootstrap
- cert generation/import
- `setup docker`
- enrollment
- context verification

Checklist:
- distinguish server cert problems from client cert problems
- distinguish server Docker `./certs` from local `~/.iket/certs`
- verify SAN behavior for remote host/IP access
- verify enrollment token expiry, one-time redemption, and revocation behavior
- verify the active-to-consumed record transition is atomic across processes sharing the token directory
- never log enrollment token secrets, CSR private keys, or CA private keys
- require absolute HTTPS enrollment and resulting management URLs; reject HTTP, URL userinfo, and fragments
- disable redirects for enrollment and mTLS management clients so tokens and client identities cannot be forwarded
- apply a bounded enrollment timeout and response-body limit
- explicitly enforce `0600` on managed client private keys and `0700` on managed context directories, including pre-existing paths
- expose local certificate health (CA/client validity, key-pair match, client-auth chain verification, expiry warning window) without claiming it checks remote trust or revocation
- enforce bounded enrollment request bodies and document edge rate limiting
- update install and security architecture docs when behavior changes
- improve CLI errors if the likely operator fix is obvious

## Skill: Docker Operator UX Work

Use this when touching:
- `cmd/iket-cli/docker_init.go`
- prebuilt compose flow
- `.env` defaults
- permissions troubleshooting

Checklist:
- update scaffold templates
- update `server doctor`
- update install docs
- think about bind-mount ownership
- think about first-boot TLS bootstrap behavior
- keep container and host paths easy to reason about

## Skill: Config Storage Work

Use this when touching:
- `pkg/config/postgres_provider.go`
- `pkg/config/sqlite_provider.go`
- `pkg/config/mirroring_provider.go`
- early config parsing in `cmd/iket/main.go`

Checklist:
- verify env expansion for early startup paths
- verify bootstrap-from-file still works
- verify provider defaults match docs and scaffolds
- verify migration/version behavior
- ensure CLI push/pull assumptions still hold
- keep local-first defaults and explicit database opt-in aligned

## Skill: CLI and Admin Surface Work

Use this when touching:
- `cmd/iket-cli/*`
- management API parity
- route/service CRUD
- logs/list/tail
- proposal/canary/admin ergonomics

Checklist:
- prefer clear operator-facing errors over generic failures
- keep command behavior aligned with management API reality
- if adding a server feature, ask whether CLI exposure is needed too
- avoid shorthand collisions with global flags
- if a feature is safe or read-only, keep strict-mode behavior reasonable

## Skill: Production-Like Docker Debugging

Use this when the user is debugging a remote or Docker deployment.

Checklist:
- avoid hand-wavy advice
- ask for or infer exact mounted paths
- verify the live config inside the container
- verify actual generated cert files
- verify actual image/date when behavior differs by machine
- prefer concrete commands the operator can paste

## Minimal Debug Ladder

When a report sounds ambiguous, use this order:
1. Verify running image/version
2. Verify mounted config inside the container
3. Verify generated cert files inside the container
4. Verify ownership and permissions on host bind mounts
5. Verify live endpoint behavior from the actual client URL

## Skill: Phase Runtime Management API Tests

Use this when touching:
- `pkg/api/management_*.go`
- management API test fixtures
- phase-based runtime telemetry and management capabilities

Checklist:
- Construct management fixtures with `newRuntimeManagementTestGateway`; do not use the retired `pkg/core/gateway.NewGateway` with `NewManagementAPI`.
- Register phase-aware plugins in the runtime registry. Adapt legacy middleware plugins only in test-only adapters when the test specifically needs their middleware behavior.
- Assert current management capability boundaries honestly. A handler returning HTTP 501 must be tested as unavailable; do not recreate legacy success by wiring the retired gateway into production APIs.
- For telemetry tests, record `telemetry.Event` values through the runtime gateway and assert bounded-history semantics; never fabricate empty-success or healthy outcomes.
- Update `docs/architecture/management-runtime-contract.md` when a capability becomes available or its failure semantics change.

## Skill: Runtime Admission and Shutdown Work

Use this when touching:
- `pkg/core/admission/*`
- `pkg/core/runtime/gateway.go`
- server-level concurrency configuration
- gateway shutdown and request draining

Checklist:
- bound aggregate in-flight proxy work independently of per-host transport connection pools
- reject overload immediately with a stable 503 response and `Retry-After`; do not create an unbounded waiter queue
- ensure health, readiness, metrics, and management endpoints remain reachable during proxy saturation
- stop new proxy admission before graceful shutdown and wait for active handlers within a bounded deadline
- force-close only after the drain deadline expires
- keep limiter counters process-local and describe that each gateway replica enforces its own budget
- test saturation, release, configuration updates, concurrent drain, and timeout behavior

## Skill: Upstream Proxy and Retry Work

Use this when touching:
- `pkg/plugin/builtin/upstream/proxy*.go`
- upstream transport settings
- retry policy or response forwarding

Checklist:
- retry only idempotent HTTP methods; a replayable body does not make POST or PATCH safe to repeat
- never replay a request body unless `GetBody` is available
- cap retry attempts and keep backoff cancellation-aware
- configure request, connection, TLS handshake, and response-header timeouts independently using positive Go duration strings bounded to 10 minutes
- bound idle and total upstream connections with validated `max_idle_conns`, `max_idle_conns_per_host`, and `max_conns_per_host` settings
- isolate configured upstream authorities with bounded `max_in_flight_per_host` fail-fast admission; do not add unbounded host maps or waiter queues
- verify saturation of one authority does not block a different authority, that 503 includes `Retry-After`, and that host-registry entries are reclaimed after leases drain
- keep transport reuse per plugin instance; do not create a transport per request or introduce a global transport without clear ownership
- test pool defaults, invalid limits, connection reuse, and per-host concurrency caps
- use `httptrace` for measured new/reused connection, dial, TLS handshake, and connection-acquisition observations; never claim exact idle/active pool occupancy
- keep transport observation counters cumulative per plugin instance, bounded, and free of hostnames, URLs, and raw errors
- keep the legacy numeric `timeout` alias compatible; explicit new timeout keys take precedence
- ensure upstream requests use the engine execution context so the total plugin deadline cancels transport I/O and retry backoff
- bound per-attempt response buffering; stop retrying and stream once the buffer threshold or an explicit flush is reached
- preserve upstream status, headers, and complete response body when retrying is disabled or exhausted
- test transport errors, retryable statuses, non-idempotent methods, one-shot bodies, oversized responses, cancellation during an upstream attempt, and cancellation during backoff
- keep retry decisions local to the proxy hot path; no database or control-plane calls
- document behavior and limits in `docs/architecture/upstream-retry-contract.md`

## Validation Defaults

Usually enough while iterating:

```bash
go test ./pkg/config ./pkg/core/gateway ./cmd/iket ./cmd/iket-cli
```

Use a broader suite before closing larger changes:

```bash
go test ./...
```

### Additional telemetry and shadow test rules

- Seed phase-runtime telemetry through RecordTelemetryEvent with stable route/service identifiers and opaque bucket IDs; never use raw client or bucket keys.
- Assert request/rate-limit/policy summaries against retained-event semantics and test the since filter.
- Keep detailed legacy limiter aggregations and shadow report/evaluation tests at the explicit HTTP 501 capability boundary until real runtime producers exist.
- For incident/snooze lifecycle tests that exercise management state transitions only, seed management incident state directly; do not instantiate the retired proxy gateway to manufacture limiter events.


### Protocol upgrade and streaming checks

When changing response-writer wrappers or reverse-proxy request sanitization:
- preserve optional HTTP interfaces used by net/http, especially Flusher and Hijacker
- restore `Connection: Upgrade` and `Upgrade` inside the ReverseProxy Director because ReverseProxy strips hop-by-hop request headers before invoking it
- preserve `Connection` and `Upgrade` on upstream `101 Switching Protocols` responses in ModifyResponse; strip unrelated hop-by-hop response headers
- ensure the buffered handshake is committed before hijacking the connection
- verify the complete gateway path with an end-to-end WebSocket echo test
- ensure flushing commits buffered bytes and permanently disables retries for that response

### Upstream proxy config reload and transport lifecycle

When changing proxy configuration or transport lifecycle:
- synchronize all reads of mutable configuration with Initialize
- capture the active http.Transport under the config lock before constructing a ReverseProxy
- replace transports atomically; close idle connections on the retired transport without intentionally interrupting active requests
- snapshot retry count and retryable status policy per request
- synchronize Health, Timeout, GetStats, and Close with configuration replacement
- run concurrent reload/request/health/close tests under go test -race


### Upstream admission diagnostics

- Implement the plugin `DiagnosticsReporter` contract for aggregate upstream operational state.
- Distinguish per-authority saturation, bounded host-registry exhaustion, and invalid authority rejections.
- Keep snapshots aggregate: never return hostnames, URLs, request IDs, or raw transport errors.
- Document whether counters are cumulative, process-local, and plugin-instance scoped; do not imply distributed or durable totals.


### Gateway-wide admission diagnostics

- Use the limiter's aggregate diagnostics snapshot for configured capacity, in-flight leases, available slots, drain state, and cumulative accepted/rejected counts.
- Keep admission counters synchronized with the admission decision under the limiter lock; do not add telemetry writes, network calls, per-request labels, or unbounded maps to the hot path.
- Preserve process-local semantics and distinguish current saturation/draining from historical rejection counters.
- Protect the management endpoint with the explicit `gateway.read` permission and keep health/readiness/metrics/management routes outside proxy admission.


### Prometheus runtime admission metrics

- Publish the global admission snapshot from the runtime scrape handler; do not add metric updates or allocations to each request admission decision.
- Export current capacity/in-flight/available/draining state as gauges and cumulative accepted/rejected observations as monotonic counters.
- Keep status labels to a fixed enum and never add route, host, URL, client, tenant, request ID, or raw error labels.
- Refresh gauges at scrape time and test repeated scrapes do not double-count cumulative limiter snapshots.


## Skill: Plugin Resource Lifecycle

Use this when touching plugin registry ownership, runtime shutdown, upstream transports, or plugins that own goroutines, sockets, files, or background workers.

Checklist:
- Keep `PhasePlugin` backward compatible; resource cleanup is an optional `Close() error` capability.
- Close only instantiated plugins; registry shutdown must not invoke factories.
- Make registry shutdown terminal and idempotent, and reject new registrations or lazy plugin creation after shutdown begins.
- Snapshot instances under the registry lock, then invoke plugin callbacks outside the lock in deterministic name order.
- Drain ordinary HTTP handlers and admission-tracked upgraded connections before closing plugin resources.
- On drain timeout, force-close the server and report the timeout; do not run plugin cleanup while requests may still be using plugin resources.
- Aggregate and return plugin close errors without skipping later plugin cleanup.
- Test concurrent/repeated shutdown, close errors, lazy factory races, and runtime integration.
### Upstream proxy Prometheus metrics

- Export only aggregate per-plugin admission and `httptrace` observations through the runtime scrape path.
- Never add host, URL, route, tenant, client, request ID, or raw error labels.
- Use the registry's non-creating instance lookup during scrapes; metrics reads must not instantiate plugins.
- Treat transport counters as plugin-instance-local cumulative observations and keep exported counters monotonic across instance replacement.
- Do not claim exact idle/active connection pool occupancy; `net/http.Transport` does not expose it.

### Managed client certificate generation and activation

- Write replacement client identities into a fresh staging directory; do not overwrite active key/certificate files.
- Validate CA constraints and signing usage, leaf validity, client-auth chain, and private-key pairing before atomic generation publication.
- Authenticate the staged identity to the target gateway before updating the CLI context configuration.
- On failed verification or config persistence, discard only the newly staged generation; preserve prior generations.
- Never implement automatic generation cleanup until references from all CLI contexts are checked.
- Keep local rotation claims separate from gateway-side revocation and CA/server trust rotation.



### Managed certificate rollback and retention

- Use `iket context cert-generations [name]` to inspect retained versions and cross-context references.
- Accept only generated version IDs matching `v-<32 lowercase hexadecimal characters>`; never join unchecked CLI input into a path.
- Reject symlinked/non-regular generation files and require private-key mode `0600`.
- Validate CA constraints, client-auth chain, certificate validity, and key-pair matching before gateway verification.
- Verify the candidate identity against the selected context's gateway before mutating the config; preserve all non-certificate context settings.
- Test failed verification leaves the context unchanged, successful rollback changes only certificate paths, and references include all contexts.
- Do not add deletion/garbage collection until reference-aware cleanup can protect every context.


### Managed certificate generation cleanup

Use this when changing `iket context cert-cleanup` or managed certificate retention.

- Dry-run is the default; require explicit `--apply` before deleting any generation.
- Protect all generations referenced by any saved context, including partial CA/cert/key path references.
- Retain at least one newest valid unreferenced generation for rollback; default retention is one and `--keep-last` cannot be less than one.
- Consider only direct managed-root children matching `v-<32 lowercase hexadecimal characters>`; ignore unrelated entries and protect symlinked generation directories.
- Re-read CLI configuration before each deletion and use root-relative filesystem operations.
- Test cross-context references, active references, invalid orphan generations, retention ordering, symlink protection, dry-run non-mutation, and apply behavior.
- Document that cleanup is local-only and cannot atomically coordinate with another CLI process changing the config concurrently.


### CLI config persistence

Use this when changing context storage or `saveCLIConfig`.

- Use same-directory temporary-file publication, chmod `0600`, write, fsync, close, atomic rename, and directory sync.
- Restrict `~/.iket` to `0700`; reject symlinked/non-directory config roots and symlinked/non-regular config files.
- Missing config is a valid first-run state; permission and other read errors must be surfaced.
- Test round-trip, modes, symlink rejection, invalid path handling, and preservation of the old config when publication fails.
- Use `updateCLIConfig` for serialized cross-process read/modify/write transactions; its persistent advisory lock is `0600` and is never unlinked after release.
- Keep network verification outside the lock, then revalidate relevant config fields inside the transaction before committing.
- Unix-like platforms use `flock`; Windows uses `LockFileEx`. External writers that ignore the lock are not coordinated.
- Test concurrent updates, symlink rejection, lock permissions, and transaction failure behavior.


### Managed certificate path creation

Use this when changing managed certificate import, enrollment, generation staging, or rollback storage paths.

- Create `~/.iket/certs/contexts/<context>` one component at a time; do not use `MkdirAll` across untrusted existing parents.
- Use `Lstat` to reject symlinked and non-directory components below the trusted home directory.
- Apply directory mode `0700`; keep private key files at `0600`.
- Test symlink redirection at each managed parent component and verify no writes escape the intended root.
- Be explicit that path checks are not a complete defense against hostile concurrent filesystem replacement.


### Managed certificate inventory and rollback path safety

- Before cert-generations reads generation entries or cert-rollback activates a generation, validate every existing managed parent below the trusted home directory with Lstat.
- Read-only inventory must not create directories or change permissions; a missing managed root is an empty inventory.
- Do not contact the gateway or mutate context state when the managed root or generation path is unsafe.
- Restrict staged-generation cleanup to a validated root and exact v-<32 lowercase hexadecimal characters> generation directory; reject symlinked entries.
- Document that these checks do not eliminate hostile concurrent path-replacement races.
