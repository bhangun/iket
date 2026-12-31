# 🛠️ Iket Command Reference

The `iket` command is the Cobra-based management CLI for the Iket API Gateway. It manages local contexts and certificates, remote gateway configuration, services, routes, plugins, clients, proposals, notifications, and operational diagnostics. The gateway/server binary is `iket-server`.

This reference is checked against the command registrations under `cmd/iket-cli/`. Command availability can differ between released binaries; use `iket --help` and `iket <command> --help` on the installed version as the final authority.

---

## 🌍 Setup & Contexts
Manage different environment profiles (Local, Docker, Staging, Production).

| Command | Description |
|---------|-------------|
| `iket setup` | Guided wizard to connect to a new gateway. |
| `iket setup docker` | On a trusted server host, import an existing client bundle or mint a local admin client certificate from the server CA and create a ready-to-use mTLS context. |
| `iket server init --mode docker` | Generate a prebuilt Docker deployment scaffold with `config.yaml`, `service.yaml`, compose, and optional `.env`/systemd files. |
| `iket server init --mode host` | Generate a host-native scaffold with `config.yaml`, `service.yaml`, cert/log directories, SQLite path, and optional `.env`/systemd files. |
| `iket server doctor --mode docker` | Check scaffold files, Docker state, `certs/` and `logs/` ownership against `IKET_UID` / `IKET_GID`, container health, local ports, TLS handshakes, generated certs, server-cert SAN coverage versus configured `serverNames`/`serverIPs`, and optionally verify the cert against a real target URL via `--url` or a CLI context via `--context`. |
| `iket server doctor --mode host` | Check host scaffold files, local ports, TLS handshakes, Iket binary availability, and an optional CLI context. |
| `iket enroll create-token` | Create a short-lived enrollment token from the current admin context. |
| `iket enroll list-tokens` | List current and historical enrollment tokens. |
| `iket enroll revoke-token <id>` | Revoke an enrollment token before it is used. |
| `iket enroll use` | Redeem an enrollment token and create a local CLI context without copying the full cert bundle. |
| `iket context list` | List all saved environments. |
| `iket context use <name>` | Switch the active environment. |
| `iket context test [name]` | Verify that a context's cert files exist and that the gateway is reachable. |
| `iket context cert-status [name]` | Inspect the local CA and client certificate chain, key-pair match, validity dates, and 30-day expiry warning window. |
| `iket context cert-generations [name]` | List retained managed certificate generations, local validity, and every saved context that references each generation. |
| `iket context cert-rollback <name> <generation>` | Validate a retained generation and authenticate it to the gateway before activating it for the selected context. |
| `iket context add <name>` | Manually add a context with `--url`, `--ca`, `--cert`, or `--cert-dir`. |
| `iket context delete <name>` | Remove a context profile. |
| `iket simulate <url-or-path>` | Simulate route matching and upstream path rewriting without calling the upstream service, using either the active context or `--config` / `--services` local files. |
| `iket test <url-or-path>` | Alias for `iket simulate`. |

---

## 🖥️ Server lifecycle and deployment

| Command | Description |
|---------|-------------|
| `iket server run` | Start the gateway using the selected config and service files; supports foreground or daemon mode. |
| `iket server status` | Inspect daemon status using the configured PID/log paths. |
| `iket server stop` | Stop a daemon started through the CLI lifecycle manager. |
| `iket server logs` | Read or follow the local daemon log file. |
| `iket server backups` | List local scaffold backups created by the server lifecycle tooling. |
| `iket server restore --preview` | Preview a scaffold restore without changing files. |
| `iket server restore --backup <file>` | Restore one selected scaffold backup. |
| `iket server restore --latest --kind config|service|compose` | Restore the latest backup for one scaffold kind. |
| `iket server restore --all --latest --preview` | Preview restoration of the complete scaffold set from one backup timestamp. |
| `iket server init --mode docker|host` | Generate a Docker or host deployment scaffold. Supports `--output`, `--image`, `--admin-password`, port overrides, `--with-env`, `--with-systemd`, and `--force`. |
| `iket server doctor --mode docker|host` | Inspect scaffold files and deployment readiness. Docker checks can be skipped with `--skip-docker`; optional `--context` or `--url` performs target verification. |
| `iket gen --docker` | Run the interactive Docker deployment generator. Supports preset loading/saving, non-interactive `--yes`, `--set`, environment overrides, and warning controls. |
| `iket gen preset --docker` | Create, inspect, or customize a Docker generator preset. Host generation is reserved and is not currently implemented by this command. |

**Scaffold credentials:** `server init` and `gen --docker` require a strong initial admin password from `IKET_ADMIN_PASSWORD` (preferred); `server init` also accepts `--admin-password`, while the advanced generator accepts `--set admin-password=...` or a protected preset. They no longer generate a known default. Docker scaffolds generate a random database password and keep secret-bearing files private; host scaffolds require an operator-provided `IKET_POSTGRES_URL`. See [Production operations](README-PRODUCTION.md#bootstrap-secrets).

---

## 🔄 Configuration Sync (GitOps)
Push local files to remote or pull remote state to local files.

| Command | Description |
|---------|-------------|
| `iket config apply <file> --replace` | Replace the full remote gateway config from a file. |
| `iket config apply <file> --merge` | Merge a gateway config file into the current remote config. |
| `iket config propose <file> --replace` | Create a pending proposal for full remote gateway config replacement. Supports `--proposer`, `--env`, and `--not-before`. |
| `iket config propose <file> --merge` | Create a pending proposal for merging a gateway config file into the current remote config. Supports `--proposer`, `--env`, and `--not-before`. |
| `iket config diff <file> --replace` | Preview how a full gateway config replacement would change the remote state. |
| `iket config diff <file> --merge` | Preview how a gateway config merge would change the remote state. |
| `iket service apply <file> --replace` | Replace the full remote services state from a file. |
| `iket service apply <file> --merge` | Merge a service definition file into the current remote services state. |
| `iket service propose <file> --replace` | Create a pending proposal for full remote services replacement. Supports `--proposer`, `--env`, `--not-before`, `--canary-service`, `--canary-route`, and `--canary-header`. |
| `iket service propose <file> --merge` | Create a pending proposal for merging a service definition file into the current remote services state. Supports `--proposer`, `--env`, `--not-before`, `--canary-service`, `--canary-route`, and `--canary-header`. |
| `iket service diff <file> --replace` | Preview how a full service replacement would change the remote state. |
| `iket service diff <file> --merge` | Preview how a service merge would change the remote state. |
| `iket push config <file>` | Export local gateway settings to remote. |
| `iket push services <file>` | Export local service/route definitions to remote. |
| `iket pull config [file]` | Fetch remote settings and save locally (YAML/JSON). |
| `iket pull services [file]` | Fetch remote services and save locally. |

**Strategies for Push:**
- `--strategy merge` (Default): Update existing items and add new ones.
- `--strategy replace`: Overwrite the remote state entirely with your local file.

---

## 📦 Service Management
Manage backends and groups of routes.

| Command | Description |
|---------|-------------|
| `iket service list` | List all services and their routes. |
| `iket service apply <file> --replace` | Replace the complete remote service configuration from a YAML/JSON file. |
| `iket service apply <file> --merge` | Merge the file into the current remote service configuration. |
| `iket service propose <file> --replace` | Create a proposal for replacing the complete remote service configuration. |
| `iket service propose <file> --merge` | Create a proposal for merging service definitions. Supports `--proposer`, `--env`, `--not-before`, canary selectors, percentage/step progression, health guards, and optional automatic reconciliation. |
| `iket service diff <file> --replace` | Preview replacing the complete remote service configuration. |
| `iket service diff <file> --merge` | Preview merging service definitions into the current remote state. |
| `iket service delete <name>` | Remove a service and its routes. |

There are no `service create` or `service set` subcommands in the current CLI registration. Use `service apply` or a proposal for service-definition changes.

---

## 🛣️ Route Management
Fine-grained control over individual API endpoints.

| Command | Description |
|---------|-------------|
| `iket route list` | List routes across all services. |
| `iket route get <id>` | Read one route by ID. |
| `iket route create <file>` | Create a route from a YAML/JSON file. |
| `iket route diff-create <file>` | Preview route creation from a YAML/JSON file. |
| `iket route update <id> <file>` | Update a route from a YAML/JSON file. |
| `iket route diff-update <id> <file>` | Preview a route update. |
| `iket route delete <id>` | Delete a route by ID. |
| `iket route enable <id>` | Enable a route by ID. |
| `iket route disable <id>` | Disable a route by ID. |

There is no `route set` subcommand in the current CLI. Use `route update` with a structured file.

---

## ⚡ Gateway & Plugins
Monitor and control the gateway core.

| Command | Description |
|---------|-------------|
| `iket gateway status` | Check health, uptime, and request metrics. |
| `iket gateway edition` | Show the active Iket edition and advertised capabilities. |
| `iket gateway capabilities [--category gateway]` | List active edition capabilities, optionally filtered by category. |
| `iket gateway capability <key>` | Check whether the active edition supports one capability key. |
| `iket gateway extensions [--supported or --unsupported --capability commercial.billing]` | List registered management route extensions and filter by edition/capability support status. |
| `iket gateway config` | View the live gateway configuration (secrets redacted). |
| `iket gateway reload` | Force a hot-reload of all configurations. |
| `iket gateway route-policy --path /foo --method GET` | Inspect the matched route's resolved AI guardrails, applied preset stack, effective policy fields, and per-field source attribution. Supports repeatable `--header Name:Value` plus optional `--bucket-key` for percent-gated routes. |
| `iket gateway route-policy-diff --from-path /a --to-path /b` | Compare two matched route policies and list only the effective guardrail fields that differ, including each side's value and source layer. Supports per-side `--from-method` / `--to-method`, repeatable `--from-header` / `--to-header`, and `--from-bucket-key` / `--to-bucket-key`. |
| `iket gateway limit-hits [--window 5m]` | Show aggregated route limiter saturation counters for native `rateLimitPolicy` and `concurrencyLimitPolicy`, grouped by limiter type and route with a recent-window summary. Also includes current in-flight and queued depth per route, queued-admission visibility, queue-full rejections, and queue wait timing. |
| `iket gateway limit-buckets [--window 5m --min-count 1]` | Show recent limiter pressure grouped by anonymized bucket ID, with route, limiter type, key type, hit counts, and queue-pressure stats so hot tenants stand out directly. |
| `iket gateway limit-alerts [--window 5m --min-count 3]` | Detect recent limiter saturation spikes by route and limiter type and classify them by severity, including queue-full and queued-admission context. Routes with `limitAlertPolicy.groupBy: bucket` split alerts per anonymized limiter bucket as well, and `bucketPolicies` can apply stricter thresholds to matching tenants or API-key buckets. |
| `iket gateway notify-limit-alerts [--window 5m --min-count 3]` | Emit recent gateway limiter alert digests and per-alert webhook events through configured notification targets. |
| `iket gateway policy-hits [--window 5m]` | Show aggregated gateway policy-hit counters plus a recent-window summary grouped by reason and route. |
| `iket gateway policy-alerts [--window 5m --min-count 3]` | Detect recent policy-hit spikes by route and reason and classify them by severity. |
| `iket gateway notify-policy-alerts [--window 5m --min-count 3]` | Emit recent gateway policy alert digests and per-alert webhook events through configured notification targets. |
| `iket gateway shadow-report` | Show aggregated live-vs-shadow comparison data grouped by service and route. |
| `iket gateway shadow-evaluate` | Evaluate grouped shadow traffic against route-level shadow thresholds. |
| `iket plugin list` | List available and active plugins. |
| `iket plugin get <name>` | Read plugin details and configuration. |
| `iket plugin status <name>` | Read plugin activation status. |
| `iket plugin health <name>` | Read plugin health information. |
| `iket plugin set-config <name> <file>` | Apply plugin configuration from a YAML/JSON file. |
| `iket plugin diff-config <name> <file>` | Preview a plugin configuration change. |
| `iket plugin enable <name>` | Enable a plugin globally. |
| `iket plugin disable <name>` | Disable a plugin globally. |

---

## 🕘 Revisions
Inspect and restore recorded configuration revisions.

| Command | Description |
|---------|-------------|
| `iket revision list` | List recorded remote configuration revisions with action metadata and service/route counts. |
| `iket revision show <id>` | Show one recorded revision, including stored config and summary metadata. |
| `iket revision diff <from> <to>` | Compare two revisions, or compare a revision with `current`. |
| `iket revision restore <id>` | Restore a recorded remote configuration revision. |
| `iket proposal list` | List pending and reviewed configuration proposals. |
| `iket proposal queue` | Show proposal queue entries with readiness summaries, blockers, aging/worklist signals, urgency classification, priority score/reason, next action hints, and optional `--env`, `--status`, `--next-action`, `--urgency`, `--ready-only`, or `--blocked-only` filters. |
| `iket proposal digest` | Show a compact rollout digest with queue summary, top ready proposals, top blocked proposals, top blocker reasons, and an `attention_required` section for SLA-breached overdue proposals. Supports the same queue filters, including `--next-action` and `--urgency`. |
| `iket proposal notify-digest` | Emit the current filtered proposal queue digest through configured notification webhooks. This always emits `proposal.digest`, and also emits `proposal.sla_breach` when the filtered queue contains overdue SLA-breached proposals. Supports the same queue filters as `proposal digest`. |
| `iket proposal export-digest <file>` | Export the compact rollout digest to JSON or YAML, with optional `--env`, `--status`, `--next-action`, `--urgency`, `--ready-only`, `--blocked-only`, and `--limit` filters. |
| `iket proposal export-queue <file>` | Export the filtered proposal queue to JSON or YAML, with optional `--env`, `--status`, `--next-action`, `--urgency`, `--ready-only`, `--blocked-only`, and `--limit` filters. |
| `iket proposal blocked-report` | Aggregate blocked proposals by blocker reason, with optional `--env` and `--status` filters. |
| `iket proposal export-blocked <file>` | Export the blocked proposal report to JSON or YAML, with optional `--env` and `--status` filters. |
| `iket proposal approve-ready` | Batch-approve approval-blocked proposals oldest-first, with `--reviewer`, optional `--env`, `--status`, `--next-action needs_approval`, `--urgency`, `--limit`, and global `--dry-run` support. |
| `iket proposal apply-ready` | Batch-apply ready proposals oldest-ready-first, with `--reviewer`, optional `--env`, `--status`, `--next-action apply`, `--urgency`, `--limit`, and global `--dry-run` support. |
| `iket proposal batch preview` | Preview a filtered batch action with `--action approve|apply`, shared `--env`, `--status`, `--next-action`, `--urgency`, `--limit`, and optional reviewer metadata. |
| `iket proposal batch blocked` | Summarize blockers for the current filtered batch slice using the shared batch selector flags, including `--urgency`. |
| `iket proposal batch explain` | Explain the dominant blocker, next action, remediation direction, suggested follow-up command, machine-friendly remediation steps, and a formal `suggested_plan` envelope with current-step metadata and `execution_hints` for the current filtered batch slice. Supports the shared queue selectors, including `--urgency`. |
| `iket proposal batch export <file>` | Export a filtered batch `--view queue|digest|blocked|explain` snapshot to JSON or YAML using the shared batch selector flags, including `--urgency` and the stateful `suggested_plan` envelope plus `execution_hints` for `explain`. |
| `iket proposal batch approve` | Batch-approve a filtered proposal queue slice through the shared batch surface, including `--urgency` filtering. |
| `iket proposal batch apply` | Batch-apply a filtered ready proposal queue slice through the shared batch surface, including `--urgency` filtering. |
| `iket proposal batch act` | Unified batch entrypoint for `--action approve|apply|blocked|explain|export`, with `--dry-run` preview support for approve/apply, `--output` for export, and the same selector model including `--urgency`. |
| `iket proposal explain-blocked <id>` | Show a concise blocked diagnosis, primary blocker, and next step for one proposal. |
| `iket proposal show <id>` | Show one stored proposal, including stored config and summary metadata. |
| `iket proposal verify <id>` | Verify proposal integrity, source lineage, and live drift before apply. |
| `iket proposal readiness <id>` | Show whether a proposal is ready to apply and list the current blockers. |
| `iket proposal approve <id>` | Record an approval for a stored proposal without applying it. Supports `--reviewer` and `--review-note`. |
| `iket proposal apply <id>` | Approve and apply a stored proposal. Supports `--reviewer` and `--review-note`. |
| `iket proposal canary status <id>` | Show the current canary rollout selectors, proposal status, and verification summary. |
| `iket proposal canary evaluate <id>` | Evaluate current canary health from recent request logs against configured canary thresholds. |
| `iket proposal canary advance <id>` | Advance an active percentage canary rollout to its next planned `--canary-step`. Supports `--reviewer` and `--review-note`. |
| `iket proposal canary reconcile <id>` | Evaluate an active canary and automatically advance, complete, or roll it back. Supports `--reviewer` and `--review-note`. |
| `iket proposal canary expand <id>` | Expand a planned or active canary rollout with additional `--canary-service`, `--canary-route`, `--canary-header`, or `--canary-percent` selectors. Active canaries also support `--reviewer`, `--review-note`, and canary guard flags. |
| `iket proposal canary complete <id>` | Finish an active canary rollout and apply the full stored proposal. Supports `--reviewer` and `--review-note`. |
| `iket proposal promote <id>` | Clone a stored proposal into the next environment with fresh approvals. Supports `--proposer`, `--env`, `--not-before`, `--canary-service`, `--canary-route`, `--canary-header`, `--canary-percent`, `--canary-step`, and canary guard flags. |
| `iket proposal reject <id>` | Reject a stored proposal without applying it. Supports `--reviewer` and `--review-note`. |

Revision-aware mutating commands can also attach metadata:
- `--label "tenant-rollout"`
- `--note "Enable new identity routes before chat deploy"`
- `--change-ref "CHG-1427"`

Gateway-side enforcement is also available through `security.mutationPolicy`, so non-CLI callers can be held to the same metadata requirements. It can also be scoped to `config`, `services`, `routes`, `plugins`, `clients`, `revisions`, or `high_impact` actions instead of applying to everything. Proposal creation can record `--proposer`, `--env`, and `--not-before`, while `proposal promote` preserves lineage into the next environment and resets approvals. Proposal apply can optionally require a different reviewer, a minimum number of fresh approvals, a scheduled not-before window, promoted-proposal verification, promoted shadow evaluation, a consecutive healthy shadow-verification streak, proposal expiration, or recurring blackout windows for high-impact changes before apply succeeds. Service proposals can also move through a staged canary lifecycle with `proposal canary status`, `evaluate`, `advance`, `reconcile`, `expand`, and `complete`, and canary routes can now be activated either with header matchers like `--canary-header X-Iket-Canary=identity-v2` or deterministic traffic splitting with `--canary-percent 10`. Step-based progression can be declared with repeated `--canary-step` flags such as `10, 25, 50, 100`. Canary proposals can also set rollout guards with `--canary-min-requests`, `--canary-max-error-rate`, and `--canary-max-p95-latency`. `proposal canary reconcile` can use those guardrails to decide the next action automatically, and proposals can enable background progression with `--canary-auto`, `--canary-auto-interval`, and `--canary-auto-reviewer`. When those guards fail during canary advance, reconcile, or completion, Iket automatically restores the pre-canary baseline configuration and marks the proposal as `canary_aborted`.

Proposal queue urgency can also be tuned in `security.mutationPolicy.proposalQueue`, with default thresholds plus per-environment overrides for `readyAgingAfter`, `readyOverdueAfter`, `blockedAgingAfter`, and `blockedOverdueAfter`. That lets `--urgency overdue` mean something stricter in `prod` than in `staging` without changing CLI usage.

`security.mutationPolicy.proposalQueue.notifications` can also run queue-digest notifications automatically in the background with `enabled`, `interval`, `minNotificationInterval`, `onlyOnSLABreach`, `onlyOnChange`, and optional `environments` scoping.

Rollout notifications can be configured through `security.notificationWebhooks`. Matching webhooks receive events like `proposal.approved`, `proposal.applied`, `proposal.promoted`, `proposal.rejected`, `proposal.shadow_ready`, `proposal.canary_started`, `proposal.canary_advanced`, `proposal.canary_completed`, `proposal.canary_aborted`, `proposal.digest`, `proposal.sla_breach`, `proposal.sla_stage_changed`, and `proposal.sla_resolved`. `format` can be `generic`, `slack`, or `teams`. Webhooks can also be filtered by `environments`, and `proposal.sla_breach` deliveries can require a minimum queue size with `minSLABreachCount`, a sustained consecutive breach streak with `minConsecutiveSLABreaches`, a minimum sustained breach age with `minSLABreachDuration`, or a severity floor with `minSLABreachTier` (`warning`, `elevated`, or `critical`). `slaBreachCooldown` adds repeat-suppression per webhook/environment so the same tier does not keep paging, while a higher breach tier can still break through immediately. For limiter incidents, `security.limitAlertBucketClasses` can define reusable tenant or bucket classes, `security.limitAlertProfiles` can define reusable recipient profiles, and a webhook can reference one with `limitAlertProfile` before optionally overriding `minLimitAlertSeverity`, `limitAlertTypes`, `limitAlertKeyTypes`, `limitAlertBucketClasses`, `limitAlertBucketIDRegex`, or `limitAlertCooldown` inline. Route `limitAlertPolicy.bucketPolicies` can also reference those same named classes with `bucketClass` instead of repeating raw `keyType` and `bucketRegex` matchers. `limitAlertCooldown` now suppresses repeats per webhook plus bucket instead of suppressing different hot buckets together. Queue SLA breach, stage-changed, and resolved events now also carry a shared `incident_id` so external systems can correlate one backlog incident across open, escalation, and close notifications. Webhooks can also be HMAC-signed with `signingSecret`, `signatureHeader`, and `timestampHeader`, retried with `retryCount` and `retryBackoff`, and inspected or replayed with `iket notification deliveries`, `iket notification show <id>`, `iket notification replay <id>`, and `iket notification replay-failed`.

Routes can also define multiple weighted backends by repeating `backend` entries with `weight` and optional `host` overrides. `timeout` adds per-backend attempt limits, `retryCount`, `retryBackoff`, `retryJitter`, and `retryStatusCodes` add route-level transient retry policy, and retries now default to idempotent methods unless `retryUnsafeMethods: true` is set. `hedgeDelay` adds request hedging for safe read methods, with `hedgeUnsafeMethods: true` available as an explicit opt-in. `shadowTrafficPercent` mirrors a slice of safe read traffic to an alternate healthy backend for validation, with `shadowUnsafeMethods: true` available as an explicit opt-in. Shadow requests are marked with `X-Iket-Shadow: true`, `iket gateway backends` surfaces per-backend shadow counters and latency comparison data, `iket gateway shadow-report` adds an aggregated service/route view for live-vs-shadow drift analysis, and `iket gateway shadow-evaluate` checks those grouped results against route-level guardrails like `shadowMinRequests`, `shadowMaxErrorRate`, and `shadowMaxLatencyDelta`. `adaptiveLatencyRouting: true` lets Iket bias steady-state traffic toward the faster healthy backend using observed latency EWMA instead of only static weights. `failureThreshold`, `cooldown`, `halfOpenMaxRequests`, and `recoverySuccessThreshold` now drive a configurable half-open circuit-breaker recovery flow. `outlierLatencyThreshold`, `outlierConsecutiveSlowResponses`, and `outlierCooldown` add slow-backend ejection. `healthCheckPath`, `healthInterval`, and `healthTimeout` add active health probing. Routes can also declare a native `rateLimitPolicy` with `requestsPerSecond`, `burst`, `keyBy`, `keyHeader`, and optional `exemptMethods`, which gives Iket first-class keyed rate limiting by `global`, `ip`, `header`, `api_key`, or `jwt_sub` without relying on the older global plugin path. `rateLimitPolicy.classPolicies` can now override those budgets for named bucket classes, so the same tenant catalog used by limiter alerts can also shape live throttling. Routes can also declare a native `concurrencyLimitPolicy` with `maxInFlight`, `keyBy`, `keyHeader`, optional `queueTimeout`, optional `maxQueueDepth`, and optional `exemptMethods`, plus the legacy `concurrent_calls` shorthand for a global cap. That gives Iket first-class in-flight protection by `global`, `ip`, `header`, `api_key`, or `jwt_sub`; `queueTimeout` lets a route wait briefly for capacity instead of always rejecting immediately; `maxQueueDepth` adds an explicit queue-full boundary that returns `503 Service Unavailable` once the wait queue is saturated; and `concurrencyLimitPolicy.classPolicies` can now raise or lower those budgets for the same named bucket classes. `limitAlertPolicy` can now also override limiter incident grouping per route: `groupBy: route` keeps the default route aggregate, while `groupBy: bucket` splits overload alerts and incidents per anonymized limiter bucket so one hot tenant or API key is visible separately. `bucketPolicies` underneath that route policy can then apply stricter `minCount`, `minSeverity`, or per-limit-type thresholds to matching `jwt_sub`, `api_key`, `header`, or `ip` buckets without exposing raw bucket values in alert payloads. Routes can also declare a `cors` block with `allowedOrigins`, `allowedMethods`, `allowedHeaders`, `exposedHeaders`, `allowCredentials`, and `maxAge`; Iket answers browser preflight `OPTIONS` directly and adds CORS headers to actual responses without sending preflight requests upstream. For edge shaping, routes can also define `requestHeaders`, `removeRequestHeaders`, `requestRedactHeaders`, `requestJSONFields`, `removeRequestJSONFields`, `requestRedactJSONFields`, `requestBodyBlockRegex`, `requestBodyRequireRegex`, `requestPIIBlockTypes`, `queryParams`, `removeQueryParams`, `responseHeaders`, `removeResponseHeaders`, `responseJSONFields`, `removeResponseJSONFields`, `successResponseFields`, and `errorResponseFields`. Incoming query strings are preserved by default, then query add/remove transforms are applied before the upstream request is sent. Request and response JSON transforms apply only to top-level JSON object bodies, but their keys may use dot paths like `user.profile.realm`, indexed paths like `users[0].profile.realm`, and append syntax like `meta.tags[]`. Prefix a JSON transform value with `json:` to emit a typed JSON boolean, number, array, or object instead of a string. Add `transformWhenHeaders` / `transformWhenQueryParams` for exact-match gates, or `transformWhenHeaderRegex` / `transformWhenQueryRegex` for regex gates, to apply these edge transforms only to matching traffic. Add `transformMethods` to limit transforms to selected methods like `POST` or `PATCH`. Add `transformScopes` to limit that gating to `request_headers`, `query`, `request_json`, `response_headers`, or `response_json`; if omitted, the gate still applies to every transform on the route for compatibility. Response-side transforms can also be limited to specific statuses with `responseTransformStatusCodes` or `responseTransformStatusClasses` such as `2xx`, `4xx`, or `5xx`, and can also be gated by upstream response headers with `responseTransformWhenHeaders` or `responseTransformHeaderRegex`. `successResponseFields` can normalize backend success bodies into a stable JSON envelope, and `errorResponseFields` can do the same for 4xx/5xx errors. For agent-facing or security-sensitive routes, `requestRedactHeaders`, `requestRedactJSONFields`, `responseRedactHeaders`, `responseRedactJSONFields`, and `redactionValue` can mask secrets before data leaves or returns through the gateway, while `requestBodyBlockRegex` / `requestBodyRequireRegex` and `responseBodyBlockRegex` / `responseBodyRequireRegex` can enforce simple prompt/output content policy in both directions. `requestPIIBlockTypes` and `responsePIIBlockTypes` add named detectors for common sensitive classes like `email`, `phone`, `api_key`, and `card` without writing custom regex per route. Blocked policy responses now also emit `X-Iket-Policy-Hit` with a structured reason such as `request_content_policy`, `response_content_policy`, or `response_pii_policy`, and `iket gateway policy-hits` aggregates those guardrail hits by reason and route. `maxRequestBodyBytes` and `maxResponseBodyBytes` can also cap prompt and output sizes per route. For model-facing JSON APIs, top-level `aiPolicyPresets` can define an organization-wide shared catalog, service blocks can define `aiPolicyPresets` once as a service-local catalog, and routes can still define local `aiPolicyPresets` for closer-to-the-edge overrides. `aiPolicyPresetChain` composes multiple presets left-to-right, then `aiPolicyPreset` resolves one final shorthand layer against that merged catalog with precedence `route > service > global`, and local route fields can still add narrower overrides after that. `iket gateway route-policy` can inspect that resolved preset stack, the effective AI guardrails on the matched route, and which preset or local route field supplied each guardrail. `iket gateway route-policy-diff` can compare two matched routes and list only the differing effective guardrails with each side's value and source layer. Those presets can carry `allowedModels` / `modelField`, `allowedToolNames` / `toolField`, `maxMessages` / `messagesField`, `maxToolCalls` / `toolCallsField`, `maxInputTokens` / `inputTokensField`, `maxOutputTokens` / `outputTokensField`, `allowedUpstreamHosts`, `requiredRequestHeaders` / `requiredRequestHeaderRegex`, plus request and response content/PII policy. On GraphQL routes, `graphqlOperationPresets` can define reusable per-operation policy bundles, and `graphqlOperationPolicies` can reference one before overriding required request header, upstream host, model, tool, conversation, token, and request/response content-policy controls per named operation in addition to the existing variable, persisted-query, and complexity policy. `protocol` can also explicitly mark a route as `http`, `graphql`, `grpc`, or `websocket`, which lets Iket enforce GraphQL-compatible request patterns, `application/grpc` traffic, and websocket upgrade handshakes on a per-route basis. UDP is not proxied by this HTTP listener path. Transform values can interpolate `{{realm}}`, `{{request_id}}`, `{{query.name}}`, `{{var.name}}`, `{{header.Name}}`, and for response-side transforms `{{response_header.Name}}`, `{{response_status}}`, and `{{response_body}}`. The legacy `headers` field still works as a backward-compatible alias for upstream request header injection.

Proposal approvals and rejections can also record reviewer metadata:
- `--reviewer "ops-lead"`
- `--review-note "Approved after staging verification"`

---

## 💾 Remote backups

| Command | Description |
|---------|-------------|
| `iket backup list` | List remote gateway backups. |
| `iket backup create` | Create a remote gateway backup. |
| `iket backup restore <id>` | Restore a remote gateway backup. |

These remote backup commands are distinct from `iket server backups` and `iket server restore`, which manage local deployment-scaffold files.

---

## 🔔 Notification delivery operations

| Command | Description |
|---------|-------------|
| `iket notification deliveries` | List notification delivery attempts. Supports filters such as `--event`, `--proposal`, `--webhook`, and `--success`. |
| `iket notification show <id>` | Inspect one delivery attempt. |
| `iket notification replay <id>` | Replay one delivery. |
| `iket notification replay-failed` | Replay failed deliveries, with optional event/proposal/webhook filters and `--limit`. |

---

## 📜 Logs
Read remote gateway logs.

| Command | Description |
|---------|-------------|
| `iket logs list` | Fetch recent logs from the remote gateway. |
| `iket logs tail` | Stream logs in real time. If SSE streaming is unavailable, it automatically falls back to polling recent logs. Both commands support `--service`, `--route`, and `--request-id` filters. |
| `iket logs trace` | Find a recent `request_id`, print a compact request summary, and follow only that request's logs. Supports `--service` and `--route` to narrow discovery. |

---

## 👥 Client & API Key Management
Manage client applications and their access permissions dynamically.

| Command | Description |
|---------|-------------|
| `iket client list` | List registered client applications. |
| `iket client get <key-or-fingerprint>` | Read one client using its API key or fingerprint. |
| `iket client add <id>` | Register a client. Iket generates an API key by default; `--key` is optional for bring-your-own-key. Supports `--name`, `--group`, `--scopes`, and `--tags`. |
| `iket client update <key-or-fingerprint>` | Update supplied client metadata fields (`--name`, `--group`, `--scopes`, `--tags`). |
| `iket client rotate <key-or-fingerprint>` | Rotate the API key; Iket generates the replacement by default or accepts `--key`. |
| `iket client enable <key-or-fingerprint>` | Enable a client. |
| `iket client disable <key-or-fingerprint>` | Disable a client. |
| `iket client delete <key-or-fingerprint>` | Delete a client. |

---

## 🔐 Security & Safety

### Strict Mode

Strict mode is enabled per saved CLI context with `iket context add <name> --strict`. It is enforced by the CLI's dangerous-command classifier; read-only commands on its safe list do not prompt.

- **Confirmation:** Commands not on the safe list prompt for a manual `y/N` confirmation.
- **Revision label:** Strict-mode mutations generally require `--label`.
- **High-impact metadata:** The current classifier additionally requires `--note` and `--change-ref` for selected destructive operations (including selected deletes, disables, client credential/metadata changes, certificate-generation rollback, backup/revision restore) and replacement operations such as `config apply --replace`, `service apply --replace`, replacement proposals, and `push --strategy replace`.
- **Preview:** `--dry-run` is a global flag consumed by supported mutation commands. It suppresses revision-metadata requirements for those previewed operations; it does not make an unsupported command previewable.
- **Automation override:** Global `--force` / `-f` bypasses strict-mode confirmation and its metadata gate.

The exact safe and high-impact command sets are implementation-defined in `cmd/iket-cli/strict_mode.go`; keep this section synchronized when that classifier changes.

### mTLS Management
| Command | Description |
|---------|-------------|
| `iket cert status` | Check status of local certificates. |
| `iket cert gen` | Generate a new mTLS certificate chain (CA, Server, Client). |
| `iket cert regenerate-server` | Regenerate `server.crt` and `server.key` from the local CA using SANs from `--config` or explicit `--server-hostname` / `--server-name` / `--server-ip` flags. |
| `iket cert import` | Import `ca.crt`, `client.crt`, and `client.key` into a managed CLI context. The `--cert-dir` path must point at the source bundle you want to import, such as the server's copied Docker `certs/` directory, not just any existing `~/.iket/certs` folder. |
| `iket cert list-remote` | List certificates stored by the remote gateway. |
| `iket cert upload <file>` | Upload certificate metadata or payload from a structured file. |
| `iket cert delete-remote <id>` | Delete a certificate from the remote gateway. |

`iket-cli` still works as a compatibility alias, but `iket` is now the primary client command. `iket-server` is the gateway binary.

---

## 💡 Global Flags

The root command registers these persistent flags:

- `-f, --force`: Force execution without strict-mode confirmation.
- `--dry-run`: Request a simulation for commands that implement dry-run behavior.
- `--label <value>`: Attach a label to a recorded configuration revision.
- `--note <value>`: Attach a note to a recorded configuration revision.
- `--change-ref <value>`: Attach an external change/ticket reference to a recorded configuration revision.
- `-h, --help`: Show help for the root command or a subcommand.

Persistent flags are accepted by descendant commands, but a flag only has an effect when the selected command implements the corresponding behavior.


## Management security

Remote management requires both a verified mTLS client certificate and Basic Auth credentials. Configure explicit `viewer`, `operator`, or `admin` roles for each Basic Auth username; missing or unknown roles are denied when RBAC is enabled. Legacy installations with no role map retain authenticated-admin compatibility, so assign explicit least-privilege roles before production use.

See [Management RBAC](security/management-rbac.md), [route permission declarations](security/management-route-permissions.md), [secure bootstrap](security/secure-bootstrap.md), and [certificate enrollment hardening](security/enrollment-hardening.md).


## Local CLI configuration storage

Context profiles are stored in `~/.iket/cli-config.yaml`. Updates use atomic same-directory file replacement and restrictive permissions (`0700` directory, `0600` file). Symlinked or non-regular config paths are rejected. Atomic replacement prevents partial config files but does not prevent lost updates if multiple CLI processes mutate contexts concurrently.

See [CLI configuration file safety](security/cli-config-storage.md).
