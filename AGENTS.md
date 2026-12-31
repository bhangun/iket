# Iket Engineering Guide

This file provides repository-wide guidance for human contributors and coding agents. Follow existing package boundaries and public contracts before introducing abstractions. Prefer small, cohesive, reusable components over large files, broad managers, or feature-specific duplication.

## Project boundaries

- Iket is an independent Go API gateway. Keep gateway functionality self-contained and integrate with external systems through documented protocols and narrow interfaces.
- Do not introduce a runtime dependency on Andalus, Wayang, or another product-specific platform. Optional integrations must remain optional and must not leak into the gateway core.
- Preserve separation between configuration, compilation, runtime execution, gateway request handling, plugins, management APIs, and CLI concerns.
- Keep security-sensitive behavior explicit, testable, and fail-safe. Never log or emit credentials, authorization headers, private keys, request bodies, raw client identifiers, or other secrets.

## Avoid god files, god types, and god functions

Do not create or expand files that accumulate unrelated responsibilities. A file should have one clear reason to change and should group closely related behavior.

Use these as review signals, not mechanical limits:

- Around 400–600 lines: review whether the file contains multiple responsibilities and should be split.
- Above 800 lines: treat as a likely modularity problem; provide a clear justification if it remains cohesive.
- Functions above roughly 50 lines, types with many unrelated fields, and files with dozens of unrelated functions deserve explicit review.
- A file can be a god file even when it is short if it owns too many responsibilities or coordinates unrelated subsystems.

When a file grows, split by cohesive responsibility or feature boundary, not arbitrary line ranges. Examples:

- CLI command families should live in focused files (for example, certificate, route, client, backup, proposal, and notification commands), with shared parsing/output helpers kept small and reusable.
- Management API handlers, request/response models, validation, authorization, persistence, and domain workflows should be separated where they have distinct responsibilities. Keep route registration and dependency wiring thin.
- Configuration validation should be organized by domain (security, routes, services, storage, notifications, policies, and so on), with shared validation primitives in focused helper files.
- BFF orchestration should delegate dependency planning, step execution, retry/fallback policy, response assembly, and template evaluation to cohesive units.
- Tests should be split by feature or behavior (for example, `management_proposals_test.go`, `management_clients_test.go`, `management_telemetry_test.go`) rather than appended indefinitely to one package-wide test file.

Do not respond to a god file by creating a god package, a giant utility file, or a generic manager that merely relocates the complexity.

## Modularity and reuse

- Give each package, file, type, and function a focused responsibility. Keep APIs small and name them after the domain concept they own.
- Extract reusable behavior when at least two real call sites need the same capability, or when a cohesive capability has a clear independent lifecycle and contract. Avoid speculative frameworks and premature generic abstractions.
- Prefer composition and small interfaces over deep inheritance-like structures, global registries, or large interfaces.
- Define interfaces at the consumer boundary and keep implementations close to the behavior they implement. Do not create interfaces solely to wrap a single function without a meaningful seam.
- Keep domain logic independent of HTTP handlers, CLI presentation, storage implementation details, and concrete infrastructure where practical.
- Keep shared helpers domain-specific. Avoid dumping unrelated functions into packages or files named `common`, `utils`, or `helpers`.
- Avoid duplicate business rules. If two features share a rule, extract a focused reusable policy/helper and test it independently.
- Do not expose mutable internal state. Pass explicit dependencies, use immutable snapshots where appropriate, and document concurrency guarantees.
- Keep package dependency direction clear; avoid import cycles and dependencies from lower-level core packages into API, CLI, or presentation layers.

## Change design

Before implementing a feature or extending an existing one:

1. Locate the existing owner of the behavior and read its callers, tests, interfaces, and documentation.
2. Identify the responsibility boundary and the smallest cohesive change that fits it.
3. Reuse an existing abstraction when its contract genuinely matches; do not add a parallel implementation.
4. If a file is already oversized, split or create focused collaborators as part of the change rather than adding another unrelated section.
5. Keep wiring at composition roots. Business logic should not discover dependencies through hidden globals or package initialization side effects.
6. Preserve backward compatibility where required; make breaking contract changes explicit and update all callers and tests together.

Avoid:
- God objects, god files, god packages, and giant switch statements that mix unrelated domains.
- Functions that validate, authorize, persist, orchestrate, serialize, and write HTTP responses all at once.
- Duplicated parsing, retry, policy, redaction, or error-handling logic.
- Hidden side effects in constructors, package `init` functions, and global mutable variables.
- Broad catch-all interfaces and abstractions with no demonstrated reuse.
- Adding more responsibilities to already oversized files just because they are convenient to edit.

## Testing and quality

- Add focused unit tests for new domain behavior and contract tests for externally observable behavior.
- Keep tests near their package and split large test files by feature. Shared test fixtures should remain small and should not hide important setup or assertions.
- Test failure paths, boundary conditions, concurrency where relevant, and security invariants—not only happy paths.
- Ensure telemetry is best-effort and cannot change proxy request outcomes. Bound retained history and cardinality; emit only approved, low-risk dimensions.
- Run formatting, focused package tests, and the full test suite when feasible. Report exactly what ran and whether it passed; never infer success from a successful build alone.
- Do not weaken, skip, or delete tests merely to make CI pass. Update obsolete tests to the current contract and retain meaningful behavioral coverage.

## Security and operational behavior

- CLI bootstrap must create generated configuration files and configuration backups with owner-only permissions (`0600`); do not silently change permissions on untouched user-managed files.
- Credential-bearing CLI HTTP clients must reject redirects; never forward an mTLS identity or enrollment token to a redirect target.
- CLI enrollment must require HTTPS with normal certificate and hostname verification, bounded request timeouts, and bounded response bodies.
- Managed CLI context private keys must be `0600`, and their context directories must be `0700`; explicitly tighten modes on existing managed paths.
- Certificate health diagnostics must verify PEM parsing, client key-pair matching, CA chain and client-auth usage, validity windows, and bounded expiry warnings; do not imply local inspection proves remote trust or revocation state.

- Validate untrusted configuration and request data at clear boundaries.
- Apply explicit timeouts and cancellation to network and background work.
- Make failure modes visible and intentional (fail-closed for security decisions unless the documented policy explicitly says otherwise).
- Redact secrets before logging, returning management responses, or recording telemetry.
- Keep telemetry bounded, concurrency-safe, and free of request/credential payloads.
- Ensure background goroutines have a lifecycle and shutdown path; avoid unbounded queues and unbounded in-memory state.

## Documentation

- Update relevant package docs, examples, and operational documentation when behavior or configuration changes.
- Document public interfaces, security assumptions, lifecycle, concurrency, and failure semantics.
- Keep this guide current when repository architecture or engineering conventions materially change.


## Plugin resource lifecycle

- Keep `engine.PhasePlugin` backward compatible; resource-owning plugins may implement the optional `Close() error` capability.
- The runtime owns its plugin registry and must close instantiated plugin resources only after HTTP handlers and admission-tracked upgraded requests drain successfully.
- Registry shutdown must be terminal and idempotent. Concurrent `CloseAll` callers must wait for the same cleanup completion/result. Reject new factory registration, plugin registration, and lazy instance creation after closure.
- Snapshot plugin instances under the registry lock and call plugin cleanup outside the lock in deterministic name order; never instantiate factories during shutdown.
- Continue closing remaining plugins after an individual cleanup error and aggregate errors with plugin names.
- If request draining times out, force-close ordinary server connections but do not invoke plugin cleanup while active work may still use plugin resources.
- Plugin cleanup must be idempotent, safe after partial initialization, and use bounded cancellation/join behavior for owned background workers.

## Managed certificate generation invariant

- Write replacement managed client identities into a fresh private staging directory; never overwrite the active certificate/key files in place.
- Validate CA constraints/signing usage, client certificate validity and client-auth chain, and certificate/private-key matching before publishing a generation.
- Publish a completed generation with same-filesystem atomic rename; store context paths only after the staged identity authenticates successfully.
- Preserve prior generations for rollback. Do not delete generations without checking all context references.
- This lifecycle does not imply gateway-side revocation, server certificate rotation, or CA trust-overlap support.



## Managed certificate rollback and retention

- Keep generation identifiers strictly validated before constructing filesystem paths; never accept arbitrary relative paths from CLI arguments.
- Reject generation directories and certificate/key files that are symlinks or non-regular files; require managed private keys to remain mode `0600`.
- Validate the complete local identity and authenticate it to the context's configured gateway before changing any saved context fields.
- On verification failure, leave the entire context entry unchanged, including its server URL, strictness, and active-context selection.
- Inventory references across every saved CLI context before any future cleanup; a partial CA/cert/key reference is still a reference and must prevent deletion.
- Treat inventory as diagnostic only. Do not delete generations or imply local inspection proves server-side revocation/trust.


## Managed certificate generation cleanup invariant

- `iket context cert-cleanup [name]` is a dry-run by default; deletion requires the explicit `--apply` flag.
- Scan every saved CLI context and protect a generation if any CA, client-certificate, or private-key path points inside it; partial references are sufficient.
- Retain at least one newest valid unreferenced generation for rollback (default `--keep-last 1`); never delete a referenced or symlinked generation directory.
- Delete only direct child directories whose names match `v-<32 lowercase hexadecimal characters>`; never follow symlinks or accept arbitrary paths.
- Re-read the saved CLI configuration immediately before each deletion and use root-relative removal so a child symlink cannot redirect deletion outside the managed root.
- Keep dry-run output explicit about retained, protected, and deletion candidates. Report partial cleanup failures; never claim all files were removed if an individual deletion failed.
- Cleanup is local retention hygiene only. It does not revoke certificates or alter gateway-side trust, and it cannot provide an atomic transaction with other concurrently running CLI processes.


## CLI configuration persistence invariant

- Persist `~/.iket/cli-config.yaml` by same-directory temporary file, file sync, close, atomic rename, and containing-directory sync; never write the destination in place.
- Keep `~/.iket` at mode `0700` and the published CLI config at mode `0600`, including replacement of pre-existing files.
- Reject a symlink/non-directory config directory and reject a symlink or non-regular config file.
- Treat only a missing config file as first-run state; surface other filesystem read errors.
- Atomic publication prevents partial YAML files but does not serialize concurrent cross-process read/modify/write operations. Do not claim lost-update protection.


## Managed certificate storage paths

- Before creating managed client certificate generations, validate every path component below the user's home directory with `Lstat`; create missing components one at a time.
- Reject symlinked or non-directory components under `~/.iket/certs/contexts`; do not rely on `MkdirAll` because it follows symlinked parents.
- Restrict managed directories to mode `0700` and keep private key files at `0600`.
- Test symlinks at each parent level (`.iket`, `certs`, and `contexts`) and verify no certificate files are written outside the managed root.
- Document that path validation does not eliminate hostile concurrent path-replacement races; do not claim full directory-handle-relative filesystem safety.


## Managed certificate read and rollback paths

- Validate every existing path component below the trusted home directory before generation inventory or rollback; read-only commands must not create or chmod directories as a side effect.
- Treat a missing managed root as an empty inventory, but reject symlinked or non-directory parents.
- Do not invoke gateway verification or mutate saved context state until the managed root and selected generation files pass local path and identity validation.
- Staged-generation cleanup must validate the managed root, require an exact generated directory name, and reject symlinked generation directories before removal.
- Keep the documented boundary: path checks do not eliminate hostile concurrent path-replacement races.


## CLI configuration transactions

- Use `updateCLIConfig` for every CLI read/modify/write operation so separate Iket processes cannot silently overwrite one another's context changes.
- Use `withCLIConfigLock` only when a workflow needs to coordinate multiple config-related steps; keep network calls and long-running work outside the lock.
- When external verification must happen before a config mutation, verify first, then acquire the lock and revalidate the fields whose values informed the verification before committing.
- Keep the lock file beside `cli-config.yaml`, mode `0600`, and persistent; do not unlink it after releasing the advisory lock because that can split cooperating processes across different lock inodes.
- Unix-like platforms use advisory `flock`; Windows uses `LockFileEx`. Treat the lock as advisory: external editors and programs that ignore it are not serialized.
- Preserve atomic temp-file publication and directory syncing inside the transaction. Do not add network, telemetry, or gateway calls to the config lock critical section.
- Test concurrent updates, symlink rejection, lock permissions, and the complete CLI test suite.


## Server scaffold filesystem boundaries

- Validate the selected scaffold root and each managed child directory (config, certs, and logs) with Lstat before applying permissions or writing generated files.
- Reject symlinked or non-directory managed paths; do not use MkdirAll for managed child directories after the root has been established.
- Use Lstat for overwrite preflight so dangling symlinks count as existing destinations, and surface filesystem inspection errors other than not-exist.
- Path-component checks do not eliminate hostile concurrent path-replacement races. Do not claim directory-handle-relative race safety.


## Server scaffold file publication

- Publish each generated scaffold file from a temporary file in the destination directory; set its final mode before publication, write and sync the complete contents, close it, then rename it into place.
- Remove temporary files on every failure path.
- Keep secret files at 0600 and ordinary generated files at 0644.
- Atomic publication is per file, not a transaction across the complete scaffold. A later file failure can leave earlier files successfully updated; report this limitation accurately.
