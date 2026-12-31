# Configuration revisions and optimistic concurrency

The management gateway configuration endpoint exposes a strong, content-addressed
ETag. The value is a SHA-256 fingerprint of the JSON representation of the
configuration (including its current secret-bearing internal representation;
the redacted GET response does not expose secret values).

## Read

`GET /api/v1/gateway/config` returns the redacted configuration and an
`ETag: "sha256:<digest>"` response header.

## Conditional update

Send the ETag received from GET in `If-Match` when updating:

```http
PUT /api/v1/gateway/config
If-Match: "sha256:<digest>"
Content-Type: application/json
```

A matching tag allows the update. If the current configuration has changed,
Iket returns HTTP 409 with the current ETag in the response header and
`current_revision` / `expected_revision` in the structured error details.
Clients should re-fetch, reconcile their intended changes, and retry.

For backward compatibility, updates that omit `If-Match` remain accepted as
unconditional writes. New clients should always send it. The wildcard form
`If-Match: *` is supported; weak ETags are not.

The comparison is performed while holding the management API's in-process
configuration mutation lock. Because the ETag is content-addressed, it also
detects changes made by another Iket instance when both instances read the
same updated live configuration. This endpoint does not provide a distributed
compare-and-swap transaction across independent processes or external storage
writers. Durable cross-process write serialization remains the responsibility
of the configuration provider / deployment topology.


## Snapshot history and rollback

Iket stores complete configuration snapshots for revision history under
`.iket-admin/revisions`. The existing management endpoints provide:

- `GET /api/v1/revisions` — list revision metadata.
- `GET /api/v1/revisions/{id}` — inspect a stored revision.
- `GET /api/v1/revisions/diff?from={id}&to={id}` — compare two revisions
  (the special `current` source resolves to the current live configuration).
- `POST /api/v1/revisions/{id}/restore` — restore a revision.

Revision and backup snapshots contain the full configuration, which may include
credentials and other secrets. The revision endpoints therefore require the
admin role, and snapshot directories/files are created with owner-only
permissions (`0700` directories and `0600` files). Operators should keep
`.iket-admin` on encrypted, access-controlled storage and exclude it from
source control and public artifact bundles.

New revision records include a SHA-256 configuration fingerprint. Iket verifies
that fingerprint when loading a revision and refuses to restore a modified
snapshot. Older revision records without a fingerprint remain readable for
backward compatibility. Snapshot writes use a temporary file, sync it, and
rename it into place so readers do not observe a partially written JSON file.

A revision restore is conditional when the caller supplies `If-Match`. A stale
ETag returns HTTP 409 without changing the live configuration. Before a
successful restore, Iket writes a separate `pre_restore_checkpoint` revision
of the current configuration; the restore itself is then recorded as a new
revision. The target snapshot is validated before activation.

Revision storage remains local to the gateway's configured working directory.
It is not a distributed revision database, and local filesystem access remains
inside the trust boundary. Existing backup restore is retained for compatibility;
revision restore is the preferred path when audit history and rollback
checkpoints are required.


## Configuration activation audit

Management configuration changes now follow a durable pre-activation sequence:

1. Validate the candidate configuration.
2. Persist a candidate revision marked as pending.
3. Append and sync a `pending` event to `.iket-admin/configuration-audit.jsonl`.
4. Apply the candidate through the gateway runtime.
5. Append and sync an `active` event, or a `failed` event if activation is rejected.

If the candidate revision or pending audit event cannot be persisted, Iket does not attempt activation. The audit file and its parent directory are restricted to owner-only permissions (`0600` and `0700`). Events contain the action, revision ID, lifecycle status, UTC timestamp, before/after SHA-256 fingerprints, and optional change label/reference. They intentionally do not contain configuration values, request bodies, credentials, or arbitrary change summaries.

The actor is taken from the username verified by the management Basic Auth middleware after successful mTLS and credential validation. The principal is stored in a private request-context key and propagated into gateway, service, route, plugin, proposal-apply, and revision-restore activation events. Caller-supplied headers, query parameters, and request-body fields are never used as the audit actor. Internal non-HTTP callers that do not carry an authenticated request context retain the explicit `management-api` fallback. A failure to append the final event after a successful runtime update is surfaced and logged as an audit-finalization failure; operators should reconcile the pending event with the live configuration fingerprint. This local JSONL log is not a tamper-proof remote audit service and does not provide cross-host aggregation or cryptographic chaining.


## Configuration audit API

GET /api/v1/configuration-audit returns configuration activation lifecycle events, newest first. The endpoint is admin-only because audit metadata can reveal operational change activity.

Query parameters: status (pending, active, failed, rolled_back), action, revision_id, since and until (inclusive RFC 3339 timestamps), limit (1–1000, default 100), and offset (default 0). The response contains events and pagination metadata (total, limit, offset). Invalid timestamps, reversed time ranges, and invalid pagination return HTTP 400. A malformed JSONL record fails the request with HTTP 500 rather than silently hiding incomplete audit history.

The endpoint exposes only metadata already stored in the local JSONL audit log. The `actor` field identifies the authenticated Basic Auth username for management HTTP mutations; internal calls without an authenticated request context use `management-api`.


## Audit integrity verification

GET /api/v1/configuration-audit/verify checks the append-only event sequence using SHA-256 event hashes and previous-event links. A valid response includes valid=true, checked_events, legacy_events, and the current head_hash. An invalid response identifies the first invalid event index and reports whether the previous hash link or event content hash failed.

Events written after hash chaining was introduced carry event_hash and previous_event_hash fields. Existing records without those fields are treated as legacy anchors so upgrades do not require deleting or rewriting audit history. The count of legacy records is returned explicitly because their historical integrity cannot be established retroactively. The hash chain is tamper-evident, not tamper-proof: an attacker able to rewrite the entire file can recompute the chain. Multi-process writers and remote immutable storage are future hardening work. Actor attribution for authenticated management HTTP mutations uses the verified Basic Auth username; internal non-HTTP operations may still use the management-api fallback.
