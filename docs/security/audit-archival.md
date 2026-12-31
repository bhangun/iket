# Configuration audit archival and retention

Part 10 defines a versioned signed archive-segment format and a provider contract.
The local configuration-audit JSONL remains the operational write-ahead log;
archival must never mutate or truncate it as a side effect of upload.

## Segment format

The pkg/auditarchive package builds newline-terminated JSONL segments without
rewriting event bytes. Each signed manifest records format version, segment ID,
UTC creation time, event count, byte length, SHA-256 digest, first event's
previous-event hash, first and last event hashes, and the previous segment
manifest hash. The signature covers canonical JSON serialization of the
manifest. Verification checks signature, bytes, count, and chain boundary.

The ObjectStore contract requires create-if-absent writes. Object keys are
immutable: a collision is not permission to overwrite. A retry must fetch the
existing object and verify that its bytes and manifest match. Upload the
segment first, read it back and verify it, then publish the signed manifest as
the commit marker.

## Retention safety rules

1. Never delete or truncate the active JSONL file to make room for an archive.
2. Close a segment only at a complete newline boundary and after verifying the
   local event hash chain.
3. Upload with immutable/create-if-absent semantics; enable provider Object
   Lock/WORM retention where available.
4. Read the object back and verify digest, manifest signature, event count, and
   chain boundaries.
5. Persist the verified manifest/segment anchor locally before any future
   compaction is allowed to remove archived local records.
6. Archive failure is a retention blocker, not a reason to drop events. Alert
   on oldest unarchived event age, failures, retries, spool growth, and disk use.

## Security and implementation status

HMACSigner is provided for tests and deployments with an independently managed
secret of at least 256 bits. Production should prefer an asymmetric KMS/HSM
signer; verifiers then need only the public key. Do not store signing keys beside
the gateway's admin data. Encrypt objects at rest and separate writer and
reader roles.

This part supplies the format, signature abstraction, and immutable-store
interface. It does not yet include an S3 client, scheduler, automatic rotation,
remote restore endpoint, or deletion/compaction workflow. No retention deletion
is enabled. Those integrations must preserve the rules above.
