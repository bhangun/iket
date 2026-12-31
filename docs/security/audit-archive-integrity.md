# Audit archive integrity verification

Archive segments use the same event JSON fields and hash serialization as the
configuration audit writer in `pkg/api/management_config_audit.go`. The archive
verifier recomputes every event hash with `event_hash` omitted, checks that each
record's `previous_event_hash` equals the preceding record's `event_hash`, and
requires the canonical JSON representation emitted by the audit writer.

The first event's previous hash is retained as the segment's external chain
anchor. When validating a sequence of segments, the consumer must also verify
that this anchor agrees with the preceding segment's last event hash (or the
trusted initial anchor). The signed `previous_segment_hash` links the manifest
sequence; it does not replace event-chain validation.

Legacy unhashed audit records cannot be included in a new signed archive
segment. Archive creation fails closed if any record is malformed, missing its
hash, internally disconnected, non-canonical, or has a hash that does not match
its content.

This verifier is intentionally read-only. It does not rotate, truncate, compact,
or delete the source audit log. Retention and compaction remain disabled until
checkpoint durability and full cross-segment continuity are implemented.
