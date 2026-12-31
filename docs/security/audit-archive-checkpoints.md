# Durable audit archive checkpoints

The archive checkpoint is the local commit record that connects an immutable
remote archive to the source audit log. It is intentionally separate from the
archive segment and manifest: a segment is not considered consumed from the
source log until its remote object and signed manifest have been verified and
the checkpoint has been durably advanced.

## Checkpoint contents

A versioned checkpoint records:

- Monotonic generation number for compare-and-swap.
- Last committed segment ID.
- SHA-256 digest of the signed manifest object.
- Last event hash in the committed segment.
- Absolute source-log byte offset immediately after the archived segment.
- UTC update time.

The checkpoint document is signed with the configured `ManifestSigner`.
The signer key must be protected separately from the checkpoint file. A local
HMAC key is suitable for tests and controlled deployments; production should
use a KMS/HSM-backed asymmetric signer.

## Commit protocol

Call `CommitVerifiedSegment` only after `ArchiveSegment` has successfully
uploaded the immutable segment and published its manifest commit marker.

The commit function:

1. Verifies the segment digest, signature, every event hash, and every internal
   previous-event link.
2. Verifies the signed current checkpoint, if one exists.
3. Checks that the new manifest's `previous_segment_hash` equals the previous
   checkpoint's manifest digest and that its first event's previous hash equals
   the previous checkpoint's last event hash.
4. Requires the source byte offset to increase monotonically.
5. Signs the next checkpoint and commits it with generation compare-and-swap.

For the first segment, the caller supplies a trusted initial event-chain anchor.
The first manifest must not claim a previous segment. This allows an operator
to establish an explicit starting point when migrating an existing audit log.

## Local file durability

`FileCheckpointStore` writes to a temporary file in the same directory,
requires a dedicated parent directory with no group/other permissions, restricts
the checkpoint and lock files to mode 0600, rejects symlinked checkpoint/lock
paths, fsyncs the file, atomically renames it over the checkpoint, and fsyncs
the containing directory. A process lock serializes read/compare/write
operations on Unix. On non-Unix platforms, the current
fallback only serializes goroutines within the process; deployments requiring
multiple processes must provide a platform-specific lock implementation or use
a single checkpoint writer.

A checkpoint write can return an error after the rename if directory fsync
fails. Treat that outcome as uncertain: reload and verify the checkpoint
before retrying; never assume that an error means the prior generation remains.

## Safety boundary

This protocol does not rotate, truncate, compact, or delete the source audit
log. A future archival worker must preserve the source until it has confirmed
the remote manifest commit and the corresponding checkpoint generation after
any uncertain write. Retention additionally requires complete cross-segment
verification and recovery tests.
