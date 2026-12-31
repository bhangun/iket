# S3-compatible audit archive storage

The audit archive package now includes an S3-compatible ObjectStore adapter.
It uses AWS Signature Version 4 and path-style addressing, which works with
AWS S3 and common self-hosted S3-compatible services such as MinIO.

## Configuration

Construct S3Store with an endpoint, bucket, region, access key, secret key,
and optional session token and object prefix. Supply credentials from a secret
manager or environment-backed configuration; never commit them to YAML or
source control. HTTPS is recommended. The default Go HTTP transport retains
normal TLS certificate verification; do not install an insecure transport.

The adapter signs requests with SigV4. PUT requests carry If-None-Match: * so
an existing key is never overwritten. HTTP 409 and 412 are returned as
ErrObjectExists. GET returns the response body to the caller. Object keys are
validated against empty, absolute, dot, dot-dot, and empty path segments.

## Upload protocol

1. Build and sign a complete archive Segment.
2. Upload segment bytes with PutIfAbsent using a deterministic, unique key.
3. On ErrObjectExists, fetch the object and compare its bytes to the intended
   segment; only identical content is an idempotent retry.
4. Fetch every newly uploaded segment and call Verify before publishing its
   manifest as the archive commit marker.
5. Persist the verified manifest anchor locally before any future compaction.

The adapter does not silently retry a conflicting object or overwrite it.
Callers own retry/backoff and alerting policy. No automatic deletion, lifecycle
expiration, background scheduler, or local log compaction is enabled.

## Compatibility

The endpoint must support SigV4, path-style bucket addressing, and conditional
PutObject with If-None-Match: *. Some S3-compatible products or older versions
may not implement conditional writes; such endpoints are not safe for this
immutable adapter and must not be configured. Provider-side Object Lock/WORM
retention should be enabled separately where available.

## Verified upload helper

ArchiveSegment implements the safe two-object publication sequence. It verifies
the local segment, creates the immutable segment object, reads the object back,
compares exact bytes and verifies its signed manifest, then publishes the
manifest object as the commit marker. Retries are idempotent only when an
existing object has byte-for-byte identical content. A conflicting object or
unavailable read-back fails the operation; the manifest is not published
before segment verification succeeds.
