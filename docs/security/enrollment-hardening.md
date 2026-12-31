# Certificate enrollment security

Iket's certificate enrollment listener is a bootstrap surface. It is intentionally
separate from the management API and uses the existing enrollment CA; it does
not create or trust a second certificate authority.

## Token lifecycle

1. An administrator creates a token through the authenticated management API.
2. Iket generates a random token secret and stores only its SHA-256 digest in
   the token record. The plaintext token is returned once to the administrator.
3. The token has a bounded lifetime. The management API accepts
   `ttl_minutes` from 1 through 1440; an omitted or non-positive value uses
   the 15-minute default.
4. The enrolling client submits the token and a CSR to
   `POST /api/v1/enroll` on the dedicated enrollment listener.
5. Iket verifies the secret in constant time, checks expiry and prior use,
   validates and signs the CSR with the configured enrollment CA, then
   atomically claims the token before returning the certificate. Failed token
   lookups and credential-state checks return one generic invalid-token response to avoid
   exposing whether an ID exists or whether a token is expired or consumed.
6. The token remains visible in the management token inventory as used.
   Administrators can revoke an unused token through
   `DELETE /api/v1/enrollment/tokens/{id}`.

## Enrollment architecture

The enrollment listener is separate from management authentication and remains
anchored to the configured enrollment CA. Management creates and revokes token
records; the enrollment listener only validates a token, validates a CSR, and
requests a one-time claim before returning a signed certificate.

```mermaid
sequenceDiagram
    participant Admin as Management API
    participant Store as Enrollment Token Store
    participant Client as Provisioning Client
    participant CA as Existing Enrollment CA

    Admin->>Store: Create token record (secret digest, expiry)
    Admin-->>Client: Deliver plaintext token once
    Client->>Admin: POST /api/v1/enroll (token + CSR)
    Admin->>Store: Read active token and verify digest/expiry
    Admin->>CA: Validate and sign CSR
    Admin->>Store: Atomic rename {id}.json → {id}.used.json
    Store-->>Admin: Claim won (or already consumed/revoked)
    Admin-->>Client: Signed client certificate + CA certificate
    Admin->>Store: Revoke removes active/consumed record
```

## One-time redemption and crash behavior

A read-then-write update of the token JSON record is not sufficient: two
concurrent requests can both read an unused token and both issue certificates.
Iket now atomically renames the active record from `{id}.json` to
`{id}.used.json` after the CSR has been validated and signed. The rename is
the one-time claim operation; only one request can move the active record.

The active and consumed states are represented by distinct files in the same
directory. Token loading and listing understand both names, and consumed
records remain visible with a `used_at` timestamp. Revocation removes either
state. Since redemption and revocation both operate on the same active record,
the filesystem rename provides a clear ordering: whichever operation removes
or renames the active record first wins.

The claim is deliberately fail-closed. If the process crashes after the rename,
the token remains consumed even if the certificate response was not delivered.
The administrator must issue a new token and retry enrollment. This avoids
turning an uncertain issuance into a reusable credential.

## Storage and high availability

Creating enrollment tokens is also quota-sensitive: the active-token count and
new record write must be one serialized operation. Iket uses an atomic
`.quota.lock` directory in the enrollment-token directory to coordinate token
creators across processes. The lock is held only while listing active records
and persisting the new record. If the lock cannot be acquired within five
seconds, creation fails closed rather than bypassing the configured quota.

The lock is deliberately never stolen based on age. If a process is terminated
while holding it, an operator must first verify that no Iket process is still
performing the protected operation, then remove the stale `.quota.lock`
directory. Do not remove a lock merely because it is old. This coordination
requires a filesystem that provides atomic directory creation for all
participating processes; validate that property for the actual shared storage
before using multiple replicas.

Enrollment records are stored under Iket's configured enrollment-token
directory with restrictive directory and file permissions. The one-time claim
is durable across process restarts.

Enrollment token IDs are fixed-length lowercase hexadecimal values generated
by the server. The parser and every storage operation validate this format
before constructing a filesystem path. Token records are written atomically
with owner-only file permissions inside an owner-only directory. Existing
record files are permission-hardened before reading; symlink and non-regular
record files are rejected (or skipped during inventory), and a record's
embedded ID must match its filename. These checks protect local token storage;
they do not replace the shared-filesystem atomic-rename requirement above.

For multiple gateway replicas, all replicas handling the same token must use
the same shared filesystem, and that filesystem must provide atomic same-volume
rename semantics. Separate local or ephemeral token directories do not provide
cross-replica single-use guarantees. Deployments that cannot meet this storage
contract should keep enrollment on one active instance until a transactional
shared enrollment store is configured. A future storage abstraction can replace
the file rename with a database transaction or conditional state transition
without changing the HTTP contract.


## CSR validation and issued certificate profile

Iket verifies the CSR signature before using its public key. The CSR's subject,
SANs, and requested extensions are not copied into the issued certificate.
The certificate subject is constructed by the server from the enrollment
token's configured client common name, with the organization fixed to
`Iket`. This prevents a client from using a CSR to request another identity
or inject DNS, IP, URI, CA, or other certificate extensions.

The supported client public keys are RSA keys from 2048 through 8192 bits and
ECDSA keys on P-256 or P-384. Other key types and curves are rejected. RSA
certificates receive `digitalSignature` and `keyEncipherment` key usages;
ECDSA certificates receive `digitalSignature` only. All issued certificates
are non-CA certificates restricted to the TLS client-auth extended key usage.

Issued certificate validity is at most 365 days and is always capped at the
enrollment CA's `NotAfter` time. The certificate's `NotBefore` is also kept
within the CA validity interval. Enrollment fails if the CA has insufficient
remaining validity to issue a usable certificate.

## Request limits and operational protection

The enrollment and certificate-upload handlers cap JSON request bodies at
64 KiB. This bounds CSR parsing and prevents unbounded request-body allocation.

The enrollment listener should also be protected by an ingress or network
edge rate limit, especially for invalid-token attempts. The current token
claim is cross-process safe on a shared filesystem with atomic rename, but an
in-process per-IP limiter would not be a reliable fleet-wide abuse control. Do
not treat CORS as a rate limit or authentication mechanism. See the
[enrollment ingress rate-limiting guide](enrollment-ingress-rate-limiting.md)
for an Nginx example and the required network-isolation boundaries.

## Audit events and secrets

The locally managed enrollment CA private key is read only after its file is
verified as a regular non-symlink file and its permissions are tightened to
owner-only (`0600`). Iket also verifies that the configured certificate is a
currently valid CA certificate, that any declared key usage permits certificate
signing, and that the RSA private key matches the CA certificate public key.
Enrollment fails closed when these checks do not pass.

Structured events include token ID, event outcome/reason, client IP, and
client certificate common name where applicable. The raw token, token secret,
private CA key, and request Authorization data must never be logged. The
token secret is returned only when the token is created; list responses expose
metadata and never return the secret or its digest.

Useful event names:

- `enrollment_token_created`
- `enrollment_token_redeemed`
- `enrollment_token_redemption_rejected`
- `enrollment_token_revoked`

Rejected redemption events use bounded reason values such as
`malformed_token`, `not_found`, `invalid_secret`, `already_used`,
`expired`, and `invalid_csr`. Detailed reasons remain in server-side audit
logs only; the public response for malformed, unknown, incorrect, expired,
revoked, and already-consumed tokens is the same HTTP 401 response with error
code `ENROLLMENT_TOKEN_INVALID` and message `Invalid enrollment token`.
Storage failures remain server errors rather than being disguised as invalid
credentials. Invalid CSR data is still reported as a request validation error
after a valid token has been verified.

## Example

Create a short-lived token using the management API:

```http
POST /api/v1/enrollment/tokens
Content-Type: application/json

{
  "name": "edge-gateway-01",
  "ttl_minutes": 15,
  "server_url": "https://gateway.example.com:9443",
  "enroll_url": "https://gateway.example.com:9444/api/v1/enroll",
  "client_cn": "edge-gateway-01"
}
```

The response contains the one-time `token` and the enrollment CA certificate.
Deliver the token to the intended gateway through a protected provisioning
channel. Do not put it in shell history, source control, logs, or tickets.

Redeem it with a CSR:

```http
POST /api/v1/enroll
Content-Type: application/json

{
  "token": "<id>.<secret>",
  "name": "edge-gateway-01",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\\n...\\n-----END CERTIFICATE REQUEST-----"
}
```

A successful redemption returns the signed client certificate and CA
certificate. Repeating the same request, using an expired or revoked token, or
supplying an unknown token ID returns the same generic HTTP 401 invalid-token
response. This avoids turning the enrollment endpoint into a token-ID
enumeration oracle.

## Deployment checklist

- Keep the enrollment listener on TLS and restrict network reachability to
  intended provisioning clients.
- Keep its CORS policy separately opt-in with exact origins only; CORS is not
  authentication.
- Protect the listener with edge rate limiting and connection/request limits.
- Store enrollment records on persistent storage with permissions restricted
  to the Iket service account.
- In a multi-replica deployment, verify shared filesystem atomic rename
  semantics before enabling enrollment on more than one replica.
- Issue a fresh token after an interrupted or uncertain redemption.
- Rotate/revoke issued client certificates through the existing CA and
  certificate lifecycle; token revocation does not revoke certificates already
  issued.

 
## CLI enrollment transport and local key storage

The CLI accepts enrollment and resulting management URLs only as absolute
HTTPS URLs. Enrollment requests use normal certificate-chain and hostname
verification, a 30-second overall timeout, and a 1 MiB response limit. HTTP
redirects are rejected rather than followed: the one-time token and CSR must
not be forwarded to a different endpoint, even when a redirect appears
convenient. The management API client also rejects redirects because its
transport may hold an mTLS client identity.

The CLI stores managed context private keys with mode `0600` and their
containing context directory with mode `0700`. These modes are explicitly
applied when files or directories already exist; creation modes alone do not
tighten existing permissions. Enrollment token bundle output files are also
written with mode `0600`.

Do not use plain HTTP for remote enrollment or management. For local
development, use a separately configured non-enrollment context only when the
operator explicitly accepts the lack of transport encryption.


## Local CLI certificate health

Use `iket context cert-status [name]` to inspect the CA and client certificate stored for a context without contacting the gateway. The command verifies that the client certificate matches its private key, checks that the client certificate chains to the configured CA for client authentication, and reports validity dates and days remaining. Certificates within 30 days of expiry are reported as `expiring`; expired, not-yet-valid, or untrusted client certificates produce a non-zero command result.

This is a local diagnostic, not a renewal or revocation mechanism. It does not prove that the gateway still trusts the CA, that the certificate has not been revoked by an external mechanism, or that the remote endpoint is reachable. Use `iket context test [name]` for an authenticated connectivity check.

## Managed client certificate generations

CLI-issued or locally CA-issued managed client identities are written into a new
version directory beneath `~/.iket/certs/contexts/<context>/`. The CLI writes
into a private staging directory, validates the CA certificate (including CA
constraints and signing usage), verifies the client certificate/private-key
pair, checks current validity, and verifies the client-auth chain. Only then is
the generation directory published with a same-filesystem atomic rename.

Enrollment does not update the context configuration until the newly staged
identity successfully authenticates to the configured gateway. If verification
or config persistence fails, the staged generation is discarded. Previous
generations are not overwritten, so an existing context remains usable until
the replacement is verified and activated. This is local client-credential
rotation support; it does not rotate the gateway's server certificate or CA,
implement server-side certificate revocation, or establish a trust-overlap
policy. Retired generations require a future explicit, reference-aware cleanup
operation; do not delete them manually while a context may still reference one.



## Managed certificate generation inventory and rollback

Use `iket context cert-generations [name]` to inspect versioned managed identities. The inventory reports local validation status, client certificate expiry, the generation currently referenced by the selected context, and all saved contexts whose CA, client certificate, or private-key path points into that generation. Invalid, incomplete, or unsafe generation directories remain visible as invalid rather than being treated as rollback candidates.

Use `iket context cert-rollback <name> <generation>` to roll a saved context back. Generation identifiers must match the generated `v-<32 lowercase hexadecimal characters>` form. Before changing the saved context, the CLI rejects symlinked/non-regular generation files, requires the managed private key to remain mode `0600`, validates the CA/client chain and key pair, and authenticates the candidate identity to that context's configured gateway. A local validation or gateway verification failure leaves the context configuration unchanged. The rollback preserves the context's server URL and other non-certificate settings and does not change which CLI context is globally selected.

The generation inventory is a reference diagnostic, not a garbage collector. No generation deletion is provided by these commands. Keep retired generations until an explicit cleanup operation can prove that no saved context references them. Rollback also does not revoke certificates at the gateway or change server-side CA trust.


## Client certificate revocation enforcement

The gateway can enforce a PEM-encoded X.509 CRL for client certificates by
setting `security.tls.clientCRLFile` alongside `clientCAFile`. The CRL must
be signed by a CA certificate in the configured client CA bundle, must have a
valid `thisUpdate`, and must contain a future `nextUpdate`. Invalid, stale,
not-yet-valid, or incorrectly signed CRLs prevent the TLS listener from
starting; Iket does not silently fall back to accepting certificates without
revocation checks.

CRL enforcement is applied in Go's TLS `VerifyConnection` callback, after
normal chain verification, and therefore covers both the HTTPS and HTTP/3
listeners. It requires `RequireAndVerifyClientCert` or
`VerifyClientCertIfGiven`; modes that accept unverified client certificates
are rejected when a CRL is configured. A revoked leaf certificate is rejected
during the TLS handshake, before an HTTP request reaches gateway middleware.

The CRL is loaded at listener startup. Replacing the CRL file does not update
the in-memory revocation set until the TLS listener is restarted/reloaded.
Operators must publish a fresh CRL before `nextUpdate` and restart or reload
Iket after replacing it. This is CRL-based revocation, not OCSP, and does not
automatically revoke certificates merely because an enrollment token is
revoked. Token revocation only prevents future redemption; already-issued
certificates must be listed in the CRL.

Example:

```yaml
security:
  tls:
    clientCAFile: "/app/certs/ca.crt"
    clientCRLFile: "/app/certs/client.crl"
    clientAuthType: "RequireAndVerifyClientCert"
```

The HTTPS server now uses the same constructed TLS configuration whether TLS
shares the HTTP port or runs on a separate port. HTTP/3 is built from that same
TLS policy (with TLS 1.3 as required by QUIC).


## CA trust overlap and enrollment issuer rotation

Iket separates the client CA trust bundle from the CA used to issue new enrollment certificates. `security.tls.clientCAFile` remains the trust bundle used by TLS client-certificate verification and must contain every CA that should remain trusted during a rotation.

To select the CA that signs newly enrolled clients, configure both `security.tls.enrollmentCAFile` and `security.tls.enrollmentCAKeyFile`. The issuer certificate must also appear in `clientCAFile` as an exact certificate entry; the private key is validated against that certificate and secured as an owner-only regular file. The explicit issuer is intentionally constrained to a CA already trusted by the gateway, avoiding a configuration where Iket issues certificates that its own TLS listener will not trust.

For a staged rotation:

1. Add the replacement CA certificate to the `clientCAFile` bundle while retaining the current CA certificate.
2. Deploy the expanded trust bundle to every gateway and client that must accept certificates from either CA.
3. Configure `enrollmentCAFile` and `enrollmentCAKeyFile` to select the replacement issuer. New enrollments are now issued by that CA; existing certificates issued by the previous CA remain trusted while its certificate remains in the bundle.
4. Re-enroll or otherwise migrate clients, verify that the new identities authenticate successfully, and monitor the remaining old-CA population.
5. Remove the previous CA from the trust bundle only after no active client certificate depends on it. Ensure any applicable CRLs are refreshed and the TLS listener is restarted/reloaded after trust or CRL file changes.

When the explicit issuer fields are omitted, Iket preserves the legacy behavior: the first CA certificate in `clientCAFile` is used for enrollment signing and `ca.key` is read from the same directory. This compatibility mode makes bundle order operationally significant. Prefer the explicit issuer fields for all new deployments and during CA rotation. Explicit mode requires both fields; configuring only one fails closed.

Example:

```yaml
security:
  tls:
    clientCAFile: "/app/certs/client-trust-bundle.pem"
    enrollmentCAFile: "/app/certs/issuer-2027.crt"
    enrollmentCAKeyFile: "/app/certs/issuer-2027.key"
    clientAuthType: "RequireAndVerifyClientCert"
```

The CA trust bundle is returned to enrolling clients so they receive the complete configured trust set, not just the active signing certificate. CA rotation remains an operator-managed rollout: Iket does not automatically distribute trust bundles, reissue existing identities, remove old roots, or reload files dynamically.

### Strict JSON request bodies

Certificate upload, enrollment-token creation, and enrollment redemption accept one JSON value per request body. Trailing JSON values or non-whitespace data are rejected, and the existing 64 KiB request-body limit remains in force. This prevents ambiguous payload interpretation between intermediaries and the application.


## Trusted proxy client-IP attribution

By default, Iket attributes a request to the direct network peer and ignores forwarding headers. If Iket is deployed behind a reverse proxy, configure `security.trustedProxyCIDRs` with the exact proxy address ranges that can connect to the listener. Do not include general client networks or broad private ranges unless every address in those ranges is an administratively trusted proxy.

Example:

```yaml
security:
  trustedProxyCIDRs:
    - "10.20.0.0/24"
    - "2001:db8:1234::/48"
```

When the direct peer belongs to a configured trusted range, Iket parses `X-Forwarded-For` as an IP-only chain and walks it from right to left, skipping trusted proxy hops until it reaches the first untrusted address. That address is used for request attribution and logging in both the phase-based runtime and the modular gateway middleware. The same resolver is shared by both paths. `X-Real-IP`, RFC 7239 `Forwarded`, and vendor-specific client-IP headers are not used. If the direct peer is not trusted, the forwarding header is ignored entirely.

Malformed chains and chains longer than 32 addresses fall back to the direct peer address. Invalid CIDRs prevent the configuration from validating. Configure the reverse proxy to overwrite or append `X-Forwarded-For` consistently, prevent direct client access to the Iket listener, and keep the trusted CIDR list limited to actual proxy egress addresses. Trusted proxy ranges are configuration, not automatic service discovery.
