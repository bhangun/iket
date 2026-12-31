# Management and enrollment CORS

Iket does not grant browser access to management or enrollment endpoints by
default. The previous hard-coded wildcard response has been removed.

Configure exact browser origins under `security.managementCORS` when a
management console must call the API from a browser:

```yaml
security:
  managementCORS:
    allowedOrigins:
      - https://console.example.com
    allowedMethods:
      - GET
      - POST
      - PUT
    allowedHeaders:
      - Authorization
      - Content-Type
    exposedHeaders:
      - X-Request-Id
    allowCredentials: true
    maxAge: 600
```

The management API still enforces mTLS, Basic Auth, and endpoint RBAC on every
actual request. CORS only controls browser access; it is not an authentication
or authorization mechanism.

Enrollment runs on a separate TLS listener and has an independent opt-in
policy under `security.enrollmentCORS`:

```yaml
security:
  enrollmentCORS:
    allowedOrigins:
      - https://provision.example.com
    allowedMethods:
      - POST
    allowedHeaders:
      - Content-Type
    maxAge: 300
```

Enrollment CORS permits POST only. Management and enrollment origin lists are
never shared. If either policy is omitted, browser preflight requests for that
listener are denied and no CORS allow-origin header is emitted.

Allowed origins must be exact `http://` or `https://` origins (scheme, host,
and optional port only). Wildcards, paths, credentials, query strings, and
fragments are rejected. Methods are restricted to the listener's supported
methods; headers must be explicit HTTP header names. `maxAge` is limited to
86400 seconds.

Existing deployments that rely on browser-based management or enrollment must
add the relevant explicit origin configuration before upgrading. Non-browser
CLI and service-to-service clients are not affected by CORS.

## Enrollment token security

CORS is independent of enrollment-token security. Tokens expire, are stored as
hashes, and are consumed through an atomic one-time claim before a signed
certificate is returned. See [Certificate enrollment security](enrollment-hardening.md)
for the token lifecycle, request limits, audit events, shared-storage contract,
and deployment checklist.
