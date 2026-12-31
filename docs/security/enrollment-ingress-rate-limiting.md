# Enrollment ingress rate limiting

Iket's `POST /api/v1/enroll` endpoint is intentionally unauthenticated at the
HTTP layer: possession of a valid, single-use enrollment token is the
credential. Keep the listener private where possible and apply abuse controls
at the network ingress.

## What Iket enforces

The handler limits the JSON request body to 64 KiB and returns the same
`401 ENROLLMENT_TOKEN_INVALID` response for malformed, unknown, incorrect,
expired, revoked, and already-consumed tokens. It does **not** currently
provide a built-in fleet-wide request-rate limiter for the enrollment listener.

The gateway's configured route rate limiter is process-local and applies to
configured proxy routes; it is not automatically applied to
`RegisterEnrollmentRoutes`. Do not assume that gateway route rate-limit
policies protect this separate listener. A process-local limiter on each
replica would also multiply the effective allowance and would not provide a
shared fleet-wide limit.

For production, use a reverse proxy, API gateway, WAF, or load balancer with a
shared/distributed rate-limit facility. If the ingress cannot share counters
across replicas, treat the limit as per-ingress-instance and size/scale it
accordingly.

## Nginx example

This example terminates the public TLS connection at Nginx, applies a
per-client-address request limit, and re-encrypts traffic to Iket's private
TLS enrollment listener. Replace the certificate paths and internal hostname
with values from your deployment.

Place the shared zones in the Nginx `http` context:

```nginx
http {
    # Five requests per minute per client address, with a small burst.
    limit_req_zone  $binary_remote_addr zone=iket_enroll_rate:10m rate=5r/m;
    limit_conn_zone $binary_remote_addr zone=iket_enroll_conn:10m;

    server {
        listen 443 ssl;
        server_name enroll.example.com;

        ssl_certificate     /etc/nginx/tls/enroll.example.com.crt;
        ssl_certificate_key /etc/nginx/tls/enroll.example.com.key;

        # Do not expose the management API through this virtual host.
        location = /api/v1/enroll {
            limit_req  zone=iket_enroll_rate burst=5 nodelay;
            limit_conn iket_enroll_conn 5;
            limit_req_status 429;

            client_max_body_size 64k;
            client_body_timeout 10s;
            proxy_connect_timeout 3s;
            proxy_send_timeout 10s;
            proxy_read_timeout 10s;
            proxy_request_buffering on;

            proxy_pass https://iket-enrollment.internal:9444;
            proxy_ssl_server_name on;
            proxy_ssl_name iket-enrollment.internal;
            proxy_ssl_trusted_certificate /etc/nginx/tls/iket-internal-ca.pem;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;

            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
        }

        location / {
            return 404;
        }
    }
}
```

Validate the configuration before reload:

```bash
nginx -t
nginx -s reload
```

The example's `5r/m` rate and burst are starting values, not universal
capacity recommendations. Tune them against legitimate enrollment concurrency,
provisioning retry behavior, and the expected client population. Monitor 429
responses and ingress saturation; do not increase limits solely to suppress
alerts.

## When another load balancer is in front

If Nginx receives traffic from a load balancer, `$binary_remote_addr` is
normally the load balancer address unless Nginx's real-IP module is configured.
Only trust the exact load-balancer source CIDRs, and ensure that the load
balancer overwrites the client-address header rather than accepting an
arbitrary client-supplied value. Do not use a broad private network as a
trusted source range.

The Nginx rate-limit key and Iket's request-attribution policy are separate
controls. Iket ignores forwarding headers unless the direct peer is in
`security.trustedProxyCIDRs`; enrollment rejection logs currently use the
direct peer address. Do not assume the Nginx-derived client address is
automatically reflected in Iket's enrollment audit logs.

## Network and deployment requirements

- Bind Iket's enrollment listener to a private interface or private network;
  allow inbound access only from the ingress tier.
- Do not publish the Iket enrollment port directly to the Internet when the
  proxy is intended to be the only public entry point.
- Keep the enrollment listener on TLS even when the public proxy terminates
  TLS; verify the upstream certificate as in the example.
- Expose only `POST /api/v1/enroll` on the enrollment virtual host. Keep
  management endpoints on a separate listener and access policy.
- Apply connection limits, request-body limits, request timeouts, and
  distributed rate limits at the ingress.
- For multiple ingress replicas, use a shared rate-limit backend or a load
  balancer policy that enforces the intended aggregate limit.
- Keep the token store on the persistent shared storage required by the
  [enrollment security contract](../security/enrollment-hardening.md).

These controls reduce brute-force and resource-exhaustion exposure; they do
not replace short token lifetimes, single-use token claims, TLS, or network
isolation.
