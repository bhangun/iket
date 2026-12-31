# Identity Federation Architecture

This document proposes a federation-agnostic authentication and authorization model for Iket.

## Goals

- Keep Iket usable with built-in auth modules for common gateway needs.
- Avoid hard lock-in to a single IAM such as Keycloak.
- Support multiple identity scenarios:
  - user-to-service
  - service-to-service
  - operator/admin
  - LDAP / Active Directory workforce login
  - partner/external client
- Normalize claims from different IAM systems into one internal identity model.
- Keep route policy and authorization logic stable even when the upstream IAM changes.

## Non-Goals

- Replacing a full external IAM or IdP.
- Building a custom user directory.
- Hard-coding Keycloak-specific semantics into the core route model.

## Recommendation

Iket should provide:

1. Built-in advanced auth modules for the common enforcement path.
2. A federation abstraction over external identity providers.
3. A normalized internal identity model used by route authorization.
4. Optional provider adapters with extra helpers for systems such as Keycloak.

## Core Design

### 1. Separate provider, strategy, and policy

The model should be split into:

- `identity.providers`
  - where trust comes from
  - OIDC issuer, JWKS, introspection, LDAP directory, mTLS trust anchor, API key directory, etc.
- `auth.strategies`
  - how a route authenticates requests
  - JWT verification, introspection, LDAP bind, mTLS subject mapping, API key lookup
- `authorization.policies`
  - how Iket decides whether the normalized identity can use a route

This keeps the route contract stable.

### 2. Normalize identity before authorization

Different IAM products emit different claim shapes. Iket should convert all successful authentication results into one internal model.

Suggested normalized model:

```yaml
identity_context:
  subject: "user-123"
  issuer: "https://iam.example.com/realms/prod"
  provider: "main"
  authentication_method: "jwt"
  client_id: "orders-ui"
  tenant: "jahsy"
  roles: ["admin", "orders.viewer"]
  groups: ["ops", "payments"]
  scopes: ["orders.read", "orders.write"]
  attributes:
    email: "user@example.com"
    region: "ap-southeast-1"
```

Authorization policies should target this normalized shape instead of raw provider claims.

### 3. Treat Keycloak as first-class, but not special-cased in the core

Keycloak is a strong first integration target because it is common and self-hostable, but the core model should still be generic.

Recommended approach:

- generic OIDC / OAuth2 provider abstraction in core
- optional provider helper package for Keycloak-specific mapping

Examples of Keycloak-focused helpers:

- realm role extraction
- client role extraction
- token exchange compatibility later
- UMA / RPT compatibility later
- realm-to-tenant mapping

## Proposed Config Shape

```yaml
identity:
  providers:
    main:
      type: oidc
      issuer: "https://iam.example.com/realms/prod"
      jwks_uri: "https://iam.example.com/realms/prod/protocol/openid-connect/certs"
      introspection_uri: "https://iam.example.com/realms/prod/protocol/openid-connect/token/introspect"
      client_id: "iket-gateway"
      client_secret_ref: "env:IKET_IAM_CLIENT_SECRET"
    directory:
      type: ldap
      url: "ldaps://ldap.example.com:636"
      base_dn: "dc=example,dc=com"
      bind_dn: "cn=iket-reader,ou=svc,dc=example,dc=com"
      bind_password_ref: "env:IKET_LDAP_BIND_PASSWORD"
      user_filter: "(uid={{username}})"
      group_filter: "(member={{dn}})"

Supported secret ref forms:

- `env:IKET_IAM_CLIENT_SECRET`
- `file:/run/secrets/iket-iam-client-secret`
- `literal:super-secret-for-local-dev`
- raw inline value for backward compatibility

LDAP providers use the same model through `bind_password_ref`.

  claim_maps:
    default:
      subject: "sub"
      client_id: "azp"
      scopes:
        - "scope"
        - "scp"
      roles:
        - "realm_access.roles"
        - "resource_access.iket.roles"
      groups:
        - "groups"
      tenant:
        - "tenant"
        - "realm"

auth:
  strategies:
    public:
      type: anonymous

    user_jwt:
      type: oidc_jwt
      provider: "main"
      claim_map: "default"
      allowed_audiences: ["orders-api", "gateway"]
      allowed_algorithms: ["RS256"]

    service_token:
      type: oauth2_introspection
      provider: "main"
      claim_map: "default"
      cache_ttl: "30s"

    api_clients:
      type: api_key
      header: "X-API-Key"

    staff_directory:
      type: ldap_bind
      provider: "directory"

authorization:
  policies:
    admin_only:
      all_of:
        - roles_any: ["admin"]

    orders_read:
      all_of:
        - scopes_any: ["orders.read"]

    partner_orders_write:
      all_of:
        - scopes_any: ["orders.write"]
        - groups_any: ["partner"]
```

Route usage:

```yaml
identityProjectionPresets:
  minimal_user:
    subjectHeader: "X-Iket-Subject"
    clientIDHeader: "X-Iket-Client-ID"

services:
  - name: "orders"
    identityProjectionPresets:
      tenant_headers:
        tenantHeader: "X-Iket-Tenant"

    routes:
      - path: "/orders"
        method: "GET"
        auth_strategy: "user_jwt"
        authorization_policy: "orders_read"
        identityProjectionPresetChain: ["minimal_user", "tenant_headers"]
        identityProjection:
          scopesHeader: "X-Iket-Scopes"
          attributeHeaders:
            region: "X-Iket-Region"

      - path: "/admin"
        method: "POST"
        auth_strategy: "service_token"
        authorization_policy: "admin_only"
```

This lets Iket standardize safe upstream identity shapes through reusable presets while still allowing route-local overrides when a backend needs one extra field.

## Built-in Modules Iket Should Keep

These should remain built-in, stable, and well-governed:

- API key authentication
- JWT verification
- OAuth2 token introspection
- mTLS identity extraction
- claim normalization
- route authorization policies
- auth context propagation to upstreams

The external federation piece should plug into these modules, not replace them.

## Authorization Model

Iket should support layered authorization with composable conditions:

- `scopes_any`
- `scopes_all`
- `roles_any`
- `roles_all`
- `groups_any`
- `claims_match`
- `client_ids`
- `tenants`
- `methods`
- `paths`
- `all_of`
- `any_of`
- `not`

This is enough to cover most IAM-backed gateway use cases before needing an external PDP.

## Upstream Propagation

After authorization, Iket should be able to forward a controlled identity projection upstream.

Recommended propagation options:

- selected headers only
- selected normalized claims only
- signed downstream identity envelope later

Examples:

- `X-Iket-Subject`
- `X-Iket-Tenant`
- `X-Iket-Roles`
- `X-Iket-Scopes`
- `X-Iket-Client-ID`

This should be explicit and allow redaction/minimization.

## Extensibility

Define interfaces early so new providers do not force route-model churn.

Suggested boundaries:

- provider resolver
- token validator
- introspection client
- claim mapper
- normalized identity builder
- authorization evaluator
- upstream identity propagator

That also leaves room for later integration with:

- OPA
- Cedar-like policy engines
- enterprise PDPs

## Recommended Phases

### Phase 1

- Add `identity.providers`
- Add `auth.strategies`
- Add normalized identity context
- Add generic OIDC JWT validation

### Phase 2

- Add OAuth2 introspection strategy
- Add claim mapping configuration
- Add route `authorization_policy`

### Phase 3

- Add Keycloak helper mappings
- Add tenant/realm-aware authorization
- Add claim propagation controls

### Phase 4

- Add external PDP adapter
- Add richer policy composition
- Add advanced delegation / token exchange cases

## Why This Shape Fits Iket

- It matches the gateway role better than embedding one IAM deeply into routes.
- It preserves a stable client/operator contract.
- It supports built-in governance while still allowing federation.
- It lets Keycloak be excellent without making Keycloak mandatory.

## Recommendation Summary

Iket should be:

- built-in for core auth enforcement
- federation-agnostic for IAM integration
- normalized internally for authorization
- adapter-friendly for future providers

That gives Iket a strong identity architecture without provider lock-in.

## Current Repository Status

The repository now includes an active Phase 1 step for this design:

- config schema for `identity.providers`
- config schema for `identity.claim_maps`
- config schema for `auth.strategies`
- config schema for `authorization.policies`
- route references for `auth_strategy` and `authorization_policy`
- normalized `authcontext.IdentityContext`
- runtime route enforcement for `auth_strategy`
- runtime route enforcement for `authorization_policy`
- normalized JWT claim propagation for tenant-aware and claim-aware authorization

The current runtime slice is intentionally provider-agnostic:

- `oidc_jwt` strategies can validate authenticated principal source, issuer, and allowed audiences
- `oidc_jwt` strategies can now authenticate directly from provider `jwks_uri`
- `oidc_jwt` strategies can also discover `jwks_uri` from standard OIDC issuer metadata
- `oauth2_introspection` strategies can now authenticate directly from provider `introspection_uri`
- `oauth2_introspection`, `api_key`, `mtls`, and `anonymous` strategy types now have runtime matching hooks
- authorization policies can evaluate normalized scopes, roles, groups, client IDs, tenants, and mapped claims
- configured `claim_maps` can now shape JWT-derived roles, groups, scopes, client IDs, and tenant claims from provider-specific layouts
- configured `claim_maps` also shape introspection-derived identity from opaque-token IAM responses
- provider secret refs now support `env:`, `file:`, `literal:`, and raw inline values
- JWT secret and public-key material now support the same shared ref model across plugin and built-in gateway paths
- TLS certificate, private-key, and client-CA material now support the same shared ref model across built-in server TLS and TLS or mTLS plugins
- route-level `identityProjection` can now forward selected normalized identity fields to upstream services through explicit headers
- `identityProjectionPresets` can now be defined globally, at the service level, or on a route, then selected with `identityProjectionPreset` or layered with `identityProjectionPresetChain`
- built-in projection presets now include `minimal_user`, `service_identity`, and `tenant_only`, and configured presets can still override those names intentionally
- `iket gateway route-policy` and the matching management API inspection now surface the resolved identity projection preset stack, effective forwarded headers, and per-field source attribution

Full remote OIDC discovery, JWKS federation, and provider-specific helpers are still follow-on steps. The current code now provides both a governed contract and a real enforcement path, so future IAM integrations can extend behavior without redesigning the route model.
