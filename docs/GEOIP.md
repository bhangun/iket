# GeoIP Enrichment

Iket can enrich each request with coarse GeoIP fields and expose them to route and BFF templates.

## Trusted Ingress Headers

Use this when a trusted edge, load balancer, CDN, or ingress controller already resolves the client location and sets headers.

```yaml
security:
  geoip:
    enabled: true
    provider: trusted_headers
    trustedHeaders:
      country: ["CF-IPCountry", "CloudFront-Viewer-Country"]
      region: ["X-Vercel-IP-Country-Region"]
      city: ["X-Vercel-IP-City"]
      asn: ["CF-ASN"]
```

Only enable this when public clients cannot spoof those headers. The edge should strip incoming geo headers and set fresh trusted values.

## Local MMDB Database

Use this when Iket should perform lookup locally from a mounted MaxMind, GeoLite2, GeoIP2, DB-IP, or compatible MMDB file. `provider: maxmind` and `provider: mmdb` use the built-in `geoip_mmdb` provider plugin by default.

```yaml
security:
  geoip:
    enabled: true
    provider: maxmind
    databasePath: "/opt/iket/geoip/GeoLite2-City.mmdb"
    asnDatabasePath: "/opt/iket/geoip/GeoLite2-ASN.mmdb"
```

The city/country database provides `country`, `region`, and `city`. The ASN database fills `asn` and `organization`.

## Provider Plugin

Use `provider: plugin` when you want the GeoIP lookup owned by a plugin. This keeps Iket's normalized `{{geo.*}}` contract stable while letting teams swap MMDB providers or build an internal provider later.

```yaml
security:
  geoip:
    enabled: true
    provider: plugin
    plugin: geoip_mmdb

plugins:
  geoip_mmdb:
    databasePath: "/opt/iket/geoip/dbip-city-lite.mmdb"
    asnDatabasePath: "/opt/iket/geoip/GeoLite2-ASN.mmdb"
```

The built-in `geoip_mmdb` plugin accepts MaxMind GeoIP2/GeoLite2 and DB-IP MMDB-compatible files. Custom plugins implement Iket's GeoIP provider interface and return the same normalized fields.

## Route GeoIP Policy

Routes can enforce coarse geography rules before proxying or executing BFF steps. Allow lists require the field to be present and matching. Deny lists reject matching values first.

```yaml
routes:
  - path: "/payments"
    methods: ["POST"]
    geoIPPolicy:
      mode: enforce
      requireGeoIP: true
      allowedCountries: ["ID", "SG"]
      deniedASNs: ["64512"]
    backend:
      - url_pattern: "/payments"
```

The policy supports `mode`, `requireGeoIP`, `allowedCountries`, `deniedCountries`, `allowedRegions`, `deniedRegions`, `allowedASNs`, `deniedASNs`, `allowedOrganizations`, and `deniedOrganizations`. `mode` defaults to `enforce`. Use `mode: audit` to record would-be rejects as `geoip_policy_audit` policy hits while still allowing the request. Audit hits appear in `iket gateway policy-hits` with `audit_total` / `enforced_total` counters and first/last-seen timestamps; use `--mode audit`, `--service-name`, `--route-path`, or `--reason geoip_policy_audit` to focus rehearsal findings, and `--min-count` to hide low-volume reason/route rows while keeping raw totals intact. Audit hits are excluded from `policy-alerts` / `notify-policy-alerts` unless `--include-audit` is set. Once a policy alert lifecycle opens an incident, `iket gateway policy-incidents` can list it, `assign-policy-incident` can set the owning reviewer/team, and `acknowledge-policy-incident` / `snooze-policy-incident` can quiet repeated notifications during a controlled rollout. Use `iket gateway policy-incidents --refresh --include-audit` when an operator wants to materialize the current rehearsal findings into incident state on demand, or `iket gateway notify-policy-incident-attention --refresh --include-audit` to push stale or critical incident attention digests to configured webhooks.

`iket gateway route-policy` and `iket gateway route-policy-diff` include `GeoIPPolicy.*` fields in the effective policy output, so CI gates can catch route geography policy drift with the existing guardrail diff checks.

## Use Both

`provider: both` reads trusted headers first, then fills missing fields from the local MMDB database.

```yaml
security:
  geoip:
    enabled: true
    provider: both
    databasePath: "/opt/iket/geoip/GeoLite2-City.mmdb"
    asnDatabasePath: "/opt/iket/geoip/GeoLite2-ASN.mmdb"
    trustedHeaders:
      country: ["CF-IPCountry"]
      asn: ["CF-ASN"]
```

## Forward GeoIP To Upstreams

Route and BFF templates can use:

- `{{geo.country}}`
- `{{geo.region}}`
- `{{geo.city}}`
- `{{geo.asn}}`
- `{{geo.organization}}`
- `{{geo.source}}`

```yaml
requestHeaders:
  X-Iket-Geo-Country: "{{geo.country}}"
  X-Iket-Geo-Region: "{{geo.region}}"
  X-Iket-Geo-ASN: "{{geo.asn}}"
  X-Iket-Geo-Source: "{{geo.source}}"
```
