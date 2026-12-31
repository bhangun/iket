package main

const prebuiltDockerComposeTemplate = `version: "3.8"

services:
  postgres:
    image: ${IKET_POSTGRES_IMAGE:-postgres:16-bookworm}
    container_name: iket-postgres
    restart: unless-stopped
    environment:
      - POSTGRES_DB=${IKET_DB_NAME:-iket}
      - POSTGRES_USER=${IKET_DB_USER:-iket}
      - POSTGRES_PASSWORD=${IKET_DB_PASSWORD:?Set IKET_DB_PASSWORD in .env or the environment}
    volumes:
      - iket-postgres-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${IKET_DB_USER:-iket} -d ${IKET_DB_NAME:-iket}"]
      interval: 10s
      timeout: 5s
      retries: 10

  iket:
    image: ${IKET_IMAGE:-%s}
    container_name: iket
    restart: unless-stopped
    user: "${IKET_UID:-1000}:${IKET_GID:-1000}"
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "${IKET_HTTP_PORT:-%s}:8080"
      - "${IKET_HTTPS_PORT:-%s}:8443"
      - "${IKET_ENROLLMENT_PORT:-%s}:9443"
    environment:
      - TZ=${TZ:-%s}
      - IKET_CERTS_DIR=/app/certs
      - IKET_POSTGRES_URL=postgres://${IKET_DB_USER:-iket}:${IKET_DB_PASSWORD:?Set IKET_DB_PASSWORD in .env or the environment}@postgres:5432/${IKET_DB_NAME:-iket}?sslmode=disable
    command: ["--config", "/app/config/config.yaml", "--services", "/app/config/service.yaml"]
    volumes:
      - ./config:/app/config:ro
      - ./certs:/app/certs:rw
      - ./logs:/app/logs:rw

volumes:
  iket-postgres-data:
`

const prebuiltConfigTemplate = `server:
  port: 8080
  readTimeout: "10s"
  writeTimeout: "10s"
  idleTimeout: "60s"
  enableLogging: true

security:
  tls:
    enabled: true
    port: 8443
    http3Enabled: true
    http3Port: 8443
    http3Datagrams: true
    enrollmentPort: 9443
    enrollmentMaxActive: 10
    certFile: "/app/certs/server.crt"
    keyFile: "/app/certs/server.key"
    clientCAFile: "/app/certs/ca.crt"
    clientAuthType: "RequireAndVerifyClientCert"
    minVersion: "TLS1.3"
    serverNames: ["localhost", "iket"]
    serverIPs: ["127.0.0.1"]
    autoGenerate: true
    generateSharedClient: false
  enableBasicAuth: true
  basicAuthUsers:
    admin: %s
  mutationPolicy:
    enabled: false
    enforcedScopes: ["all"]
    requireLabel: true
    requireNoteForHighImpact: true
    requireChangeRefForHighImpact: true
    requireDifferentReviewerForProposals: false
    minApproversForHighImpactProposals: 0
    requireNotBeforeForHighImpactProposals: false
    requireVerificationForPromotedHighImpactProposals: false
    maxProposalAge: ""
    maxApprovalAge: ""
    blockedApplyWindows: []
    proposalQueue:
      defaultUrgency:
        readyAgingAfter: "1h"
        readyOverdueAfter: "4h"
        blockedAgingAfter: "4h"
        blockedOverdueAfter: "24h"
      environmentUrgency:
        prod:
          readyAgingAfter: "30m"
          readyOverdueAfter: "2h"
      notifications:
        enabled: false
        interval: "15m"
        minNotificationInterval: "5m"
        onlyOnSLABreach: true
        onlyOnChange: true
        environments: ["prod"]
    policyAlertNotifications:
      enabled: false
      interval: "5m"
      minNotificationInterval: "2m"
      onlyOnChange: true
      window: "5m"
      minCount: 3
      minSeverity: "warning"
    limitAlertNotifications:
      enabled: false
      interval: "5m"
      minNotificationInterval: "2m"
      onlyOnChange: true
      window: "5m"
      minCount: 3
      minSeverity: "warning"
      limitTypePolicies:
        concurrency_queue_full:
          warningCount: 2
          elevatedCount: 3
          criticalCount: 4
  limitAlertBucketClasses:
    vip-jwt:
      keyType: "jwt_sub"
      bucketRegex: "^vip-"
  limitAlertProfiles:
    vip-jwt-buckets:
      minLimitAlertSeverity: "critical"
      limitAlertTypes: ["concurrency_queue_full"]
      limitAlertKeyTypes: ["jwt_sub"]
      limitAlertBucketClasses: ["vip-jwt"]
      limitAlertCooldown: "30m"
  notificationWebhooks:
    - name: "ops-events"
      url: "https://ops.example.com/hooks/iket"
      format: "slack"
      events: ["proposal.applied", "proposal.canary_aborted", "proposal.digest", "proposal.sla_stage_changed", "proposal.sla_resolved", "gateway.limit_alert_digest", "gateway.limit_alert", "gateway.limit_alert_opened", "gateway.limit_alert_stage_changed", "gateway.limit_alert_resolved", "gateway.policy_alert_digest", "gateway.policy_alert", "gateway.policy_alert_opened", "gateway.policy_alert_stage_changed", "gateway.policy_alert_resolved"]
      environments: ["prod", "staging"]
      timeout: "3s"
      retryCount: 2
      retryBackoff: "2s"
      signingSecret: "replace-me"
      signatureHeader: "X-Iket-Signature"
      timestampHeader: "X-Iket-Timestamp"
    - name: "ops-escalation"
      url: "https://pager.example.com/hooks/iket"
      events: ["proposal.sla_breach", "gateway.limit_alert"]
      environments: ["prod"]
      limitAlertProfile: "vip-jwt-buckets"
      minLimitAlertSeverity: "critical"
      limitAlertTypes: ["concurrency_queue_full"]
      limitAlertKeyTypes: ["jwt_sub"]
      limitAlertBucketClasses: ["vip-jwt"]
      limitAlertCooldown: "30m"
      minSLABreachTier: "critical"
      minSLABreachCount: 2
      minConsecutiveSLABreaches: 3
      minSLABreachDuration: "15m"
      slaBreachCooldown: "30m"
      timeout: "3s"
      retryCount: 2
      retryBackoff: "2s"

storage:
  mode: "postgres"
  postgres_url: "${IKET_POSTGRES_URL}"
  mirror_files: true

plugins: {}
`

const serviceConfigTemplate = `version: 1
services:
  - name: "Example Service"
    host: "http://localhost:9000/api"
    base_path: "/example"
    routes:
      - path: /hello
        method: GET
        requireAuth: false
        stripPath: false
        backend:
          - url_pattern: /hello
`

const prebuiltEnvTemplate = `IKET_IMAGE=%s
IKET_POSTGRES_IMAGE=postgres:16-bookworm
IKET_UID=%s
IKET_GID=%s
IKET_HTTP_PORT=%s
IKET_HTTPS_PORT=%s
IKET_ENROLLMENT_PORT=%s
IKET_DB_NAME=iket
IKET_DB_USER=iket
IKET_DB_PASSWORD=%s
TZ=%s
`

const dockerSystemdTemplate = `[Unit]
Description=Iket Docker Stack
After=network-online.target docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=%s
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose down
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
`

const hostConfigTemplate = `server:
  port: %s
  readTimeout: "10s"
  writeTimeout: "10s"
  idleTimeout: "60s"
  enableLogging: true

security:
  tls:
    enabled: true
    port: %s
    http3Enabled: true
    http3Port: %s
    http3Datagrams: true
    enrollmentPort: %s
    enrollmentMaxActive: 10
    certFile: "%s"
    keyFile: "%s"
    clientCAFile: "%s"
    clientAuthType: "RequireAndVerifyClientCert"
    minVersion: "TLS1.3"
    serverNames: ["localhost"]
    serverIPs: ["127.0.0.1"]
    autoGenerate: true
    generateSharedClient: false
  enableBasicAuth: true
  basicAuthUsers:
    admin: "%s"
  mutationPolicy:
    enabled: false
    enforcedScopes: ["all"]
    requireLabel: true
    requireNoteForHighImpact: true
    requireChangeRefForHighImpact: true
    requireDifferentReviewerForProposals: false
    minApproversForHighImpactProposals: 0
    requireNotBeforeForHighImpactProposals: false
    requireVerificationForPromotedHighImpactProposals: false
    maxProposalAge: ""
    maxApprovalAge: ""
    blockedApplyWindows: []
    proposalQueue:
      defaultUrgency:
        readyAgingAfter: "1h"
        readyOverdueAfter: "4h"
        blockedAgingAfter: "4h"
        blockedOverdueAfter: "24h"
      environmentUrgency:
        prod:
          readyAgingAfter: "30m"
          readyOverdueAfter: "2h"
      notifications:
        enabled: false
        interval: "15m"
        minNotificationInterval: "5m"
        onlyOnSLABreach: true
        onlyOnChange: true
        environments: ["prod"]
    policyAlertNotifications:
      enabled: false
      interval: "5m"
      minNotificationInterval: "2m"
      onlyOnChange: true
      window: "5m"
      minCount: 3
      minSeverity: "warning"
    limitAlertNotifications:
      enabled: false
      interval: "5m"
      minNotificationInterval: "2m"
      onlyOnChange: true
      window: "5m"
      minCount: 3
      minSeverity: "warning"
      limitTypePolicies:
        concurrency_queue_full:
          warningCount: 2
          elevatedCount: 3
          criticalCount: 4
  limitAlertBucketClasses:
    vip-jwt:
      keyType: "jwt_sub"
      bucketRegex: "^vip-"
  limitAlertProfiles:
    vip-jwt-buckets:
      minLimitAlertSeverity: "critical"
      limitAlertTypes: ["concurrency_queue_full"]
      limitAlertKeyTypes: ["jwt_sub"]
      limitAlertBucketClasses: ["vip-jwt"]
      limitAlertCooldown: "30m"
  notificationWebhooks:
    - name: "ops-events"
      url: "https://ops.example.com/hooks/iket"
      format: "slack"
      events: ["proposal.applied", "proposal.canary_aborted", "proposal.digest", "proposal.sla_stage_changed", "proposal.sla_resolved", "gateway.limit_alert_digest", "gateway.limit_alert", "gateway.limit_alert_opened", "gateway.limit_alert_stage_changed", "gateway.limit_alert_resolved", "gateway.policy_alert_digest", "gateway.policy_alert", "gateway.policy_alert_opened", "gateway.policy_alert_stage_changed", "gateway.policy_alert_resolved"]
      environments: ["prod", "staging"]
      timeout: "3s"
      retryCount: 2
      retryBackoff: "2s"
      signingSecret: "replace-me"
      signatureHeader: "X-Iket-Signature"
      timestampHeader: "X-Iket-Timestamp"
    - name: "ops-escalation"
      url: "https://pager.example.com/hooks/iket"
      events: ["proposal.sla_breach", "gateway.limit_alert"]
      environments: ["prod"]
      limitAlertProfile: "vip-jwt-buckets"
      minLimitAlertSeverity: "critical"
      limitAlertTypes: ["concurrency_queue_full"]
      limitAlertKeyTypes: ["jwt_sub"]
      limitAlertBucketClasses: ["vip-jwt"]
      limitAlertCooldown: "30m"
      minSLABreachTier: "critical"
      minSLABreachCount: 2
      minConsecutiveSLABreaches: 3
      minSLABreachDuration: "15m"
      slaBreachCooldown: "30m"
      timeout: "3s"
      retryCount: 2
      retryBackoff: "2s"

storage:
  mode: "postgres"
  postgres_url: "${IKET_POSTGRES_URL}"
  mirror_files: true

plugins: {}
`

const hostEnvTemplate = `IKET_CONFIG=%s
IKET_SERVICES=%s
IKET_HTTP_PORT=%s
IKET_HTTPS_PORT=%s
IKET_ENROLLMENT_PORT=%s
IKET_POSTGRES_URL=
TZ=%s
`

const hostSystemdTemplate = `[Unit]
Description=Iket Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=-%s
ExecStart=%s --config %s --services %s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`
