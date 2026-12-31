# Iket Management API Specification

This document defines the REST API for the Iket API Gateway management console.

## Base URL
```
https://localhost:8080/api/v1
```
*Note: HTTPS is required when mTLS is enabled.*

## Authentication
All endpoints are secured by a two-layer authentication mechanism:

### 1. Transport Layer (mTLS)
The client must provide a valid X.509 certificate signed by the CA trusted by the gateway.

### 2. Application Layer (Basic Auth)
All requests must include standard Basic Authentication headers.

```http
Authorization: Basic <base64(username:password)>
```

## API Endpoints

### 1. Gateway Management

#### Get Gateway Status
```http
GET /gateway/status
```

**Response:**
```json
{
  "status": "UP",
  "timestamp": "2026-04-18T15:30:00Z"
}
```

#### Get Gateway Configuration
```http
GET /gateway/config
```

**Response:**
```json
{
  "server": {
    "port": 8080,
    "readTimeout": "10s",
    "writeTimeout": "10s",
    "idleTimeout": "60s",
    "enableLogging": true
  },
  "security": {
    "tls": {
      "enabled": true,
      "certFile": "/app/certs/server.crt",
      "keyFile": "/app/certs/server.key",
      "clientCAFile": "/app/certs/ca.crt",
      "clientAuthType": "RequireAndVerifyClientCert"
    },
    "enableBasicAuth": true,
    "basicAuthUsers": null,
    "ipWhitelist": [],
    "headers": {},
    "clients": {},
    "jwt": {
      "enabled": false,
      "secret": "REDACTED"
    }
  },
  "services": [
    {
      "version": 1,
      "services": [
        {
          "name": "User Service",
          "host": "http://user-service:8000",
          "routes": []
        }
      ]
    }
  ],
  "plugins": {}
}
```

#### Update Gateway Configuration
```http
PUT /gateway/config
Content-Type: application/json
```

**Request Body:**
```json
{
  "server": {
    "port": 8080
  },
  "routes": [
    {
      "path": "/api/*",
      "destination": "http://backend:3000",
      "methods": ["GET", "POST"]
    }
  ]
}
```

Gateway config update requests use the management API strict JSON guard: the
media type must be JSON, the body must be no larger than 2 MiB, duplicate
fields are rejected, and only one JSON document is accepted. The config schema
validation still runs after decoding for both `strategy=replace` and
`strategy=merge`.

**Response:**
```json
{
  "success": true,
  "message": "Configuration updated successfully",
  "reload_required": true
}
```

#### Reload Gateway Configuration
```http
POST /gateway/reload
```

**Response:**
```json
{
  "success": true,
  "message": "Configuration reloaded successfully",
  "timestamp": "2024-01-15T12:45:00Z"
}
```

#### Get Gateway Metrics
```http
GET /gateway/metrics
```

**Response:**
```json
{
  "requests": {
    "total": 15420,
    "successful": 15380,
    "failed": 40,
    "rate_per_minute": 120
  },
  "response_times": {
    "average": 45.2,
    "p95": 120.5,
    "p99": 250.1
  },
  "errors": {
    "4xx": 25,
    "5xx": 15
  },
  "connections": {
    "active": 42,
    "total": 15420
  }
}
```

### 2. Plugin Management

#### List All Plugins
```http
GET /plugins
```

**Response:**
```json
{
  "plugins": [
    {
      "name": "rate_limiter",
      "type": "ratelimit",
      "enabled": true,
      "status": "healthy",
      "tags": {
        "category": "security",
        "middleware": "true"
      }
    },
    {
      "name": "jwt_auth",
      "type": "auth",
      "enabled": true,
      "status": "healthy",
      "tags": {
        "category": "auth",
        "middleware": "true"
      }
    }
  ]
}
```

#### Get Plugin Details
```http
GET /plugins/{name}
```

**Response:**
```json
{
  "name": "rate_limiter",
  "type": "ratelimit",
  "enabled": true,
  "status": "healthy",
  "config": {
    "enabled": true,
    "requests_per_second": 100,
    "burst_size": 10
  },
  "health": {
    "status": "healthy",
    "last_check": "2024-01-15T12:45:00Z",
    "message": "Plugin is functioning normally"
  },
  "metrics": {
    "requests_processed": 15420,
    "requests_blocked": 150,
    "active_connections": 42
  }
}
```

#### Update Plugin Configuration
```http
PUT /plugins/{name}/config
Content-Type: application/json
```

**Request Body:**
```json
{
  "enabled": true,
  "requests_per_second": 200,
  "burst_size": 20
}
```

Plugin config payloads are plugin-specific maps, so plugin-defined keys remain
flexible. The management API still applies the strict JSON guard: the media
type must be JSON, the body must be no larger than 1 MiB, duplicate fields are
rejected, and only one JSON document is accepted.

**Response:**
```json
{
  "success": true,
  "message": "Plugin configuration updated",
  "reload_required": false
}
```

#### Enable Plugin
```http
POST /plugins/{name}/enable
```

**Response:**
```json
{
  "success": true,
  "message": "Plugin enabled successfully"
}
```

#### Disable Plugin
```http
POST /plugins/{name}/disable
```

**Response:**
```json
{
  "success": true,
  "message": "Plugin disabled successfully"
}
```

#### Get Plugin Health
```http
GET /plugins/{name}/health
```

**Response:**
```json
{
  "status": "healthy",
  "last_check": "2024-01-15T12:45:00Z",
  "message": "Plugin is functioning normally",
  "details": {
    "connections": 42,
    "errors": 0
  }
}
```

#### Get Plugin Status
```http
GET /plugins/{name}/status
```

**Response:**
```json
{
  "status": "Rate Limiter: Enabled (requests: 15420, blocked: 150)",
  "enabled": true,
  "last_update": "2024-01-15T12:45:00Z"
}
```

### 3. Service & Route Management

#### List All Services
```http
GET /services
```

**Response:**
```json
{
  "services": [
    {
      "name": "orders",
      "host": "http://orders.internal",
      "base_path": "/api",
      "routes": []
    }
  ]
}
```

#### Create Or Merge Services
```http
POST /services?strategy=merge
Content-Type: application/json
```

**Request Body:**
```json
{
  "services": [
    {
      "name": "orders",
      "host": "http://orders.internal",
      "routes": [
        {
          "path": "/orders",
          "methods": ["GET"],
          "backend": [
            {
              "url_pattern": "/orders",
              "host": "http://orders.internal"
            }
          ]
        }
      ]
    }
  ]
}
```

Use `strategy=replace` to replace the full remote service set. Add
`dry_run=true` to preview without mutating live configuration, or
`proposal=true` to create a governed proposal.

Service create/update requests use the management API strict JSON guard: the
media type must be JSON, the body must be no larger than 1 MiB, duplicate
fields and unknown fields are rejected, and only one JSON document is accepted.
Duplicate-field errors include `details.issue=duplicate_json_field` and the
offending `details.field`.

#### Update Service
```http
PUT /services/{name}
Content-Type: application/json
```

**Request Body:**
```json
{
  "description": "Primary order service",
  "host": "http://orders-v2.internal",
  "base_path": "/api",
  "routes": []
}
```

`dry_run=true` previews the route additions/updates and service metadata
changes without applying them.

#### List All Routes
```http
GET /routes
```

**Response:**
```json
{
  "routes": [
    {
      "id": "route-1",
      "path": "/api/*",
      "destination": "http://backend:3000",
      "methods": ["GET", "POST", "PUT", "DELETE"],
      "require_auth": true,
      "timeout": 30,
      "strip_path": false,
      "enabled": true,
      "stats": {
        "requests": 15420,
        "errors": 5,
        "avg_response_time": 45.2
      }
    }
  ]
}
```

// Note: The actual configuration is now service-based. When creating or updating a route, the request should specify the service context. Example request bodies should reflect the new structure if your management API supports service-based route creation.

#### Get Route Details
```http
GET /routes/{id}
```

**Response:**
```json
{
  "id": "route-1",
  "path": "/api/*",
  "destination": "http://backend:3000",
  "methods": ["GET", "POST", "PUT", "DELETE"],
  "require_auth": true,
  "timeout": 30,
  "strip_path": false,
  "active": true,
  "created_at": "2024-01-15T10:30:00Z",
  "updated_at": "2024-01-15T12:45:00Z",
  "stats": {
    "requests": 15420,
    "successful": 15380,
    "failed": 40,
    "avg_response_time": 45.2,
    "p95_response_time": 120.5,
    "error_rate": 0.26
  }
}
```

#### Create Route
```http
POST /routes
Content-Type: application/json
```

**Request Body:**
```json
{
  "service_name": "orders",
  "route": {
    "path": "/v2/orders",
    "methods": ["GET", "POST"],
    "requireAuth": true,
    "stripPath": true,
    "backend": [
      {
        "url_pattern": "/v2/orders",
        "host": "http://orders-v2.internal"
      }
    ]
  }
}
```

The shorthand top-level fields `path`, `method`, `methods`, `backend`,
`enabled`, `requireAuth`/`require_auth`, `stripPath`/`strip_path`, and
`requireJwt`/`require_jwt` are also accepted for simple route creation.
Route create and update requests use the management API strict JSON guard:
the media type must be JSON, the body must be no larger than 256 KiB,
duplicate fields are rejected, and only one JSON document is accepted.
Create requests also reject unknown top-level fields.

**Response:**
```json
{
  "success": true,
  "message": "Route created successfully",
  "data": {
    "route_id": "route-2",
    "summary": {
      "action": "create"
    }
  }
}
```

#### Update Route
```http
PUT /routes/{id}
Content-Type: application/json
```

**Request Body:**
```json
{
  "destination": "http://backend-new:3002",
  "timeout": 45
}
```

**Response:**
```json
{
  "success": true,
  "message": "Route updated successfully",
  "data": {
    "route_id": "route-2",
    "summary": {
      "action": "update"
    }
  }
}
```

#### Delete Route
```http
DELETE /routes/{id}
```

**Response:**
```json
{
  "success": true,
  "message": "Route deleted successfully"
}
```

#### Enable/Disable Route
```http
POST /routes/{id}/enable
POST /routes/{id}/disable
```

**Response:**
```json
{
  "success": true,
  "message": "Route enabled/disabled successfully"
}
```

### 4. Monitoring & Logs

#### Get Recent Logs
```http
GET /logs?limit=100&level=error&since=2024-01-15T12:00:00Z
```

**Response:**
```json
{
  "logs": [
    {
      "timestamp": "2024-01-15T12:45:30Z",
      "level": "error",
      "message": "Backend service unavailable",
      "route_id": "route-1",
      "client_ip": "192.168.1.100",
      "request_id": "req-12345"
    }
  ],
  "total": 100,
  "has_more": true
}
```

#### Stream Live Logs (Server-Sent Events)
```http
GET /logs/stream
Accept: text/event-stream
```

**Response:**
```
event: log
data: {"timestamp":"2024-01-15T12:45:30Z","level":"info","message":"Request processed"}

event: log
data: {"timestamp":"2024-01-15T12:45:31Z","level":"error","message":"Backend error"}
```

#### Get System Metrics
```http
GET /metrics/system
```

**Response:**
```json
{
  "cpu": {
    "usage_percent": 25.5,
    "cores": 8
  },
  "memory": {
    "total_mb": 16384,
    "used_mb": 8192,
    "usage_percent": 50.0
  },
  "disk": {
    "total_gb": 500,
    "used_gb": 250,
    "usage_percent": 50.0
  },
  "network": {
    "bytes_in": 1048576,
    "bytes_out": 2097152
  }
}
```

### 5. Real-time Updates (WebSocket)

#### Connect to Status Updates
```http
GET /ws/status
Upgrade: websocket
```

**Message Format:**
```json
{
  "type": "status_update",
  "data": {
    "status": "running",
    "active_connections": 42,
    "total_requests": 15420
  }
}
```

#### Connect to Metrics Updates
```http
GET /ws/metrics
Upgrade: websocket
```

**Message Format:**
```json
{
  "type": "metrics_update",
  "data": {
    "requests_per_minute": 120,
    "avg_response_time": 45.2,
    "error_rate": 0.26
  }
}
```

#### Connect to Log Updates
```http
GET /ws/logs
Upgrade: websocket
```

**Message Format:**
```json
{
  "type": "log_entry",
  "data": {
    "timestamp": "2024-01-15T12:45:30Z",
    "level": "info",
    "message": "Request processed",
    "route_id": "route-1"
  }
}
```

### 6. Certificate Management

#### List Certificates
```http
GET /certificates
```

**Response:**
```json
{
  "certificates": [
    {
      "id": "cert-1",
      "name": "main-cert",
      "type": "tls",
      "subject": "CN=example.com",
      "issuer": "CN=Let's Encrypt",
      "valid_from": "2024-01-01T00:00:00Z",
      "valid_until": "2024-04-01T00:00:00Z",
      "status": "valid"
    }
  ]
}
```

#### Upload Certificate
```http
POST /certificates
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "main-cert",
  "type": "tls",
  "cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
}
```

The request body is decoded with the management API strict JSON guard: the
media type must be `application/json` or an `+json` type, the body must be no
larger than 1 MiB, unknown fields are rejected, duplicate fields are rejected,
and only one JSON document is accepted. Duplicate fields return structured
details:

```json
{
  "error": {
    "code": "CERTIFICATE_INVALID_PAYLOAD",
    "message": "Invalid certificate payload",
    "details": {
      "issue": "duplicate_json_field",
      "field": "name"
    }
  }
}
```

Oversized bodies return `REQUEST_BODY_TOO_LARGE` with HTTP `413`; unsupported
media types return `UNSUPPORTED_MEDIA_TYPE` with HTTP `415`.

**Response:**
```json
{
  "success": true,
  "message": "Certificate uploaded successfully",
  "data": {
    "certificate_id": "cert-2"
  }
}
```

#### Delete Certificate
```http
DELETE /certificates/{id}
```

**Response:**
```json
{
  "success": true,
  "message": "Certificate deleted successfully"
}
```

### 7. Backup & Restore

#### Create Backup
```http
POST /backup
```

**Response:**
```json
{
  "success": true,
  "backup_id": "backup-2024-01-15-12-45",
  "filename": "iket-backup-2024-01-15-12-45.tar.gz",
  "size_bytes": 1048576,
  "created_at": "2024-01-15T12:45:00Z"
}
```

#### List Backups
```http
GET /backups
```

**Response:**
```json
{
  "backups": [
    {
      "id": "backup-2024-01-15-12-45",
      "filename": "iket-backup-2024-01-15-12-45.tar.gz",
      "size_bytes": 1048576,
      "created_at": "2024-01-15T12:45:00Z"
    }
  ]
}
```

#### Restore Backup
```http
POST /backup/{id}/restore
```

**Response:**
```json
{
  "success": true,
  "message": "Backup restored successfully",
  "restart_required": true
}
```

## Error Responses

All endpoints return consistent error responses:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid configuration",
    "details": {
      "field": "port",
      "issue": "Port must be between 1 and 65535"
    }
  }
}
```

### Common Error Codes
- `AUTHENTICATION_REQUIRED`: Missing or invalid authentication
- `PERMISSION_DENIED`: Insufficient permissions
- `VALIDATION_ERROR`: Invalid request data
- `REQUEST_BODY_TOO_LARGE`: Request JSON exceeded the endpoint body-size limit
- `UNSUPPORTED_MEDIA_TYPE`: Request body declared a non-JSON media type
- `NOT_FOUND`: Resource not found
- `CONFLICT`: Resource conflict
- `INTERNAL_ERROR`: Server error

## Rate Limiting

API endpoints are rate-limited:
- **Read operations**: 1000 requests/minute
- **Write operations**: 100 requests/minute
- **Admin operations**: 50 requests/minute

Rate limit headers:
```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 999
X-RateLimit-Reset: 1642248000
```

## Pagination

List endpoints support pagination:

```http
GET /routes?page=1&limit=20&sort=created_at&order=desc
```

**Response:**
```json
{
  "data": [...],
  "pagination": {
    "page": 1,
    "limit": 20,
    "total": 100,
    "pages": 5,
    "has_next": true,
    "has_prev": false
  }
}
```

## Versioning

API versioning is handled via URL path:
- Current version: `/api/v1/`
- Future versions: `/api/v2/`, `/api/v3/`, etc.

## Security

- All endpoints require authentication
- HTTPS/TLS encryption recommended
- CORS headers for web dashboard
- Input validation and sanitization
- Rate limiting to prevent abuse
