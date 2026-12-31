package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRunOpenAPILintAcceptsGeneratedSpec(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")

	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	var out bytes.Buffer
	if err := runOpenAPILint(openAPILintOptions{InputPath: outputPath}, &out); err != nil {
		t.Fatalf("runOpenAPILint returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "OpenAPI lint OK") {
		t.Fatalf("expected lint success output, got %q", got)
	}
}

func TestRunOpenAPILintReportsContractIssues(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "broken.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Broken API
  version: v1
tags:
  - name: Orders
paths:
  /orders/{id}:
    get:
      tags: [Orders]
      operationId: listOrders
      summary: List orders.
      responses:
        "200":
          $ref: "#/components/responses/Missing"
    post:
      tags: [Unknown]
      operationId: listOrders
      responses:
        "200":
          description: Created.
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		"local $ref",
		"path parameter \"id\" is not declared",
		"operationId \"listOrders\" duplicates",
		"summary is required",
		"tag \"Unknown\" is used but not declared",
		"default response is required",
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintReportsMissingManagementIdentityFields(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "management-missing-identity.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /gateway/status:
    get:
      tags: [Management]
      operationId: getGatewayStatus
      summary: Get gateway status.
      responses:
        "200":
          description: Gateway status.
          content:
            application/json:
              schema:
                type: object
                properties:
                  status:
                    type: string
        default:
          description: Error.
  /enrollment/tokens:
    post:
      tags: [Management]
      operationId: createEnrollmentToken
      summary: Create enrollment token.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                name:
                  type: string
                ttl_minutes:
                  type: integer
                server_url:
                  type: string
                enroll_url:
                  type: string
                client_cn:
                  type: string
      responses:
        "200":
          description: Enrollment token.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      token:
                        type: string
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected management identity lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		`response field "instance_id"`,
		`response field "data.instance_id"`,
		`response field "data.server_fingerprint"`,
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintAcceptsManagementIdentityFieldsViaRefs(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "management-identity.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /api/v1/gateway/status:
    get:
      tags: [Management]
      operationId: getGatewayStatus
      summary: Get gateway status.
      responses:
        "200":
          description: Gateway status.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/GatewayStatus"
        default:
          description: Error.
  /api/v1/enrollment/tokens:
    get:
      tags: [Management]
      operationId: listEnrollmentTokens
      summary: List enrollment tokens.
      responses:
        "200":
          description: Enrollment tokens.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/EnrollmentTokenListResponse"
        default:
          description: Error.
    post:
      tags: [Management]
      operationId: createEnrollmentToken
      summary: Create enrollment token.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                name:
                  type: string
                ttl_minutes:
                  type: integer
                server_url:
                  type: string
                enroll_url:
                  type: string
                client_cn:
                  type: string
      responses:
        "200":
          description: Enrollment token.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/EnrollmentTokenCreateResponse"
        "413":
          description: Request body too large (REQUEST_BODY_TOO_LARGE).
        "415":
          description: Unsupported media type; use application/json (UNSUPPORTED_MEDIA_TYPE).
        default:
          description: Error.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/ErrorResponse"
  /api/v1/enroll:
    post:
      tags: [Management]
      operationId: redeemEnrollmentToken
      summary: Redeem enrollment token.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                token:
                  $ref: "#/components/schemas/EnrollmentBearerToken"
                csr_pem:
                  type: string
      responses:
        "200":
          description: Enrollment certificate.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/EnrollmentRedeemResponse"
        "413":
          description: Request body too large (REQUEST_BODY_TOO_LARGE).
        "415":
          description: Unsupported media type; use application/json (UNSUPPORTED_MEDIA_TYPE).
        default:
          description: Error.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/ErrorResponse"
components:
  schemas:
    GatewayStatus:
      type: object
      properties:
        status:
          type: string
        instance_id:
          type: string
    EnrollmentTokenCreateResponse:
      type: object
      properties:
        success:
          type: boolean
        data:
          $ref: "#/components/schemas/EnrollmentTokenBundle"
    EnrollmentTokenBundle:
      type: object
      properties:
        token:
          $ref: "#/components/schemas/EnrollmentBearerToken"
        instance_id:
          type: string
        server_fingerprint:
          type: string
    EnrollmentBearerToken:
      type: string
      pattern: '^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$'
      maxLength: 257
      description: Enrollment bearer token in id.secret format with safe non-empty components up to 128 characters each.
    EnrollmentTokenListResponse:
      type: object
      properties:
        instance_id:
          type: string
        server_fingerprint:
          type: string
        tokens:
          type: array
          items:
            $ref: "#/components/schemas/EnrollmentTokenRecord"
    EnrollmentTokenRecord:
      type: object
      properties:
        id:
          type: string
        instance_id:
          type: string
        server_fingerprint:
          type: string
    EnrollmentRedeemResponse:
      type: object
      properties:
        success:
          type: boolean
        data:
          $ref: "#/components/schemas/EnrollmentRedeemData"
    EnrollmentRedeemData:
      type: object
      properties:
        cert_pem:
          type: string
          description: Single PEM certificate for the generated CSR/key; it must be a leaf client certificate with explicit clientAuth EKU and digitalSignature key usage.
        ca_pem:
          type: string
          description: Single currently valid CA trust anchor certificate with certificate-signing authority for cert_pem.
        server_url:
          type: string
        subject:
          type: string
        valid_until:
          type: string
        instance_id:
          type: string
        server_fingerprint:
          type: string
    ErrorResponse:
      type: object
      properties:
        error:
          type: object
          properties:
            code:
              type: string
            message:
              type: string
            details:
              type: object
              properties:
                issue:
                  type: string
                  enum:
                    - duplicate_json_field
                  description: Governed machine-readable detail issue, including duplicate_json_field for ambiguous JSON request bodies.
                field:
                  type: string
                  description: Offending request field or JSON path.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	if err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{}); err != nil {
		t.Fatalf("expected management identity contract to lint cleanly, got %v", err)
	}
}

func TestRunOpenAPILintReportsEnrollmentRequestGuardResponseDrift(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "enrollment-request-guard-drift.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /api/v1/enrollment/tokens:
    post:
      tags: [Management]
      operationId: createEnrollmentToken
      summary: Create enrollment token.
      responses:
        "200":
          description: Enrollment token.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      token:
                        type: string
                        pattern: '^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$'
                        maxLength: 257
                        description: Enrollment bearer token in id.secret format with safe non-empty components up to 128 characters each.
                      instance_id:
                        type: string
                      server_fingerprint:
                        type: string
        "413":
          description: Payload rejected.
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected enrollment request guard contract drift lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		`additionalProperties`,
		`413 response description must contain`,
		`request_body_too_large`,
		`must document 415 response`,
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintReportsEnrollmentErrorDetailsContractDrift(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "enrollment-error-details-drift.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /api/v1/enroll:
    post:
      tags: [Management]
      operationId: redeemEnrollmentToken
      summary: Redeem enrollment token.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                token:
                  type: string
                  pattern: '^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$'
                  maxLength: 257
                  description: Enrollment bearer token in id.secret format with safe non-empty components up to 128 characters each.
                csr_pem:
                  type: string
      responses:
        "200":
          description: Enrollment certificate.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      cert_pem:
                        type: string
                        description: Single PEM certificate for the generated CSR/key; it must be a leaf client certificate with explicit clientAuth EKU and digitalSignature key usage.
                      ca_pem:
                        type: string
                        description: Single currently valid CA trust anchor certificate with certificate-signing authority for cert_pem.
                      server_url:
                        type: string
                      subject:
                        type: string
                      valid_until:
                        type: string
                      instance_id:
                        type: string
                      server_fingerprint:
                        type: string
        "413":
          description: Request body too large (REQUEST_BODY_TOO_LARGE).
        "415":
          description: Unsupported media type; use application/json (UNSUPPORTED_MEDIA_TYPE).
        default:
          description: Error.
          content:
            application/json:
              schema:
                type: object
                properties:
                  error:
                    type: object
                    properties:
                      code:
                        type: string
                      message:
                        type: string
                      details:
                        type: object
                        properties:
                          issue:
                            type: string
                            description: Machine-readable issue.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected enrollment error details contract drift lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		`error detail field "error.details.issue" enum or description containing "duplicate_json_field"`,
		`error detail field "error.details.field"`,
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintReportsEnrollmentRedeemContractDrift(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "enrollment-redeem-drift.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /api/v1/enroll:
    post:
      tags: [Management]
      operationId: redeemEnrollmentToken
      summary: Redeem enrollment token.
      responses:
        "200":
          description: Enrollment certificate.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      cert_pem:
                        type: string
                        description: PEM certificate.
                      instance_id:
                        type: string
                      server_fingerprint:
                        type: string
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected enrollment redeem contract drift lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		`response field "data.ca_pem"`,
		`response field "data.server_url"`,
		`response field "data.subject"`,
		`response field "data.valid_until"`,
		`response field "data.cert_pem" description containing`,
		`requires a JSON request schema`,
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintReportsEnrollmentTokenSyntaxContractDrift(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "enrollment-token-syntax-drift.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Management API
  version: v1
tags:
  - name: Management
paths:
  /api/v1/enrollment/tokens:
    post:
      tags: [Management]
      operationId: createEnrollmentToken
      summary: Create enrollment token.
      responses:
        "200":
          description: Enrollment token.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      token:
                        type: string
                        description: Bearer token.
                      instance_id:
                        type: string
                      server_fingerprint:
                        type: string
        default:
          description: Error.
  /api/v1/enroll:
    post:
      tags: [Management]
      operationId: redeemEnrollmentToken
      summary: Redeem enrollment token.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                token:
                  type: string
                  pattern: '^.+$'
                  description: Bearer token.
                csr_pem:
                  type: string
      responses:
        "200":
          description: Enrollment certificate.
          content:
            application/json:
              schema:
                type: object
                properties:
                  success:
                    type: boolean
                  data:
                    type: object
                    properties:
                      cert_pem:
                        type: string
                        description: Single PEM certificate for the generated CSR/key; it must be a leaf client certificate with explicit clientAuth EKU and digitalSignature key usage.
                      ca_pem:
                        type: string
                        description: Single currently valid CA trust anchor certificate with certificate-signing authority for cert_pem.
                      server_url:
                        type: string
                      subject:
                        type: string
                      valid_until:
                        type: string
                      instance_id:
                        type: string
                      server_fingerprint:
                        type: string
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected enrollment token syntax contract drift lint error")
	}
	message := err.Error()
	for _, expected := range []string{
		`request field "token" pattern`,
		`request field "token" maxLength`,
		`request field "token" description containing`,
		`response field "data.token" pattern`,
		`response field "data.token" maxLength`,
		`response field "data.token" description containing`,
	} {
		if !strings.Contains(message, expected) {
			t.Fatalf("expected lint message to contain %q, got:\n%s", expected, message)
		}
	}
}

func TestRunOpenAPILintJSONOutput(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	var out bytes.Buffer
	if err := runOpenAPILint(openAPILintOptions{InputPath: outputPath, Format: "json"}, &out); err != nil {
		t.Fatalf("runOpenAPILint returned error: %v", err)
	}

	var report openAPILintJSONReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse JSON lint report: %v\n%s", err, out.String())
	}
	if !report.OK || report.Operations == 0 {
		t.Fatalf("expected successful JSON lint report, got %#v", report)
	}
}

func TestRunOpenAPILintJSONOutputFile(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	specPath := filepath.Join(t.TempDir(), "openapi.yaml")
	reportPath := filepath.Join(t.TempDir(), "openapi-lint.json")
	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   specPath,
		Format:       "yaml",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	var out bytes.Buffer
	if err := runOpenAPILint(openAPILintOptions{InputPath: specPath, Format: "json", Output: reportPath}, &out); err != nil {
		t.Fatalf("runOpenAPILint returned error: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout when writing JSON report to file, got %q", out.String())
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read lint report: %v", err)
	}
	var report openAPILintJSONReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("parse JSON lint report: %v\n%s", err, string(data))
	}
	if !report.OK || report.Operations == 0 {
		t.Fatalf("expected successful JSON lint report, got %#v", report)
	}
}

func TestRunOpenAPILintJSONOutputReportsIssues(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "broken.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: Broken API
  version: v1
tags:
  - name: Orders
paths:
  /orders/{id}:
    get:
      tags: [Orders]
      operationId: getOrder
      summary: Get order.
      responses:
        "200":
          description: Order.
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	var out bytes.Buffer
	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath, Format: "json"}, &out)
	var exitErr cliExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected cliExitError code 1, got %T %v", err, err)
	}

	var report openAPILintJSONReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse JSON lint report: %v\n%s", err, out.String())
	}
	if report.OK || len(report.Issues) == 0 {
		t.Fatalf("expected JSON lint issues, got %#v", report)
	}
	if !strings.Contains(report.Issues[0].Message, "path parameter") {
		t.Fatalf("expected path parameter issue, got %#v", report.Issues)
	}
}

func TestRunOpenAPILintTextOutputFileReportsIssues(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "broken.openapi.yaml")
	reportPath := filepath.Join(t.TempDir(), "openapi-lint.txt")
	spec := `openapi: 3.1.0
info:
  title: Broken API
  version: v1
tags:
  - name: Orders
paths:
  /orders/{id}:
    get:
      tags: [Orders]
      operationId: getOrder
      summary: Get order.
      responses:
        "200":
          description: Order.
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	err := runOpenAPILint(openAPILintOptions{InputPath: inputPath, Format: "text", Output: reportPath}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expected lint error")
	}
	data, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		t.Fatalf("read text lint report: %v", readErr)
	}
	if !strings.Contains(string(data), "path parameter \"id\" is not declared") {
		t.Fatalf("expected report file to include lint issue, got:\n%s", string(data))
	}
}

func TestRunOpenAPILintAcceptsWebSocketSwitchingProtocol(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "websocket.openapi.yaml")
	spec := `openapi: 3.1.0
info:
  title: WebSocket API
  version: v1
tags:
  - name: Streams
paths:
  /ws/status:
    get:
      tags: [Streams]
      operationId: websocketStatus
      summary: WebSocket status updates.
      responses:
        "101":
          description: Switching Protocols.
        default:
          description: Error.
`
	if err := os.WriteFile(inputPath, []byte(spec), 0644); err != nil {
		t.Fatalf("write OpenAPI input: %v", err)
	}

	if err := runOpenAPILint(openAPILintOptions{InputPath: inputPath}, &bytes.Buffer{}); err != nil {
		t.Fatalf("expected websocket switching protocol response to pass, got %v", err)
	}
}

func TestOpenAPILintCommand(t *testing.T) {
	configPath, servicesPath := writeOpenAPITestConfig(t)
	outputPath := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := runOpenAPIGenerate(openAPIGenerateOptions{
		ConfigPath:   configPath,
		ServicesPath: servicesPath,
		OutputPath:   outputPath,
		Format:       "yaml",
		EnabledOnly:  true,
	}); err != nil {
		t.Fatalf("runOpenAPIGenerate returned error: %v", err)
	}

	rootCmd := &cobra.Command{Use: "iket"}
	initOpenAPICmd(rootCmd)
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"openapi", "lint", "--input", outputPath})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("openapi lint command returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "OpenAPI lint OK") {
		t.Fatalf("expected lint success output, got %q", got)
	}
}
