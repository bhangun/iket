package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRunOpenAPICoverageReportsSchemaCoverage(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)

	var out bytes.Buffer
	if err := runOpenAPICoverage(openAPICoverageOptions{InputPath: inputPath, Details: true, MaxGenericSuccessResponses: -1, MaxGenericRequestBodies: -1}, &out); err != nil {
		t.Fatalf("runOpenAPICoverage returned error: %v", err)
	}
	text := out.String()
	for _, expected := range []string{
		"OpenAPI coverage: 6 operations",
		"operations with parameters: 1 (16.7%)",
		"operations with request bodies: 2 (33.3%)",
		"generic request bodies: 1 (16.7%)",
		"typed success responses: 3 (50.0%)",
		"generic success responses: 2 (33.3%)",
		"empty success responses: 1 (16.7%)",
		"POST /generic-body #/components/schemas/AnyObject",
		"GET /generic 200 #/components/responses/JsonObject",
		"GET /inline-generic 200 inline generic schema",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected coverage text to include %q, got:\n%s", expected, text)
		}
	}
}

func TestRunOpenAPICoverageJSONOutput(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)

	var out bytes.Buffer
	if err := runOpenAPICoverage(openAPICoverageOptions{InputPath: inputPath, Format: "json", MaxGenericSuccessResponses: -1, MaxGenericRequestBodies: -1}, &out); err != nil {
		t.Fatalf("runOpenAPICoverage returned error: %v", err)
	}

	var report openAPICoverageReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse JSON coverage report: %v\n%s", err, out.String())
	}
	if report.Operations != 6 || report.OperationsWithGenericSuccessResponse != 2 || report.OperationsWithTypedSuccessResponse != 3 || report.OperationsWithEmptySuccessResponse != 1 {
		t.Fatalf("unexpected coverage report: %#v", report)
	}
	if report.OperationsWithGenericRequestBody != 1 {
		t.Fatalf("expected 1 generic request body, got %#v", report)
	}
	if len(report.GenericRequestBodies) != 1 {
		t.Fatalf("expected 1 generic request body detail, got %#v", report.GenericRequestBodies)
	}
	if len(report.GenericSuccessResponses) != 2 {
		t.Fatalf("expected 2 generic response details, got %#v", report.GenericSuccessResponses)
	}
}

func TestRunOpenAPICoverageGenericSuccessBudgetPasses(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)

	var out bytes.Buffer
	if err := runOpenAPICoverage(openAPICoverageOptions{
		InputPath:                  inputPath,
		MaxGenericSuccessResponses: 2,
		MaxGenericRequestBodies:    -1,
	}, &out); err != nil {
		t.Fatalf("runOpenAPICoverage returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "generic success response budget: 2/2 OK") {
		t.Fatalf("expected passing coverage budget output, got:\n%s", got)
	}
}

func TestRunOpenAPICoverageGenericSuccessBudgetFailsJSON(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)

	var out bytes.Buffer
	err := runOpenAPICoverage(openAPICoverageOptions{
		InputPath:                  inputPath,
		Format:                     "json",
		MaxGenericSuccessResponses: 1,
		MaxGenericRequestBodies:    -1,
	}, &out)
	var exitErr cliExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected cliExitError code 1, got %T %v", err, err)
	}

	var report openAPICoverageReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse JSON coverage report: %v\n%s", err, out.String())
	}
	if report.MaxGenericSuccessResponses == nil || *report.MaxGenericSuccessResponses != 1 || !report.GenericSuccessResponseBudgetExceeded {
		t.Fatalf("expected exceeded budget report, got %#v", report)
	}
}

func TestRunOpenAPICoverageGenericRequestBodyBudgetFails(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)

	var out bytes.Buffer
	err := runOpenAPICoverage(openAPICoverageOptions{
		InputPath:                  inputPath,
		MaxGenericSuccessResponses: -1,
		MaxGenericRequestBodies:    0,
	}, &out)
	var exitErr cliExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected cliExitError code 1, got %T %v", err, err)
	}
	if got := out.String(); !strings.Contains(got, "generic request body budget: 1/0 EXCEEDED") {
		t.Fatalf("expected failing request body budget output, got:\n%s", got)
	}
}

func TestOpenAPICoverageCommand(t *testing.T) {
	inputPath := writeOpenAPICoverageSpec(t)
	rootCmd := &cobra.Command{Use: "iket"}
	initOpenAPICmd(rootCmd)
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"openapi", "coverage", "--input", inputPath})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("openapi coverage command returned error: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "OpenAPI coverage: 6 operations") {
		t.Fatalf("expected coverage output, got %q", got)
	}
}

func writeOpenAPICoverageSpec(t *testing.T) string {
	t.Helper()
	return writeOpenAPIRouteCheckSpec(t, `openapi: 3.1.0
info:
  title: Coverage API
  version: test
paths:
  /typed/{id}:
    parameters:
      - name: id
        in: path
        required: true
        schema:
          type: string
    get:
      operationId: getTyped
      responses:
        "200":
          description: Typed response.
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Typed"
  /generic:
    get:
      operationId: getGeneric
      responses:
        "200":
          $ref: "#/components/responses/JsonObject"
  /inline-generic:
    get:
      operationId: getInlineGeneric
      responses:
        "200":
          description: Inline generic response.
          content:
            application/json:
              schema:
                type: object
                additionalProperties: true
  /empty:
    get:
      operationId: getEmpty
      responses:
        "101":
          description: Switching Protocols.
  /body:
    post:
      operationId: createBody
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Typed"
      responses:
        "201":
          $ref: "#/components/responses/APIResponse"
  /generic-body:
    post:
      operationId: createGenericBody
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/AnyObject"
      responses:
        "200":
          $ref: "#/components/responses/APIResponse"
components:
  responses:
    JsonObject:
      description: JSON object response.
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/AnyObject"
    APIResponse:
      description: Shared response envelope.
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/APIResponse"
  schemas:
    AnyObject:
      type: object
      additionalProperties: true
    APIResponse:
      type: object
      properties:
        success:
          type: boolean
        data:
          $ref: "#/components/schemas/AnyObject"
    Typed:
      type: object
      properties:
        id:
          type: string
`)
}
