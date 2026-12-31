package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bhangun/iket/pkg/api_client"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type openAPILintOptions struct {
	InputPath string
	Format    string
	Output    string
}

type openAPILintReport struct {
	Operations int
	Refs       int
}

type openAPILintIssue struct {
	Location string `json:"location"`
	Message  string `json:"message"`
}

const (
	enrollmentTokenOpenAPIComponentMaxLength = 128
	enrollmentTokenOpenAPIMaxLength          = enrollmentTokenOpenAPIComponentMaxLength*2 + 1
	enrollmentTokenOpenAPIPattern            = `^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$`
)

type openAPILintJSONReport struct {
	OK         bool               `json:"ok"`
	Operations int                `json:"operations"`
	Refs       int                `json:"refs"`
	Issues     []openAPILintIssue `json:"issues,omitempty"`
}

func newOpenAPILintCommand() *cobra.Command {
	options := openAPILintOptions{Format: "text", Output: "-"}
	cmd := &cobra.Command{
		Use:          "lint",
		Short:        "Lint an OpenAPI document",
		SilenceUsage: true,
		Long: "Lint an OpenAPI YAML or JSON document for the structural checks Iket expects in generated and published API contracts.\n\n" +
			"The linter verifies OpenAPI metadata, local $ref resolution, operation IDs, tags, path parameters, and response coverage.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpenAPILint(options, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVarP(&options.InputPath, "input", "i", "", "OpenAPI YAML or JSON file to lint")
	cmd.Flags().StringVar(&options.Format, "format", options.Format, "Report format: text or json")
	cmd.Flags().StringVarP(&options.Output, "output", "o", options.Output, "Write lint report to a file, or - for stdout")
	return cmd
}

func runOpenAPILint(options openAPILintOptions, out io.Writer) error {
	format := strings.ToLower(strings.TrimSpace(options.Format))
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" {
		return fmt.Errorf("unsupported OpenAPI lint format %q; use text or json", options.Format)
	}

	inputPath := strings.TrimSpace(options.InputPath)
	if inputPath == "" {
		return fmt.Errorf("--input is required")
	}

	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read OpenAPI file: %w", err)
	}

	report, issues, err := lintOpenAPIDocument(data)
	if err != nil {
		return err
	}
	if format == "json" {
		return writeOpenAPILintJSONReport(report, issues, strings.TrimSpace(options.Output), out)
	}
	if len(issues) > 0 {
		lintErr := openAPILintIssuesError(issues)
		if err := writeOpenAPILintTextReport([]byte(lintErr.Error()+"\n"), strings.TrimSpace(options.Output), out); err != nil {
			return err
		}
		return lintErr
	}

	text := fmt.Sprintf("OpenAPI lint OK: %d operations, %d refs\n", report.Operations, report.Refs)
	return writeOpenAPILintTextReport([]byte(text), strings.TrimSpace(options.Output), out)
}

func writeOpenAPILintJSONReport(report openAPILintReport, issues []openAPILintIssue, outputPath string, out io.Writer) error {
	payload := openAPILintJSONReport{
		OK:         len(issues) == 0,
		Operations: report.Operations,
		Refs:       report.Refs,
		Issues:     issues,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeOpenAPIReport(data, outputPath, out); err != nil {
		return err
	}
	if !payload.OK {
		return cliExitError{Code: 1}
	}
	return nil
}

func writeOpenAPILintTextReport(data []byte, outputPath string, out io.Writer) error {
	if (outputPath == "" || outputPath == "-") && strings.HasPrefix(string(data), "OpenAPI lint failed") {
		return nil
	}
	return writeOpenAPIReport(data, outputPath, out)
}

func writeOpenAPIReport(data []byte, outputPath string, out io.Writer) error {
	if outputPath == "" || outputPath == "-" {
		_, err := out.Write(data)
		return err
	}
	return os.WriteFile(outputPath, data, 0644)
}

func lintGeneratedOpenAPI(data []byte) error {
	_, issues, err := lintOpenAPIDocument(data)
	if err != nil {
		return fmt.Errorf("lint generated OpenAPI: %w", err)
	}
	if len(issues) > 0 {
		return fmt.Errorf("lint generated OpenAPI: %w", openAPILintIssuesError(issues))
	}
	return nil
}

func openAPILintIssuesError(issues []openAPILintIssue) error {
	lines := make([]string, 0, len(issues)+1)
	lines = append(lines, fmt.Sprintf("OpenAPI lint failed with %d issue(s):", len(issues)))
	for _, issue := range issues {
		lines = append(lines, fmt.Sprintf("- %s: %s", issue.Location, issue.Message))
	}
	return errors.New(strings.Join(lines, "\n"))
}

func lintOpenAPIDocument(data []byte) (openAPILintReport, []openAPILintIssue, error) {
	doc, err := parseOpenAPIDocument(data)
	if err != nil {
		return openAPILintReport{}, nil, err
	}

	var issues []openAPILintIssue
	addIssue := func(location, message string) {
		issues = append(issues, openAPILintIssue{Location: location, Message: message})
	}

	version := openAPIString(doc["openapi"])
	if !strings.HasPrefix(version, "3.") {
		addIssue("#/openapi", "openapi version must be 3.x")
	}

	info := openAPIMap(doc["info"])
	if info == nil {
		addIssue("#/info", "info object is required")
	} else {
		if strings.TrimSpace(openAPIString(info["title"])) == "" {
			addIssue("#/info/title", "info.title is required")
		}
		if strings.TrimSpace(openAPIString(info["version"])) == "" {
			addIssue("#/info/version", "info.version is required")
		}
	}

	refs := collectOpenAPIRefs(doc)
	for _, ref := range refs {
		if _, ok := resolveOpenAPIRef(doc, ref.Ref); !ok {
			if strings.HasPrefix(ref.Ref, "#") {
				addIssue(ref.Location, fmt.Sprintf("local $ref %q does not resolve", ref.Ref))
			} else {
				addIssue(ref.Location, fmt.Sprintf("external $ref %q is not supported by Iket lint", ref.Ref))
			}
		}
	}

	declaredTags := openAPIDeclaredTags(doc["tags"])
	paths := openAPIMap(doc["paths"])
	if len(paths) == 0 {
		addIssue("#/paths", "paths must contain at least one path item")
		return openAPILintReport{Refs: len(refs)}, issues, nil
	}

	report := openAPILintReport{Refs: len(refs)}
	operationIDs := map[string]string{}
	pathKeys := sortedOpenAPIKeys(paths)
	for _, pathValue := range pathKeys {
		pathItemLocation := openAPIPathLocation(pathValue)
		pathItem := openAPIMap(paths[pathValue])
		if pathItem == nil {
			addIssue(pathItemLocation, "path item must be an object")
			continue
		}

		pathParameters := openAPIParametersByName(doc, pathItem["parameters"])
		itemKeys := sortedOpenAPIKeys(pathItem)
		for _, method := range itemKeys {
			if !isOpenAPIHTTPMethod(method) {
				continue
			}
			operationLocation := pathItemLocation + "/" + method
			operation := openAPIMap(pathItem[method])
			if operation == nil {
				addIssue(operationLocation, "operation must be an object")
				continue
			}
			report.Operations++
			lintOpenAPIOperation(doc, operation, operationLocation, pathValue, method, declaredTags, operationIDs, pathParameters, addIssue)
		}
	}

	if report.Operations == 0 {
		addIssue("#/paths", "paths must contain at least one operation")
	}
	lintManagementIdentityContracts(doc, addIssue)
	return report, issues, nil
}

func lintManagementIdentityContracts(doc map[string]interface{}, addIssue func(string, string)) {
	paths := openAPIMap(doc["paths"])
	if len(paths) == 0 {
		return
	}

	requireManagementResponseFields(doc, paths, []string{"/gateway/status", "/api/v1/gateway/status"}, "get", [][]string{
		{"instance_id"},
	}, addIssue)
	requireManagementResponseFields(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "post", [][]string{
		{"data", "token"},
		{"data", "instance_id"},
		{"data", "server_fingerprint"},
	}, addIssue)
	requireManagementResponseFields(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "get", [][]string{
		{"instance_id"},
		{"server_fingerprint"},
		{"tokens", "[]", "instance_id"},
		{"tokens", "[]", "server_fingerprint"},
	}, addIssue)
	requireManagementResponseFields(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", [][]string{
		{"data", "cert_pem"},
		{"data", "ca_pem"},
		{"data", "server_url"},
		{"data", "subject"},
		{"data", "valid_until"},
		{"data", "instance_id"},
		{"data", "server_fingerprint"},
	}, addIssue)
	requireManagementResponseFieldDescriptions(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", []openAPIResponseFieldDescriptionContract{
		{
			FieldPath: []string{"data", "cert_pem"},
			Terms:     []string{"single", "clientauth", "digitalsignature", "leaf"},
		},
		{
			FieldPath: []string{"data", "ca_pem"},
			Terms:     []string{"single", "trust anchor", "certificate-signing", "currently valid"},
		},
	}, addIssue)
	requireManagementRequestFieldSchemaContracts(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", []openAPIFieldSchemaContract{
		{
			FieldPath: []string{"token"},
			Pattern:   enrollmentTokenOpenAPIPattern,
			MaxLength: enrollmentTokenOpenAPIMaxLength,
			Terms:     []string{"id.secret", "safe", "non-empty"},
		},
	}, addIssue)
	requireManagementRequestSchemaClosed(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "post", addIssue)
	requireManagementRequestSchemaClosed(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", addIssue)
	requireManagementResponseFieldSchemaContracts(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "post", []openAPIFieldSchemaContract{
		{
			FieldPath: []string{"data", "token"},
			Pattern:   enrollmentTokenOpenAPIPattern,
			MaxLength: enrollmentTokenOpenAPIMaxLength,
			Terms:     []string{"id.secret", "safe", "non-empty"},
		},
	}, addIssue)
	requireManagementEnrollmentRequestGuardResponses(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "post", addIssue)
	requireManagementEnrollmentRequestGuardResponses(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", addIssue)
	requireManagementEnrollmentErrorDetailContract(doc, paths, []string{"/enrollment/tokens", "/api/v1/enrollment/tokens"}, "post", addIssue)
	requireManagementEnrollmentErrorDetailContract(doc, paths, []string{"/enroll", "/api/v1/enroll"}, "post", addIssue)
}

type openAPIResponseFieldDescriptionContract struct {
	FieldPath []string
	Terms     []string
}

type openAPIResponseStatusContract struct {
	StatusCode string
	Terms      []string
}

type openAPIFieldSchemaContract struct {
	FieldPath []string
	Pattern   string
	MaxLength int
	Terms     []string
}

func requireManagementResponseFields(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, fieldPaths [][]string, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}

	schema := openAPISuccessResponseSchema(root, operation)
	location := openAPIPathLocation(pathValue) + "/" + method + "/responses/2xx/content/application~1json/schema"
	if schema == nil {
		addIssue(location, "management identity contract requires a JSON success response schema")
		return
	}
	for _, fieldPath := range fieldPaths {
		if !openAPISchemaHasProperty(root, schema, fieldPath) {
			addIssue(location, fmt.Sprintf("management identity contract must document response field %q", openAPIFieldPathLabel(fieldPath)))
		}
	}
}

func requireManagementResponseFieldDescriptions(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, contracts []openAPIResponseFieldDescriptionContract, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}

	schema := openAPISuccessResponseSchema(root, operation)
	if schema == nil {
		return
	}
	location := openAPIPathLocation(pathValue) + "/" + method + "/responses/2xx/content/application~1json/schema"
	for _, contract := range contracts {
		property := openAPISchemaProperty(root, schema, contract.FieldPath)
		if property == nil {
			continue
		}
		description := openAPIString(property["description"])
		missingTerms := missingOpenAPIDescriptionTerms(description, contract.Terms)
		if len(missingTerms) > 0 {
			addIssue(location, fmt.Sprintf("management identity contract must document response field %q description containing %s", openAPIFieldPathLabel(contract.FieldPath), openAPIQuotedTerms(missingTerms)))
		}
	}
}

func requireManagementRequestSchemaClosed(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}
	schema := openAPIJSONRequestSchema(root, operation)
	location := openAPIPathLocation(pathValue) + "/" + method + "/requestBody/content/application~1json/schema"
	if schema == nil {
		addIssue(location, "management enrollment contract requires a JSON request schema with additionalProperties: false")
		return
	}
	if value, ok := schema["additionalProperties"]; !ok || value != false {
		addIssue(location, "management enrollment contract must set request schema additionalProperties: false for strict request decoding")
	}
}

func requireManagementEnrollmentRequestGuardResponses(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, addIssue func(string, string)) {
	requireManagementResponseStatuses(root, paths, pathCandidates, method, []openAPIResponseStatusContract{
		{
			StatusCode: strconv.Itoa(http.StatusRequestEntityTooLarge),
			Terms:      []string{coreerrors.CodeRequestBodyTooLarge, "request body", "too large"},
		},
		{
			StatusCode: strconv.Itoa(http.StatusUnsupportedMediaType),
			Terms:      []string{coreerrors.CodeUnsupportedMediaType, "application/json"},
		},
	}, addIssue)
}

func requireManagementEnrollmentErrorDetailContract(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}
	responses := openAPIMap(operation["responses"])
	if len(responses) == 0 {
		return
	}

	schema, location := openAPIErrorResponseSchema(root, responses, pathValue, method)
	if schema == nil {
		addIssue(location, "management enrollment error contract must document JSON error response schema with details.issue and details.field")
		return
	}
	for _, fieldPath := range [][]string{
		{"error", "details", api_client.ManagementAPIErrorDetailKeyIssue},
		{"error", "details", api_client.ManagementAPIErrorDetailKeyField},
	} {
		property := openAPISchemaProperty(root, schema, fieldPath)
		if property == nil {
			addIssue(location, fmt.Sprintf("management enrollment error contract must document error detail field %q", openAPIFieldPathLabel(fieldPath)))
			continue
		}
		if typeValue := strings.TrimSpace(openAPIString(property["type"])); typeValue != "" && typeValue != "string" {
			addIssue(location, fmt.Sprintf("management enrollment error contract must document error detail field %q as a string", openAPIFieldPathLabel(fieldPath)))
		}
		if fieldPath[len(fieldPath)-1] == api_client.ManagementAPIErrorDetailKeyIssue && !openAPIStringEnumContains(property, api_client.ManagementAPIErrorIssueDuplicateJSONField) {
			description := openAPIString(property["description"])
			if missing := missingOpenAPIDescriptionTerms(description, []string{api_client.ManagementAPIErrorIssueDuplicateJSONField}); len(missing) > 0 {
				addIssue(location, fmt.Sprintf("management enrollment error contract must document error detail field %q enum or description containing %s", openAPIFieldPathLabel(fieldPath), openAPIQuotedTerms(missing)))
			}
		}
	}
}

func requireManagementResponseStatuses(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, contracts []openAPIResponseStatusContract, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}
	responses := openAPIMap(operation["responses"])
	if len(responses) == 0 {
		return
	}

	for _, contract := range contracts {
		location := openAPIPathLocation(pathValue) + "/" + method + "/responses/" + openAPIEncodePointerSegment(contract.StatusCode)
		response, ok := responses[contract.StatusCode]
		if !ok {
			addIssue(location, fmt.Sprintf("management enrollment contract must document %s response", contract.StatusCode))
			continue
		}
		resolved := openAPIResolvedMap(root, response)
		if resolved == nil {
			addIssue(location, fmt.Sprintf("management enrollment contract %s response must be an object", contract.StatusCode))
			continue
		}
		description := openAPIString(resolved["description"])
		if missing := missingOpenAPIDescriptionTerms(description, contract.Terms); len(missing) > 0 {
			addIssue(location, fmt.Sprintf("management enrollment contract %s response description must contain %s", contract.StatusCode, openAPIQuotedTerms(missing)))
		}
	}
}

func openAPIErrorResponseSchema(root map[string]interface{}, responses map[string]interface{}, pathValue string, method string) (map[string]interface{}, string) {
	var fallbackLocation string
	for _, statusCode := range []string{strconv.Itoa(http.StatusBadRequest), "default"} {
		location := openAPIPathLocation(pathValue) + "/" + method + "/responses/" + openAPIEncodePointerSegment(statusCode) + "/content/application~1json/schema"
		if fallbackLocation == "" {
			fallbackLocation = location
		}
		response := openAPIResolvedMap(root, responses[statusCode])
		if response == nil {
			continue
		}
		if schema := openAPIJSONResponseSchema(root, response); schema != nil {
			return schema, location
		}
	}
	if fallbackLocation == "" {
		fallbackLocation = openAPIPathLocation(pathValue) + "/" + method + "/responses/default/content/application~1json/schema"
	}
	return nil, fallbackLocation
}

func requireManagementRequestFieldSchemaContracts(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, contracts []openAPIFieldSchemaContract, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}

	schema := openAPIJSONRequestSchema(root, operation)
	location := openAPIPathLocation(pathValue) + "/" + method + "/requestBody/content/application~1json/schema"
	if schema == nil {
		addIssue(location, "management identity contract requires a JSON request schema")
		return
	}
	requireOpenAPIFieldSchemaContracts(root, schema, location, "request", contracts, addIssue)
}

func requireManagementResponseFieldSchemaContracts(root map[string]interface{}, paths map[string]interface{}, pathCandidates []string, method string, contracts []openAPIFieldSchemaContract, addIssue func(string, string)) {
	pathValue, operation := openAPIOperationForPath(paths, pathCandidates, method)
	if operation == nil {
		return
	}

	schema := openAPISuccessResponseSchema(root, operation)
	if schema == nil {
		return
	}
	location := openAPIPathLocation(pathValue) + "/" + method + "/responses/2xx/content/application~1json/schema"
	requireOpenAPIFieldSchemaContracts(root, schema, location, "response", contracts, addIssue)
}

func requireOpenAPIFieldSchemaContracts(root map[string]interface{}, schema map[string]interface{}, location string, direction string, contracts []openAPIFieldSchemaContract, addIssue func(string, string)) {
	for _, contract := range contracts {
		property := openAPISchemaProperty(root, schema, contract.FieldPath)
		if property == nil {
			addIssue(location, fmt.Sprintf("management identity contract must document %s field %q", direction, openAPIFieldPathLabel(contract.FieldPath)))
			continue
		}
		if contract.Pattern != "" && strings.TrimSpace(openAPIString(property["pattern"])) != contract.Pattern {
			addIssue(location, fmt.Sprintf("management identity contract must document %s field %q pattern %q", direction, openAPIFieldPathLabel(contract.FieldPath), contract.Pattern))
		}
		if contract.MaxLength > 0 && openAPIInt(property["maxLength"]) != contract.MaxLength {
			addIssue(location, fmt.Sprintf("management identity contract must document %s field %q maxLength %d", direction, openAPIFieldPathLabel(contract.FieldPath), contract.MaxLength))
		}
		description := openAPIString(property["description"])
		missingTerms := missingOpenAPIDescriptionTerms(description, contract.Terms)
		if len(missingTerms) > 0 {
			addIssue(location, fmt.Sprintf("management identity contract must document %s field %q description containing %s", direction, openAPIFieldPathLabel(contract.FieldPath), openAPIQuotedTerms(missingTerms)))
		}
	}
}

func openAPIOperationForPath(paths map[string]interface{}, pathCandidates []string, method string) (string, map[string]interface{}) {
	method = strings.ToLower(strings.TrimSpace(method))
	for _, pathValue := range pathCandidates {
		pathItem := openAPIMap(paths[pathValue])
		if pathItem == nil {
			continue
		}
		operation := openAPIMap(pathItem[method])
		if operation != nil {
			return pathValue, operation
		}
	}
	return "", nil
}

func openAPISuccessResponseSchema(root map[string]interface{}, operation map[string]interface{}) map[string]interface{} {
	responses := openAPIMap(operation["responses"])
	if len(responses) == 0 {
		return nil
	}
	for _, statusCode := range sortedOpenAPIKeys(responses) {
		if !openAPIStatusSuccessPattern.MatchString(statusCode) {
			continue
		}
		response := openAPIResolvedMap(root, responses[statusCode])
		if response == nil {
			continue
		}
		if schema := openAPIJSONResponseSchema(root, response); schema != nil {
			return schema
		}
	}
	return nil
}

func openAPIJSONRequestSchema(root map[string]interface{}, operation map[string]interface{}) map[string]interface{} {
	requestBody := openAPIResolvedMap(root, operation["requestBody"])
	if requestBody == nil {
		return nil
	}
	return openAPIJSONContentSchema(root, requestBody["content"])
}

func openAPIJSONResponseSchema(root map[string]interface{}, response map[string]interface{}) map[string]interface{} {
	return openAPIJSONContentSchema(root, response["content"])
}

func openAPIJSONContentSchema(root map[string]interface{}, value interface{}) map[string]interface{} {
	content := openAPIMap(value)
	if len(content) == 0 {
		return nil
	}
	mediaType := openAPIMap(content["application/json"])
	if mediaType == nil {
		for _, key := range sortedOpenAPIKeys(content) {
			if strings.HasSuffix(strings.ToLower(key), "+json") || strings.Contains(strings.ToLower(key), "json") {
				mediaType = openAPIMap(content[key])
				break
			}
		}
	}
	if mediaType == nil {
		return nil
	}
	return openAPIResolvedMap(root, mediaType["schema"])
}

func openAPISchemaHasProperty(root map[string]interface{}, schema map[string]interface{}, fieldPath []string) bool {
	if len(fieldPath) == 0 {
		return true
	}
	schema = openAPIResolvedMap(root, schema)
	if schema == nil {
		return false
	}
	if allOf, ok := schema["allOf"].([]interface{}); ok {
		for _, item := range allOf {
			if openAPISchemaHasProperty(root, openAPIResolvedMap(root, item), fieldPath) {
				return true
			}
		}
	}
	if fieldPath[0] == "[]" {
		return openAPISchemaHasProperty(root, openAPIResolvedMap(root, schema["items"]), fieldPath[1:])
	}
	properties := openAPIMap(schema["properties"])
	if properties == nil {
		return false
	}
	child, ok := properties[fieldPath[0]]
	if !ok {
		return false
	}
	if len(fieldPath) == 1 {
		return true
	}
	return openAPISchemaHasProperty(root, openAPIResolvedMap(root, child), fieldPath[1:])
}

func openAPISchemaProperty(root map[string]interface{}, schema map[string]interface{}, fieldPath []string) map[string]interface{} {
	if len(fieldPath) == 0 {
		return openAPIResolvedMap(root, schema)
	}
	schema = openAPIResolvedMap(root, schema)
	if schema == nil {
		return nil
	}
	if allOf, ok := schema["allOf"].([]interface{}); ok {
		for _, item := range allOf {
			if property := openAPISchemaProperty(root, openAPIResolvedMap(root, item), fieldPath); property != nil {
				return property
			}
		}
	}
	if fieldPath[0] == "[]" {
		return openAPISchemaProperty(root, openAPIResolvedMap(root, schema["items"]), fieldPath[1:])
	}
	properties := openAPIMap(schema["properties"])
	if properties == nil {
		return nil
	}
	child, ok := properties[fieldPath[0]]
	if !ok {
		return nil
	}
	childSchema := openAPIMap(child)
	if len(fieldPath) == 1 {
		if childSchema != nil && strings.TrimSpace(openAPIString(childSchema["description"])) != "" {
			return childSchema
		}
		return openAPIResolvedMap(root, child)
	}
	return openAPISchemaProperty(root, openAPIResolvedMap(root, child), fieldPath[1:])
}

func openAPIResolvedMap(root map[string]interface{}, value interface{}) map[string]interface{} {
	item := openAPIMap(value)
	if item == nil {
		return nil
	}
	if ref := strings.TrimSpace(openAPIString(item["$ref"])); ref != "" {
		resolved, ok := resolveOpenAPIRef(root, ref)
		if !ok {
			return item
		}
		if resolvedMap := openAPIMap(resolved); resolvedMap != nil {
			return resolvedMap
		}
	}
	return item
}

func openAPIFieldPathLabel(fieldPath []string) string {
	parts := make([]string, 0, len(fieldPath))
	for _, part := range fieldPath {
		if part == "[]" {
			continue
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ".")
}

func missingOpenAPIDescriptionTerms(description string, terms []string) []string {
	searchableDescription := openAPISearchableDescriptionText(description)
	compactDescription := strings.ReplaceAll(searchableDescription, " ", "")
	missing := make([]string, 0, len(terms))
	for _, term := range terms {
		normalizedTerm := strings.ToLower(strings.TrimSpace(term))
		if normalizedTerm == "" {
			continue
		}
		searchableTerm := openAPISearchableDescriptionText(normalizedTerm)
		compactTerm := strings.ReplaceAll(searchableTerm, " ", "")
		if !strings.Contains(searchableDescription, searchableTerm) && !strings.Contains(compactDescription, compactTerm) {
			missing = append(missing, normalizedTerm)
		}
	}
	return missing
}

func openAPISearchableDescriptionText(value string) string {
	fields := strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	return strings.Join(fields, " ")
}

func openAPIQuotedTerms(terms []string) string {
	quoted := make([]string, 0, len(terms))
	for _, term := range terms {
		quoted = append(quoted, strconv.Quote(term))
	}
	return strings.Join(quoted, ", ")
}

func parseOpenAPIDocument(data []byte) (map[string]interface{}, error) {
	var raw interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse OpenAPI document: %w", err)
	}
	normalized := normalizeOpenAPIValue(raw)
	doc := openAPIMap(normalized)
	if doc == nil {
		return nil, fmt.Errorf("OpenAPI document must be an object")
	}
	return doc, nil
}

func lintOpenAPIOperation(root map[string]interface{}, operation map[string]interface{}, location string, pathValue string, method string, declaredTags map[string]struct{}, operationIDs map[string]string, pathParameters map[string]openAPIParameterLintInfo, addIssue func(string, string)) {
	operationID := strings.TrimSpace(openAPIString(operation["operationId"]))
	if operationID == "" {
		addIssue(location+"/operationId", "operationId is required")
	} else {
		if !openAPILowerCamelPattern.MatchString(operationID) {
			addIssue(location+"/operationId", "operationId must be lower camel case with letters and digits only")
		}
		if previous, ok := operationIDs[operationID]; ok {
			addIssue(location+"/operationId", fmt.Sprintf("operationId %q duplicates %s", operationID, previous))
		} else {
			operationIDs[operationID] = strings.ToUpper(method) + " " + pathValue
		}
	}

	if strings.TrimSpace(openAPIString(operation["summary"])) == "" {
		addIssue(location+"/summary", "summary is required")
	}

	tags := openAPIStringSlice(operation["tags"])
	if len(tags) == 0 {
		addIssue(location+"/tags", "at least one tag is required")
	}
	for _, tag := range tags {
		if _, ok := declaredTags[tag]; !ok {
			addIssue(location+"/tags", fmt.Sprintf("tag %q is used but not declared at root tags", tag))
		}
	}

	operationParameters := openAPIParametersByName(root, operation["parameters"])
	allParameters := make(map[string]openAPIParameterLintInfo, len(pathParameters)+len(operationParameters))
	for name, parameter := range pathParameters {
		allParameters[name] = parameter
	}
	for name, parameter := range operationParameters {
		allParameters[name] = parameter
	}

	for _, name := range openAPIPathTemplateParameters(pathValue) {
		parameter, ok := allParameters[name]
		if !ok {
			addIssue(location+"/parameters", fmt.Sprintf("path parameter %q is not declared", name))
			continue
		}
		if !parameter.Required {
			addIssue(parameter.Location, fmt.Sprintf("path parameter %q must set required: true", name))
		}
	}
	for name, parameter := range allParameters {
		if !parameter.PathParameter {
			continue
		}
		if !openAPIPathHasParameter(pathValue, name) {
			addIssue(parameter.Location, fmt.Sprintf("path parameter %q is declared but not present in path template", name))
		}
	}

	responses := openAPIMap(operation["responses"])
	if len(responses) == 0 {
		addIssue(location+"/responses", "responses are required")
		return
	}
	if !openAPIHasSuccessResponse(responses) {
		addIssue(location+"/responses", "at least one 2xx response is required")
	}
	if _, ok := responses["default"]; !ok {
		addIssue(location+"/responses/default", "default response is required")
	}
}

type openAPIRefHit struct {
	Location string
	Ref      string
}

func collectOpenAPIRefs(root interface{}) []openAPIRefHit {
	var refs []openAPIRefHit
	collectOpenAPIRefsAt(root, "#", &refs)
	return refs
}

func collectOpenAPIRefsAt(value interface{}, location string, refs *[]openAPIRefHit) {
	switch typed := value.(type) {
	case map[string]interface{}:
		if ref := strings.TrimSpace(openAPIString(typed["$ref"])); ref != "" {
			*refs = append(*refs, openAPIRefHit{Location: location + "/$ref", Ref: ref})
		}
		for _, key := range sortedOpenAPIKeys(typed) {
			collectOpenAPIRefsAt(typed[key], openAPIJoinPointer(location, key), refs)
		}
	case []interface{}:
		for index, item := range typed {
			collectOpenAPIRefsAt(item, openAPIJoinPointer(location, strconv.Itoa(index)), refs)
		}
	}
}

func resolveOpenAPIRef(root interface{}, ref string) (interface{}, bool) {
	if ref == "#" {
		return root, true
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}

	current := root
	for _, segment := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		segment = openAPIDecodePointerSegment(segment)
		switch typed := current.(type) {
		case map[string]interface{}:
			next, ok := typed[segment]
			if !ok {
				return nil, false
			}
			current = next
		case []interface{}:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(typed) {
				return nil, false
			}
			current = typed[index]
		default:
			return nil, false
		}
	}
	return current, true
}

type openAPIParameterLintInfo struct {
	Location      string
	PathParameter bool
	Required      bool
}

func openAPIParametersByName(root map[string]interface{}, value interface{}) map[string]openAPIParameterLintInfo {
	items, ok := value.([]interface{})
	if !ok || len(items) == 0 {
		return nil
	}

	out := map[string]openAPIParameterLintInfo{}
	for index, item := range items {
		location := fmt.Sprintf("parameters/%d", index)
		parameter := openAPIMap(item)
		if parameter == nil {
			continue
		}
		if ref := strings.TrimSpace(openAPIString(parameter["$ref"])); ref != "" {
			resolved, ok := resolveOpenAPIRef(root, ref)
			if !ok {
				continue
			}
			parameter = openAPIMap(resolved)
			location = ref
		}

		name := strings.TrimSpace(openAPIString(parameter["name"]))
		if name == "" {
			continue
		}
		inValue := strings.TrimSpace(openAPIString(parameter["in"]))
		out[name] = openAPIParameterLintInfo{
			Location:      location,
			PathParameter: inValue == "path",
			Required:      openAPIBool(parameter["required"]),
		}
	}
	return out
}

func openAPIDeclaredTags(value interface{}) map[string]struct{} {
	tags := map[string]struct{}{}
	items, ok := value.([]interface{})
	if !ok {
		return tags
	}
	for _, item := range items {
		tag := openAPIMap(item)
		if tag == nil {
			continue
		}
		name := strings.TrimSpace(openAPIString(tag["name"]))
		if name != "" {
			tags[name] = struct{}{}
		}
	}
	return tags
}

var (
	openAPIHTTPMethods          = map[string]struct{}{"get": {}, "put": {}, "post": {}, "delete": {}, "options": {}, "head": {}, "patch": {}, "trace": {}}
	openAPILowerCamelPattern    = regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
	openAPIPathTemplatePattern  = regexp.MustCompile(`\{([^{}]+)\}`)
	openAPIStatusSuccessPattern = regexp.MustCompile(`^2[0-9Xx]{2}$`)
)

func isOpenAPIHTTPMethod(value string) bool {
	_, ok := openAPIHTTPMethods[strings.ToLower(value)]
	return ok
}

func openAPIPathTemplateParameters(pathValue string) []string {
	matches := openAPIPathTemplatePattern.FindAllStringSubmatch(pathValue, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	seen := map[string]struct{}{}
	for _, match := range matches {
		name := strings.TrimSpace(match[1])
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func openAPIPathHasParameter(pathValue string, name string) bool {
	for _, parameter := range openAPIPathTemplateParameters(pathValue) {
		if parameter == name {
			return true
		}
	}
	return false
}

func openAPIHasSuccessResponse(responses map[string]interface{}) bool {
	for statusCode := range responses {
		if statusCode == "101" || openAPIStatusSuccessPattern.MatchString(statusCode) {
			return true
		}
	}
	return false
}

func openAPIPathLocation(pathValue string) string {
	return "#/paths/" + openAPIEncodePointerSegment(pathValue)
}

func openAPIJoinPointer(location string, segment string) string {
	return location + "/" + openAPIEncodePointerSegment(segment)
}

func openAPIEncodePointerSegment(value string) string {
	value = strings.ReplaceAll(value, "~", "~0")
	return strings.ReplaceAll(value, "/", "~1")
}

func openAPIDecodePointerSegment(value string) string {
	value = strings.ReplaceAll(value, "~1", "/")
	return strings.ReplaceAll(value, "~0", "~")
}

func sortedOpenAPIKeys(value map[string]interface{}) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func normalizeOpenAPIValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		for key, child := range typed {
			out[key] = normalizeOpenAPIValue(child)
		}
		return out
	case map[interface{}]interface{}:
		out := make(map[string]interface{}, len(typed))
		for key, child := range typed {
			out[fmt.Sprint(key)] = normalizeOpenAPIValue(child)
		}
		return out
	case []interface{}:
		for index, child := range typed {
			typed[index] = normalizeOpenAPIValue(child)
		}
		return typed
	default:
		return value
	}
}

func openAPIMap(value interface{}) map[string]interface{} {
	typed, ok := value.(map[string]interface{})
	if !ok {
		return nil
	}
	return typed
}

func openAPIString(value interface{}) string {
	typed, ok := value.(string)
	if !ok {
		return ""
	}
	return typed
}

func openAPIInt(value interface{}) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	default:
		return 0
	}
}

func openAPIStringEnumContains(schema map[string]interface{}, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	items, ok := schema["enum"].([]interface{})
	if !ok {
		return false
	}
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(openAPIString(item)), value) {
			return true
		}
	}
	return false
}

func openAPIBool(value interface{}) bool {
	typed, ok := value.(bool)
	return ok && typed
}

func openAPIStringSlice(value interface{}) []string {
	items, ok := value.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text := strings.TrimSpace(openAPIString(item))
		if text != "" {
			out = append(out, text)
		}
	}
	return out
}
