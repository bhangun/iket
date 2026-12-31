package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

type openAPICoverageOptions struct {
	InputPath                  string
	Format                     string
	Output                     string
	Details                    bool
	MaxGenericSuccessResponses int
	MaxGenericRequestBodies    int
}

type openAPICoverageReport struct {
	Operations                           int                            `json:"operations"`
	OperationsWithParameters             int                            `json:"operations_with_parameters"`
	OperationsWithRequestBody            int                            `json:"operations_with_request_body"`
	OperationsWithGenericRequestBody     int                            `json:"operations_with_generic_request_body"`
	OperationsWithTypedSuccessResponse   int                            `json:"operations_with_typed_success_response"`
	OperationsWithGenericSuccessResponse int                            `json:"operations_with_generic_success_response"`
	OperationsWithEmptySuccessResponse   int                            `json:"operations_with_empty_success_response"`
	MaxGenericSuccessResponses           *int                           `json:"max_generic_success_responses,omitempty"`
	MaxGenericRequestBodies              *int                           `json:"max_generic_request_bodies,omitempty"`
	GenericSuccessResponseBudgetExceeded bool                           `json:"generic_success_response_budget_exceeded,omitempty"`
	GenericRequestBodyBudgetExceeded     bool                           `json:"generic_request_body_budget_exceeded,omitempty"`
	GenericRequestBodies                 []openAPICoverageRequestEntry  `json:"generic_request_bodies,omitempty"`
	GenericSuccessResponses              []openAPICoverageResponseEntry `json:"generic_success_responses,omitempty"`
}

type openAPICoverageRequestEntry struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id,omitempty"`
	Ref         string `json:"ref,omitempty"`
}

type openAPICoverageResponseEntry struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      string `json:"status"`
	OperationID string `json:"operation_id,omitempty"`
	Ref         string `json:"ref,omitempty"`
}

type openAPICoverageResponseKind string

const (
	openAPICoverageResponseTyped   openAPICoverageResponseKind = "typed"
	openAPICoverageResponseGeneric openAPICoverageResponseKind = "generic"
	openAPICoverageResponseEmpty   openAPICoverageResponseKind = "empty"
)

var openAPIGenericRefs = map[string]struct{}{
	"#/components/responses/JsonObject": {},
	"#/components/schemas/AnyObject":    {},
}

func newOpenAPICoverageCommand() *cobra.Command {
	options := openAPICoverageOptions{Format: "text", Output: "-", MaxGenericSuccessResponses: -1, MaxGenericRequestBodies: -1}
	cmd := &cobra.Command{
		Use:          "coverage",
		Short:        "Report OpenAPI schema coverage",
		SilenceUsage: true,
		Long: "Report OpenAPI contract coverage so teams can see where published APIs still use generic request or response schemas.\n\n" +
			"The command is advisory by default: it does not fail on generic schemas. Use the JSON output as a backlog input for tightening contracts over time.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpenAPICoverage(options, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVarP(&options.InputPath, "input", "i", "", "OpenAPI YAML or JSON file to inspect")
	cmd.Flags().StringVar(&options.Format, "format", options.Format, "Report format: text or json")
	cmd.Flags().StringVarP(&options.Output, "output", "o", options.Output, "Write coverage report to a file, or - for stdout")
	cmd.Flags().BoolVar(&options.Details, "details", options.Details, "Include generic request and response operation details in text output")
	cmd.Flags().IntVar(&options.MaxGenericSuccessResponses, "max-generic-success-responses", options.MaxGenericSuccessResponses, "Fail when generic success responses exceed this budget; -1 disables the budget")
	cmd.Flags().IntVar(&options.MaxGenericRequestBodies, "max-generic-request-bodies", options.MaxGenericRequestBodies, "Fail when generic request bodies exceed this budget; -1 disables the budget")
	return cmd
}

func runOpenAPICoverage(options openAPICoverageOptions, out io.Writer) error {
	format := strings.ToLower(strings.TrimSpace(options.Format))
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" {
		return fmt.Errorf("unsupported OpenAPI coverage format %q; use text or json", options.Format)
	}

	inputPath := strings.TrimSpace(options.InputPath)
	if inputPath == "" {
		return fmt.Errorf("--input is required")
	}

	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read OpenAPI file: %w", err)
	}
	doc, err := parseOpenAPIDocument(data)
	if err != nil {
		return err
	}

	report := buildOpenAPICoverageReport(doc)
	applyOpenAPICoverageBudget(&report, options.MaxGenericSuccessResponses, options.MaxGenericRequestBodies)
	outputPath := strings.TrimSpace(options.Output)
	if format == "json" {
		payload, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if err := writeOpenAPIReport(append(payload, '\n'), outputPath, out); err != nil {
			return err
		}
		return openAPICoverageBudgetError(report)
	}
	if err := writeOpenAPIReport([]byte(openAPICoverageTextReport(report, options.Details)), outputPath, out); err != nil {
		return err
	}
	return openAPICoverageBudgetError(report)
}

func buildOpenAPICoverageReport(doc map[string]interface{}) openAPICoverageReport {
	var report openAPICoverageReport
	paths := openAPIMap(doc["paths"])
	for _, pathValue := range sortedOpenAPIKeys(paths) {
		pathItem := openAPIMap(paths[pathValue])
		if pathItem == nil {
			continue
		}
		pathParameters := openAPIParametersByName(doc, pathItem["parameters"])
		for _, method := range sortedOpenAPIKeys(pathItem) {
			if !isOpenAPIHTTPMethod(method) {
				continue
			}
			operation := openAPIMap(pathItem[method])
			if operation == nil {
				continue
			}
			report.Operations++
			if len(pathParameters) > 0 || len(openAPIParametersByName(doc, operation["parameters"])) > 0 {
				report.OperationsWithParameters++
			}
			if requestBody := openAPIMap(operation["requestBody"]); requestBody != nil {
				report.OperationsWithRequestBody++
				if genericRequestBody, entry := openAPICoverageOperationRequestBodyIsGeneric(doc, pathValue, method, operation, requestBody); genericRequestBody {
					report.OperationsWithGenericRequestBody++
					report.GenericRequestBodies = append(report.GenericRequestBodies, entry)
				}
			}

			operationKinds, genericResponses := openAPICoverageOperationResponseKinds(doc, pathValue, method, operation)
			if _, ok := operationKinds[openAPICoverageResponseTyped]; ok {
				report.OperationsWithTypedSuccessResponse++
			}
			if _, ok := operationKinds[openAPICoverageResponseGeneric]; ok {
				report.OperationsWithGenericSuccessResponse++
			}
			if _, ok := operationKinds[openAPICoverageResponseEmpty]; ok {
				report.OperationsWithEmptySuccessResponse++
			}
			report.GenericSuccessResponses = append(report.GenericSuccessResponses, genericResponses...)
		}
	}
	return report
}

func openAPICoverageOperationRequestBodyIsGeneric(doc map[string]interface{}, pathValue string, method string, operation map[string]interface{}, requestBody map[string]interface{}) (bool, openAPICoverageRequestEntry) {
	ref := strings.TrimSpace(openAPIString(requestBody["$ref"]))
	effectiveRequestBody := requestBody
	if ref != "" {
		resolved, ok := resolveOpenAPIRef(doc, ref)
		if !ok {
			return false, openAPICoverageRequestEntry{}
		}
		effectiveRequestBody = openAPIMap(resolved)
	}
	content := openAPIMap(effectiveRequestBody["content"])
	for _, mediaType := range sortedOpenAPIKeys(content) {
		media := openAPIMap(content[mediaType])
		if media == nil {
			continue
		}
		schema := openAPIMap(media["schema"])
		schemaRef := strings.TrimSpace(openAPIString(schema["$ref"]))
		if openAPISchemaIsGeneric(doc, schema, map[string]struct{}{}) {
			entryRef := schemaRef
			if entryRef == "" {
				entryRef = ref
			}
			return true, openAPICoverageRequestEntry{
				Method:      strings.ToUpper(method),
				Path:        pathValue,
				OperationID: strings.TrimSpace(openAPIString(operation["operationId"])),
				Ref:         entryRef,
			}
		}
	}
	return false, openAPICoverageRequestEntry{}
}

func openAPICoverageOperationResponseKinds(doc map[string]interface{}, pathValue string, method string, operation map[string]interface{}) (map[openAPICoverageResponseKind]struct{}, []openAPICoverageResponseEntry) {
	kinds := map[openAPICoverageResponseKind]struct{}{}
	var genericResponses []openAPICoverageResponseEntry
	responses := openAPIMap(operation["responses"])
	for _, status := range sortedOpenAPIKeys(responses) {
		if !openAPIStatusIsSuccess(status) {
			continue
		}
		response := openAPIMap(responses[status])
		if response == nil {
			kinds[openAPICoverageResponseEmpty] = struct{}{}
			continue
		}
		ref := strings.TrimSpace(openAPIString(response["$ref"]))
		if openAPIResponseIsGeneric(doc, response, map[string]struct{}{}) {
			kinds[openAPICoverageResponseGeneric] = struct{}{}
			genericResponses = append(genericResponses, openAPICoverageResponseEntry{
				Method:      strings.ToUpper(method),
				Path:        pathValue,
				Status:      status,
				OperationID: strings.TrimSpace(openAPIString(operation["operationId"])),
				Ref:         ref,
			})
			continue
		}
		effectiveResponse := openAPIResolvedResponse(doc, response, map[string]struct{}{})
		if openAPIResponseHasContent(effectiveResponse) {
			kinds[openAPICoverageResponseTyped] = struct{}{}
		} else {
			kinds[openAPICoverageResponseEmpty] = struct{}{}
		}
	}
	return kinds, genericResponses
}

func openAPIResponseIsGeneric(doc map[string]interface{}, response map[string]interface{}, seen map[string]struct{}) bool {
	ref := strings.TrimSpace(openAPIString(response["$ref"]))
	if ref != "" {
		if _, ok := openAPIGenericRefs[ref]; ok {
			return true
		}
		if _, ok := seen[ref]; ok {
			return false
		}
		seen[ref] = struct{}{}
		resolved, ok := resolveOpenAPIRef(doc, ref)
		if !ok {
			return false
		}
		resolvedResponse := openAPIMap(resolved)
		return resolvedResponse != nil && openAPIResponseIsGeneric(doc, resolvedResponse, seen)
	}

	content := openAPIMap(response["content"])
	for _, mediaType := range sortedOpenAPIKeys(content) {
		media := openAPIMap(content[mediaType])
		if media == nil {
			continue
		}
		if openAPISchemaIsGeneric(doc, openAPIMap(media["schema"]), seen) {
			return true
		}
	}
	return false
}

func openAPIResolvedResponse(doc map[string]interface{}, response map[string]interface{}, seen map[string]struct{}) map[string]interface{} {
	ref := strings.TrimSpace(openAPIString(response["$ref"]))
	if ref == "" {
		return response
	}
	if _, ok := seen[ref]; ok {
		return response
	}
	seen[ref] = struct{}{}
	resolved, ok := resolveOpenAPIRef(doc, ref)
	if !ok {
		return response
	}
	resolvedResponse := openAPIMap(resolved)
	if resolvedResponse == nil {
		return response
	}
	return openAPIResolvedResponse(doc, resolvedResponse, seen)
}

func openAPISchemaIsGeneric(doc map[string]interface{}, schema map[string]interface{}, seen map[string]struct{}) bool {
	if schema == nil {
		return false
	}
	ref := strings.TrimSpace(openAPIString(schema["$ref"]))
	if ref != "" {
		if _, ok := openAPIGenericRefs[ref]; ok {
			return true
		}
		if _, ok := seen[ref]; ok {
			return false
		}
		seen[ref] = struct{}{}
		resolved, ok := resolveOpenAPIRef(doc, ref)
		if !ok {
			return false
		}
		return openAPISchemaIsGeneric(doc, openAPIMap(resolved), seen)
	}
	return openAPIString(schema["type"]) == "object" && openAPIBool(schema["additionalProperties"]) && len(openAPIMap(schema["properties"])) == 0
}

func openAPIResponseHasContent(response map[string]interface{}) bool {
	return len(openAPIMap(response["content"])) > 0
}

func openAPIStatusIsSuccess(status string) bool {
	return status == "101" || openAPIStatusSuccessPattern.MatchString(status)
}

func applyOpenAPICoverageBudget(report *openAPICoverageReport, maxGenericSuccessResponses int, maxGenericRequestBodies int) {
	if maxGenericSuccessResponses >= 0 {
		report.MaxGenericSuccessResponses = &maxGenericSuccessResponses
		report.GenericSuccessResponseBudgetExceeded = report.OperationsWithGenericSuccessResponse > maxGenericSuccessResponses
	}
	if maxGenericRequestBodies >= 0 {
		report.MaxGenericRequestBodies = &maxGenericRequestBodies
		report.GenericRequestBodyBudgetExceeded = report.OperationsWithGenericRequestBody > maxGenericRequestBodies
	}
}

func openAPICoverageBudgetError(report openAPICoverageReport) error {
	if report.GenericSuccessResponseBudgetExceeded || report.GenericRequestBodyBudgetExceeded {
		return cliExitError{Code: 1}
	}
	return nil
}

func openAPICoverageTextReport(report openAPICoverageReport, details bool) string {
	lines := []string{
		fmt.Sprintf("OpenAPI coverage: %d operations", report.Operations),
		fmt.Sprintf("- operations with parameters: %d (%s)", report.OperationsWithParameters, openAPICoveragePercent(report.OperationsWithParameters, report.Operations)),
		fmt.Sprintf("- operations with request bodies: %d (%s)", report.OperationsWithRequestBody, openAPICoveragePercent(report.OperationsWithRequestBody, report.Operations)),
		fmt.Sprintf("- generic request bodies: %d (%s)", report.OperationsWithGenericRequestBody, openAPICoveragePercent(report.OperationsWithGenericRequestBody, report.Operations)),
		fmt.Sprintf("- typed success responses: %d (%s)", report.OperationsWithTypedSuccessResponse, openAPICoveragePercent(report.OperationsWithTypedSuccessResponse, report.Operations)),
		fmt.Sprintf("- generic success responses: %d (%s)", report.OperationsWithGenericSuccessResponse, openAPICoveragePercent(report.OperationsWithGenericSuccessResponse, report.Operations)),
		fmt.Sprintf("- empty success responses: %d (%s)", report.OperationsWithEmptySuccessResponse, openAPICoveragePercent(report.OperationsWithEmptySuccessResponse, report.Operations)),
	}
	if report.MaxGenericSuccessResponses != nil {
		status := "OK"
		if report.GenericSuccessResponseBudgetExceeded {
			status = "EXCEEDED"
		}
		lines = append(lines, fmt.Sprintf("- generic success response budget: %d/%d %s", report.OperationsWithGenericSuccessResponse, *report.MaxGenericSuccessResponses, status))
	}
	if report.MaxGenericRequestBodies != nil {
		status := "OK"
		if report.GenericRequestBodyBudgetExceeded {
			status = "EXCEEDED"
		}
		lines = append(lines, fmt.Sprintf("- generic request body budget: %d/%d %s", report.OperationsWithGenericRequestBody, *report.MaxGenericRequestBodies, status))
	}
	if details && len(report.GenericRequestBodies) > 0 {
		lines = append(lines, "Generic request bodies:")
		for _, requestBody := range report.GenericRequestBodies {
			ref := requestBody.Ref
			if ref == "" {
				ref = "inline generic schema"
			}
			lines = append(lines, fmt.Sprintf("- %s %s %s", requestBody.Method, requestBody.Path, ref))
		}
	}
	if details && len(report.GenericSuccessResponses) > 0 {
		lines = append(lines, "Generic success responses:")
		for _, response := range report.GenericSuccessResponses {
			ref := response.Ref
			if ref == "" {
				ref = "inline generic schema"
			}
			lines = append(lines, fmt.Sprintf("- %s %s %s %s", response.Method, response.Path, response.Status, ref))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func openAPICoveragePercent(part int, total int) string {
	if total == 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", (float64(part)/float64(total))*100)
}
