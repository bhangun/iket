package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

type openAPIRouteCheckOptions struct {
	InputPath  string
	SourcePath string
	BasePrefix string
	Format     string
	Output     string
}

type openAPIRouteKey struct {
	Method string
	Path   string
}

type openAPIRouteCheckEntry struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type openAPIRouteCheckReport struct {
	OK               bool                     `json:"ok"`
	SourceRoutes     int                      `json:"source_routes"`
	OpenAPIRoutes    int                      `json:"openapi_routes"`
	MissingInOpenAPI []openAPIRouteCheckEntry `json:"missing_in_openapi,omitempty"`
	ExtraInOpenAPI   []openAPIRouteCheckEntry `json:"extra_in_openapi,omitempty"`
}

func newOpenAPIRouteCheckCommand() *cobra.Command {
	options := openAPIRouteCheckOptions{
		SourcePath: "pkg/api/management_routing.go",
		BasePrefix: "/api/v1",
		Format:     "text",
		Output:     "-",
	}
	cmd := &cobra.Command{
		Use:          "route-check",
		Aliases:      []string{"drift-check"},
		Short:        "Compare management routes with an OpenAPI document",
		SilenceUsage: true,
		Long: "Compare static management API route registrations in Go source with a published OpenAPI document.\n\n" +
			"The check is intended for Iket repository CI. It extracts mux HandleFunc(...).Methods(...) routes from pkg/api/management_routing.go by default, strips the configured base prefix, and compares method/path pairs against the OpenAPI paths.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpenAPIRouteCheck(options, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVarP(&options.InputPath, "input", "i", "", "OpenAPI YAML or JSON file to compare")
	cmd.Flags().StringVar(&options.SourcePath, "source", options.SourcePath, "Go source file that registers management API routes")
	cmd.Flags().StringVar(&options.BasePrefix, "base-prefix", options.BasePrefix, "Route base prefix to ignore during comparison")
	cmd.Flags().StringVar(&options.Format, "format", options.Format, "Report format: text or json")
	cmd.Flags().StringVarP(&options.Output, "output", "o", options.Output, "Write route check report to a file, or - for stdout")
	return cmd
}

func runOpenAPIRouteCheck(options openAPIRouteCheckOptions, out io.Writer) error {
	format := strings.ToLower(strings.TrimSpace(options.Format))
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" {
		return fmt.Errorf("unsupported OpenAPI route check format %q; use text or json", options.Format)
	}

	inputPath := strings.TrimSpace(options.InputPath)
	if inputPath == "" {
		return fmt.Errorf("--input is required")
	}
	sourcePath := strings.TrimSpace(options.SourcePath)
	if sourcePath == "" {
		return fmt.Errorf("--source is required")
	}

	openAPIData, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read OpenAPI file: %w", err)
	}
	sourceData, err := os.ReadFile(sourcePath)
	if err != nil {
		return fmt.Errorf("read route source file: %w", err)
	}

	doc, err := parseOpenAPIDocument(openAPIData)
	if err != nil {
		return err
	}
	openAPIRoutes := collectOpenAPIRoutes(doc, options.BasePrefix)
	sourceRoutes, err := collectSourceManagementRoutes(sourceData, sourcePath, options.BasePrefix)
	if err != nil {
		return err
	}

	report := buildOpenAPIRouteCheckReport(sourceRoutes, openAPIRoutes)
	outputPath := strings.TrimSpace(options.Output)
	if format == "json" {
		return writeOpenAPIRouteCheckJSONReport(report, outputPath, out)
	}

	text := openAPIRouteCheckTextReport(report)
	if err := writeOpenAPIRouteCheckTextReport([]byte(text), outputPath, out); err != nil {
		return err
	}
	if !report.OK {
		return errors.New(strings.TrimSpace(text))
	}
	return nil
}

func collectOpenAPIRoutes(doc map[string]interface{}, basePrefix string) map[openAPIRouteKey]struct{} {
	routes := map[openAPIRouteKey]struct{}{}
	paths := openAPIMap(doc["paths"])
	for _, pathValue := range sortedOpenAPIKeys(paths) {
		pathItem := openAPIMap(paths[pathValue])
		if pathItem == nil {
			continue
		}
		normalizedPath := normalizeOpenAPIRoutePath(pathValue, basePrefix)
		for _, method := range sortedOpenAPIKeys(pathItem) {
			if !isOpenAPIHTTPMethod(method) {
				continue
			}
			routes[openAPIRouteKey{Method: strings.ToLower(method), Path: normalizedPath}] = struct{}{}
		}
	}
	return routes
}

func collectSourceManagementRoutes(sourceData []byte, sourcePath string, basePrefix string) (map[openAPIRouteKey]struct{}, error) {
	fileSet := token.NewFileSet()
	parsed, err := parser.ParseFile(fileSet, sourcePath, sourceData, 0)
	if err != nil {
		return nil, fmt.Errorf("parse route source file: %w", err)
	}

	routes := map[openAPIRouteKey]struct{}{}
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		methodsSelector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || methodsSelector.Sel.Name != "Methods" {
			return true
		}
		handleFuncCall, ok := methodsSelector.X.(*ast.CallExpr)
		if !ok {
			return true
		}
		handleFuncSelector, ok := handleFuncCall.Fun.(*ast.SelectorExpr)
		if !ok || handleFuncSelector.Sel.Name != "HandleFunc" || len(handleFuncCall.Args) == 0 {
			return true
		}
		pathValue, ok := openAPIBasicStringValue(handleFuncCall.Args[0])
		if !ok {
			return true
		}
		normalizedPath := normalizeOpenAPIRoutePath(pathValue, basePrefix)
		for _, arg := range call.Args {
			methodValue, ok := openAPIBasicStringValue(arg)
			if !ok {
				continue
			}
			method := strings.ToLower(strings.TrimSpace(methodValue))
			if method == "" {
				continue
			}
			routes[openAPIRouteKey{Method: method, Path: normalizedPath}] = struct{}{}
		}
		return true
	})

	return routes, nil
}

func openAPIBasicStringValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

func buildOpenAPIRouteCheckReport(sourceRoutes map[openAPIRouteKey]struct{}, openAPIRoutes map[openAPIRouteKey]struct{}) openAPIRouteCheckReport {
	report := openAPIRouteCheckReport{
		SourceRoutes:  len(sourceRoutes),
		OpenAPIRoutes: len(openAPIRoutes),
	}
	for _, route := range sortedOpenAPIRouteKeys(sourceRoutes) {
		if _, ok := openAPIRoutes[route]; !ok {
			report.MissingInOpenAPI = append(report.MissingInOpenAPI, route.openAPIEntry())
		}
	}
	for _, route := range sortedOpenAPIRouteKeys(openAPIRoutes) {
		if _, ok := sourceRoutes[route]; !ok {
			report.ExtraInOpenAPI = append(report.ExtraInOpenAPI, route.openAPIEntry())
		}
	}
	report.OK = len(report.MissingInOpenAPI) == 0 && len(report.ExtraInOpenAPI) == 0
	return report
}

func (route openAPIRouteKey) openAPIEntry() openAPIRouteCheckEntry {
	return openAPIRouteCheckEntry{
		Method: strings.ToUpper(route.Method),
		Path:   route.Path,
	}
}

func writeOpenAPIRouteCheckJSONReport(report openAPIRouteCheckReport, outputPath string, out io.Writer) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeOpenAPIReport(data, outputPath, out); err != nil {
		return err
	}
	if !report.OK {
		return cliExitError{Code: 1}
	}
	return nil
}

func writeOpenAPIRouteCheckTextReport(data []byte, outputPath string, out io.Writer) error {
	if (outputPath == "" || outputPath == "-") && strings.HasPrefix(string(data), "OpenAPI route check failed") {
		return nil
	}
	return writeOpenAPIReport(data, outputPath, out)
}

func openAPIRouteCheckTextReport(report openAPIRouteCheckReport) string {
	if report.OK {
		return fmt.Sprintf("OpenAPI route check OK: %d source routes, %d OpenAPI routes\n", report.SourceRoutes, report.OpenAPIRoutes)
	}

	lines := []string{"OpenAPI route check failed:"}
	if len(report.MissingInOpenAPI) > 0 {
		lines = append(lines, "Missing in OpenAPI:")
		for _, route := range report.MissingInOpenAPI {
			lines = append(lines, fmt.Sprintf("- %s %s", route.Method, route.Path))
		}
	}
	if len(report.ExtraInOpenAPI) > 0 {
		lines = append(lines, "Extra in OpenAPI:")
		for _, route := range report.ExtraInOpenAPI {
			lines = append(lines, fmt.Sprintf("- %s %s", route.Method, route.Path))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func sortedOpenAPIRouteKeys(routes map[openAPIRouteKey]struct{}) []openAPIRouteKey {
	keys := make([]openAPIRouteKey, 0, len(routes))
	for route := range routes {
		keys = append(keys, route)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Path == keys[j].Path {
			return keys[i].Method < keys[j].Method
		}
		return keys[i].Path < keys[j].Path
	})
	return keys
}

var openAPIRouteParamPattern = regexp.MustCompile(`\{([^{}:]+):[^{}]+\}`)

func normalizeOpenAPIRoutePath(pathValue string, basePrefix string) string {
	pathValue = strings.TrimSpace(pathValue)
	if pathValue == "" {
		pathValue = "/"
	}
	if !strings.HasPrefix(pathValue, "/") {
		pathValue = "/" + pathValue
	}

	prefix := strings.TrimRight(strings.TrimSpace(basePrefix), "/")
	if prefix != "" && prefix != "/" {
		if pathValue == prefix {
			pathValue = "/"
		} else if strings.HasPrefix(pathValue, prefix+"/") {
			pathValue = strings.TrimPrefix(pathValue, prefix)
		}
	}

	return openAPIRouteParamPattern.ReplaceAllString(pathValue, `{$1}`)
}
