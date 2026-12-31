package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/golang-jwt/jwt/v4"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestRenderIdentityScenarioInitTemplateSupportsLDAP(t *testing.T) {
	template, err := renderIdentityScenarioInitTemplate("ldap", identityScenarioInitOptions{
		Provider:        "directory",
		Config:          "../config/config.yaml",
		RoutePath:       "/internal",
		RouteMethod:     "post",
		LDAPUsername:    "fatimah",
		LDAPPasswordRef: "file:./secrets/fatimah-password.txt",
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioInitTemplate returned error: %v", err)
	}
	var spec identityScenarioSpec
	if err := yaml.Unmarshal([]byte(template), &spec); err != nil {
		t.Fatalf("generated LDAP template is not valid scenario YAML: %v\n%s", err, template)
	}
	if spec.Provider != "directory" || spec.Config != "../config/config.yaml" {
		t.Fatalf("unexpected template provider/config: %#v", spec)
	}
	if spec.LDAPUsername != "fatimah" || spec.LDAPPasswordRef != "file:./secrets/fatimah-password.txt" {
		t.Fatalf("unexpected LDAP bind template fields: %#v", spec)
	}
	if spec.Route.Path != "/internal" || spec.Route.Method != "POST" {
		t.Fatalf("unexpected route template fields: %#v", spec.Route)
	}
	if spec.Expect.LDAPBindSubject != "fatimah" || len(spec.Expect.LDAPBindGroupsAll) != 1 || spec.Expect.LDAPBindGroupsAll[0] != "ops" {
		t.Fatalf("unexpected LDAP expectation template fields: %#v", spec.Expect)
	}
}

func TestRenderIdentityScenarioSuiteInitTemplate(t *testing.T) {
	template, err := renderIdentityScenarioSuiteInitTemplate(identityScenarioSuiteInitOptions{})
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteInitTemplate default returned error: %v", err)
	}
	var defaultSuite identityScenarioSuiteSpec
	if err := yaml.Unmarshal([]byte(template), &defaultSuite); err != nil {
		t.Fatalf("generated suite template is not valid YAML: %v\n%s", err, template)
	}
	if defaultSuite.Name != "identity-federation-suite" || defaultSuite.Owner != "platform" || len(defaultSuite.Scenarios) != 2 {
		t.Fatalf("unexpected default suite template: %#v", defaultSuite)
	}
	if !identityScenarioSuiteDiffPackHasAnyLabel(defaultSuite.Labels, []string{"adoption"}) || defaultSuite.Scenarios[0].Owner != "orders" {
		t.Fatalf("default suite template did not include governance metadata: %#v", defaultSuite)
	}

	custom, err := renderIdentityScenarioSuiteInitTemplate(identityScenarioSuiteInitOptions{
		Name:      "orders-suite",
		Owner:     "orders",
		Labels:    []string{"prod", "oidc"},
		Scenarios: []string{"./orders-reader.yaml", "./orders-writer.yaml"},
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteInitTemplate custom returned error: %v", err)
	}
	var customSuite identityScenarioSuiteSpec
	if err := yaml.Unmarshal([]byte(custom), &customSuite); err != nil {
		t.Fatalf("generated custom suite template is not valid YAML: %v\n%s", err, custom)
	}
	if customSuite.Name != "orders-suite" || customSuite.Owner != "orders" || len(customSuite.Scenarios) != 2 {
		t.Fatalf("unexpected custom suite template: %#v", customSuite)
	}
	if got := customSuite.Scenarios[1]; got.Path != "./orders-writer.yaml" || got.Name != "orders-writer" || got.Owner != "orders" {
		t.Fatalf("unexpected custom scenario entry: %#v", got)
	}
}

func TestRenderIdentityScenarioMatrixInitTemplate(t *testing.T) {
	template, err := renderIdentityScenarioMatrixInitTemplate(identityScenarioMatrixInitOptions{})
	if err != nil {
		t.Fatalf("renderIdentityScenarioMatrixInitTemplate default returned error: %v", err)
	}
	var defaultMatrix identityScenarioMatrixSpec
	if err := yaml.Unmarshal([]byte(template), &defaultMatrix); err != nil {
		t.Fatalf("generated matrix template is not valid YAML: %v\n%s", err, template)
	}
	if defaultMatrix.Name != "orders-authz-matrix" || defaultMatrix.Provider != "main" || defaultMatrix.Route.Path != "/orders" || len(defaultMatrix.Cases) != 2 {
		t.Fatalf("unexpected default matrix template: %#v", defaultMatrix)
	}
	if defaultMatrix.Cases[0].Expect.RouteAccessOutcome != "allowed" || defaultMatrix.Cases[1].Expect.RouteAccessOutcome != "denied" {
		t.Fatalf("default matrix template did not include allow/deny expectations: %#v", defaultMatrix.Cases)
	}
	if defaultMatrix.Defaults.Owner != "platform" || strings.Join(defaultMatrix.Defaults.Labels, ",") != "authz,matrix" {
		t.Fatalf("default matrix template did not include governance metadata: %#v", defaultMatrix.Defaults)
	}
	if strings.Contains(template, "headers:") || strings.Contains(template, "bucketKey:") {
		t.Fatalf("matrix template should stay compact and omit empty route fields:\n%s", template)
	}

	custom, err := renderIdentityScenarioMatrixInitTemplate(identityScenarioMatrixInitOptions{
		Name:                "payments-authz",
		Provider:            "keycloak",
		Config:              "../config/prod.yaml",
		RoutePath:           "/payments",
		RouteMethod:         "post",
		AuthorizationPolicy: "payments_write",
		ClaimMap:            "keycloak",
		Owner:               "payments",
		Labels:              []string{"prod", "pci"},
		Tenant:              "merchant-a",
		AllowedSubject:      "fatimah",
		DeniedSubject:       "salman",
		AllowedScopes:       []string{"payments:write", "payments:approve"},
		DeniedScopes:        []string{"payments:read"},
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioMatrixInitTemplate custom returned error: %v", err)
	}
	var customMatrix identityScenarioMatrixSpec
	if err := yaml.Unmarshal([]byte(custom), &customMatrix); err != nil {
		t.Fatalf("generated custom matrix template is not valid YAML: %v\n%s", err, custom)
	}
	if customMatrix.Name != "payments-authz" || customMatrix.Provider != "keycloak" || customMatrix.Route.Method != "POST" {
		t.Fatalf("unexpected custom matrix metadata: %#v", customMatrix)
	}
	if customMatrix.Defaults.Tenant != "merchant-a" || customMatrix.Defaults.Owner != "payments" || strings.Join(customMatrix.Defaults.Labels, ",") != "prod,pci" || customMatrix.Cases[0].Subject != "fatimah" || len(customMatrix.Cases[0].Scopes) != 2 {
		t.Fatalf("unexpected custom matrix cases: %#v", customMatrix.Cases)
	}
}

func TestRenderIdentityScenarioConformancePackSupportsAllProfiles(t *testing.T) {
	files, err := renderIdentityScenarioConformancePack("all", identityScenarioConformancePackOptions{
		Output:    "scenarios/identity-conformance",
		Config:    "../../config/prod.yaml",
		Owner:     "platform",
		Labels:    []string{"prod", "conformance"},
		RoutePath: "/orders",
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioConformancePack returned error: %v", err)
	}
	if len(files) != 11 {
		t.Fatalf("expected all conformance pack to contain 11 files, got %d: %#v", len(files), files)
	}
	var suite identityScenarioSuiteSpec
	foundSuite := false
	foundKeycloak := false
	foundLDAP := false
	foundOAuth2Fixture := false
	for _, file := range files {
		switch {
		case strings.HasSuffix(file.Path, "suite.yaml"):
			foundSuite = true
			if err := yaml.Unmarshal([]byte(file.Content), &suite); err != nil {
				t.Fatalf("generated conformance suite is invalid YAML: %v\n%s", err, file.Content)
			}
		case strings.HasSuffix(file.Path, "scenarios/keycloak-oidc.yaml"):
			foundKeycloak = true
			var spec identityScenarioSpec
			if err := yaml.Unmarshal([]byte(file.Content), &spec); err != nil {
				t.Fatalf("generated keycloak scenario is invalid YAML: %v\n%s", err, file.Content)
			}
			if spec.Provider != "keycloak" || spec.Config != "../../config/prod.yaml" || spec.Route.Path != "/orders" {
				t.Fatalf("unexpected keycloak conformance scenario: %#v", spec)
			}
		case strings.HasSuffix(file.Path, "scenarios/ldap-bind.yaml"):
			foundLDAP = true
			var spec identityScenarioSpec
			if err := yaml.Unmarshal([]byte(file.Content), &spec); err != nil {
				t.Fatalf("generated LDAP scenario is invalid YAML: %v\n%s", err, file.Content)
			}
			if spec.LDAPPasswordRef != "env:IKET_LDAP_TEST_PASSWORD" {
				t.Fatalf("expected LDAP conformance scenario to use env password ref, got %#v", spec)
			}
		case strings.HasSuffix(file.Path, "fixtures/oauth2-introspection-token.txt"):
			foundOAuth2Fixture = true
			if !strings.Contains(file.Content, "replace-with-introspection-bearer-token") {
				t.Fatalf("unexpected OAuth2 fixture content: %q", file.Content)
			}
		}
	}
	if !foundSuite || !foundKeycloak || !foundLDAP || !foundOAuth2Fixture {
		t.Fatalf("missing expected conformance files: suite=%t keycloak=%t ldap=%t oauth2Fixture=%t files=%#v", foundSuite, foundKeycloak, foundLDAP, foundOAuth2Fixture, files)
	}
	if suite.Name != "identity-all-conformance" || len(suite.Scenarios) != 6 {
		t.Fatalf("unexpected conformance suite: %#v", suite)
	}
	if suite.Scenarios[0].Path != "./scenarios/keycloak-oidc.yaml" || !identityScenarioSuiteDiffPackHasAnyLabel(suite.Scenarios[0].Labels, []string{"keycloak", "prod"}) {
		t.Fatalf("unexpected first conformance suite scenario: %#v", suite.Scenarios[0])
	}
}

func TestRenderIdentityScenarioConformancePackSupportsProviderOverride(t *testing.T) {
	files, err := renderIdentityScenarioConformancePack("keycloak", identityScenarioConformancePackOptions{
		Output:   "scenarios/keycloak",
		Provider: "corp-keycloak",
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioConformancePack keycloak returned error: %v", err)
	}
	var scenario identityScenarioSpec
	for _, file := range files {
		if strings.HasSuffix(file.Path, "scenarios/keycloak-oidc.yaml") {
			if err := yaml.Unmarshal([]byte(file.Content), &scenario); err != nil {
				t.Fatalf("generated keycloak scenario is invalid YAML: %v\n%s", err, file.Content)
			}
		}
	}
	if scenario.Provider != "corp-keycloak" || scenario.BearerTokenFile != "../fixtures/keycloak-oidc-token.txt" {
		t.Fatalf("unexpected provider override scenario: %#v", scenario)
	}
	if _, err := renderIdentityScenarioConformancePack("unknown", identityScenarioConformancePackOptions{}); err == nil || !strings.Contains(err.Error(), "unsupported identity scenario conformance pack") {
		t.Fatalf("expected unsupported conformance pack error, got %v", err)
	}
}

func TestWriteIdentityScenarioConformancePackRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	files := []identityScenarioConformancePackFile{
		{Path: filepath.Join(root, "suite.yaml"), Content: "name: old\n"},
	}
	if err := writeIdentityScenarioConformancePack(files, false); err != nil {
		t.Fatalf("writeIdentityScenarioConformancePack initial write returned error: %v", err)
	}
	files[0].Content = "name: new\n"
	if err := writeIdentityScenarioConformancePack(files, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	data, err := os.ReadFile(files[0].Path)
	if err != nil {
		t.Fatalf("failed to read conformance file after overwrite refusal: %v", err)
	}
	if string(data) != "name: old\n" {
		t.Fatalf("overwrite refusal changed file content: %q", string(data))
	}
}

func TestRunIdentityScenarioMatrixEvaluatesRouteAccessCases(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {Type: "api_key"},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject:  "sub",
					ClientID: "client_id",
					Tenant:   []string{"tenant_id"},
					Roles:    []string{"roles"},
					Groups:   []string{"groups"},
					Scopes:   []string{"scopes"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_key": {
					Type:     "api_key",
					Provider: "main",
					ClaimMap: "default",
					Header:   "X-API-Key",
				},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_read": {ScopesAny: []string{"orders:read"}},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                "/orders",
								Method:              "GET",
								AuthStrategy:        "main_key",
								AuthorizationPolicy: "orders_read",
								Backends:            []iketconfig.Backend{{URLPattern: "/"}},
							},
						},
					},
				},
			},
		},
	}
	configData, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configData, 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}
	matrixPath := filepath.Join(root, "matrix.yaml")
	matrixYAML := `name: orders-authz-matrix
config: ./config.yaml
provider: main
claimMap: default
authorizationPolicy: orders_read
route:
  path: /orders
  method: GET
defaults:
  owner: platform
  labels: [authz, prod]
  clientId: iket-test
  tenant: acme
cases:
  - name: reader-allowed
    labels: [positive]
    subject: alice
    scopes: [orders:read]
    roles: [reader]
    expect:
      normalizedSubject: alice
      routeAccessOutcome: allowed
  - name: writer-denied
    owner: security
    labels: [negative]
    subject: bob
    scopes: [orders:write]
    roles: [writer]
    expect:
      normalizedSubject: bob
      routeAccessOutcome: denied
`
	if err := os.WriteFile(matrixPath, []byte(matrixYAML), 0644); err != nil {
		t.Fatalf("failed to write matrix: %v", err)
	}
	spec, err := loadIdentityScenarioMatrixSpec(matrixPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioMatrixSpec returned error: %v", err)
	}
	if spec.Config != configPath {
		t.Fatalf("expected matrix config path to resolve relative to matrix file, got %q", spec.Config)
	}
	report, err := runIdentityScenarioMatrix(spec, matrixPath, time.Second)
	if err != nil {
		t.Fatalf("runIdentityScenarioMatrix returned error: %v", err)
	}
	if !report.Success || report.Passed != 2 || report.Failed != 0 || report.ScenarioCount != 2 {
		t.Fatalf("unexpected matrix report: %#v", report)
	}
	if got := report.Scenarios[0].Report.RouteAccessOutcome; got != "allowed" {
		t.Fatalf("expected first matrix case to allow, got %q", got)
	}
	if got := report.Scenarios[1].Report.RouteAccessOutcome; got != "denied" {
		t.Fatalf("expected second matrix case to deny, got %q", got)
	}
	if got := report.Scenarios[0].ScenarioFile; got != matrixPath+"#cases[0]" {
		t.Fatalf("expected matrix case report location, got %q", got)
	}
	if report.Owner != "platform" || strings.Join(report.Labels, ",") != "authz,prod" || report.Scenarios[0].Owner != "platform" || report.Scenarios[1].Owner != "security" {
		t.Fatalf("expected matrix governance metadata to propagate into run report: %#v", report)
	}
	filtered, err := runIdentityScenarioMatrixWithOptions(spec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		CaseSelectors: []string{"writer-denied"},
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioMatrixWithOptions returned error: %v", err)
	}
	writerRun, writerRunFound := findIdentityScenarioRunReportForTest(filtered.Scenarios, "writer-denied")
	readerRun, readerRunFound := findIdentityScenarioRunReportForTest(filtered.Scenarios, "reader-allowed")
	if !filtered.Success || filtered.TotalScenarios != 2 || filtered.SelectedCount != 1 || filtered.SkippedCount != 1 || filtered.ScenarioCount != 1 || !writerRunFound || !writerRun.Selected || !readerRunFound || readerRun.SkipReason != "excluded_by_case_selector" {
		t.Fatalf("unexpected filtered matrix report: %#v", filtered)
	}
	indexFiltered, err := runIdentityScenarioMatrixWithOptions(spec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		CaseSelectors: []string{"#0"},
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioMatrixWithOptions index selector returned error: %v", err)
	}
	indexReaderRun, indexReaderRunFound := findIdentityScenarioRunReportForTest(indexFiltered.Scenarios, "reader-allowed")
	if indexFiltered.ScenarioCount != 1 || !indexReaderRunFound || !indexReaderRun.Selected {
		t.Fatalf("unexpected index-filtered matrix report: %#v", indexFiltered)
	}
	governed, err := runIdentityScenarioMatrixWithOptions(spec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			MinSelected:   1,
			RequireOwner:  true,
		},
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioMatrixWithOptions governance returned error: %v", err)
	}
	governedWriter, governedWriterFound := findIdentityScenarioRunReportForTest(governed.Scenarios, "writer-denied")
	governedReader, governedReaderFound := findIdentityScenarioRunReportForTest(governed.Scenarios, "reader-allowed")
	if !governed.Success || governed.SelectedCount != 1 || governed.SkippedCount != 1 || !governedWriterFound || !governedWriter.Selected || !governedReaderFound || governedReader.SkipReason != "excluded_by_include_label_filter" || strings.Join(governed.OwnerFilters, ",") != "security" {
		t.Fatalf("unexpected governed matrix report: %#v", governed)
	}
	zeroSkipped := 0
	blocked, err := runIdentityScenarioMatrixWithOptions(spec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			IncludeLabels: []string{"negative"},
			MaxSkipped:    &zeroSkipped,
		},
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioMatrixWithOptions skipped budget returned error: %v", err)
	}
	if blocked.Success || !blocked.SkippedBudgetFailed || !identityScenarioSuiteDiffPackHasAnyLabel(blocked.GateFailures, []string{"max_skipped"}) {
		t.Fatalf("expected governed matrix skipped budget to fail, got %#v", blocked)
	}
	if _, err := runIdentityScenarioMatrixWithOptions(spec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		CaseSelectors: []string{"missing-case"},
	}); err == nil || !strings.Contains(err.Error(), "did not match any case") {
		t.Fatalf("expected missing selector error, got %v", err)
	}
	duplicateSpec := spec
	duplicateSpec.Cases = append([]identityScenarioMatrixCaseSpec(nil), spec.Cases...)
	duplicateSpec.Cases[1].Name = duplicateSpec.Cases[0].Name
	if _, err := runIdentityScenarioMatrixWithOptions(duplicateSpec, matrixPath, time.Second, identityScenarioMatrixRunOptions{
		CaseSelectors: []string{"reader-allowed"},
	}); err == nil || !strings.Contains(err.Error(), "matched more than one case") {
		t.Fatalf("expected duplicate selector error, got %v", err)
	}
	selection, err := listIdentityScenarioMatrixSelection(matrixPath, []string{"writer-denied"})
	if err != nil {
		t.Fatalf("listIdentityScenarioMatrixSelection returned error: %v", err)
	}
	if selection.TotalCases != 2 || selection.SelectedCount != 1 || !selection.Cases[1].Selected || selection.Cases[0].Selected {
		t.Fatalf("unexpected matrix selection report: %#v", selection)
	}
	if selection.Cases[1].Selector != "cases[1]" || selection.Cases[1].Owner != "security" || strings.Join(selection.Cases[1].Labels, ",") != "authz,prod,negative" || selection.Cases[1].Subject != "bob" || strings.Join(selection.Cases[1].Scopes, ",") != "orders:write" {
		t.Fatalf("unexpected selected matrix case catalog: %#v", selection.Cases[1])
	}
	governedSelection, err := listIdentityScenarioMatrixSelectionWithOptions(matrixPath, identityScenarioMatrixSelectionOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			MinSelected:   1,
			RequireOwner:  true,
		},
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioMatrixSelectionWithOptions governed returned error: %v", err)
	}
	if !governedSelection.Valid || governedSelection.SelectedCount != 1 || governedSelection.SkippedCount != 1 || governedSelection.Cases[0].SkipReason != "excluded_by_include_label_filter" || strings.Join(governedSelection.OwnerFilters, ",") != "security" {
		t.Fatalf("unexpected governed matrix selection report: %#v", governedSelection)
	}
	plan, err := planIdentityScenarioMatrix(matrixPath, identityScenarioMatrixSelectionOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			RequireOwner:  true,
			MinSelected:   1,
		},
	}, identityScenarioMatrixPlanOptions{
		SelectedSuiteOutput:       filepath.Join(root, "planned", "selected-suite.yaml"),
		BaselinePath:              filepath.Join(root, "planned", "matrix.baseline.yaml"),
		SelectedSuiteBaselinePath: filepath.Join(root, "planned", "selected-suite.baseline.yaml"),
		ArtifactPrefix:            "orders-matrix",
	})
	if err != nil {
		t.Fatalf("planIdentityScenarioMatrix returned error: %v", err)
	}
	if plan.PlanStatus != "ready" || !plan.Valid || plan.SelectedCount != 1 || plan.SkippedCount != 1 || plan.SelectedSuiteOutput == "" || plan.BaselinePath == "" || plan.SelectedSuiteBaselinePath == "" || !plan.WithLiveMatrix || !plan.WithLiveSelectedSuite {
		t.Fatalf("unexpected matrix plan: %#v", plan)
	}
	if len(plan.BaselineRefreshCommands) != 3 {
		t.Fatalf("expected matrix plan to include refresh commands for matrix and selected-suite baselines, got %#v", plan.BaselineRefreshCommands)
	}
	planMarkdown, err := formatIdentityScenarioMatrixPlanReport(plan, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixPlanReport markdown returned error: %v", err)
	}
	for _, expected := range []string{"# Iket Identity Scenario Matrix Plan: orders-authz-matrix", "with_live_matrix", "with_live_selected_suite", "baseline_path", "selected_suite_baseline_path", "Baseline Refresh Commands", "Review live results before committing refreshed baselines", "iket gateway identity-scenario list-matrix", "iket gateway identity-scenario explain-matrix-gate-failures", "iket gateway identity-scenario write-matrix-suite", "iket gateway identity-scenario validate-suite", "--owner 'security' --include-label 'negative' --require-owner --min-selected 1 --format junit", "iket gateway identity-scenario matrix", "iket gateway identity-scenario suite", "selected-suite-live", "--baseline", "--write-baseline"} {
		if !strings.Contains(string(planMarkdown), expected) {
			t.Fatalf("expected matrix plan markdown to contain %q, got:\n%s", expected, string(planMarkdown))
		}
	}
	blockedPlan, err := planIdentityScenarioMatrix(matrixPath, identityScenarioMatrixSelectionOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			IncludeLabels: []string{"negative"},
			MaxSkipped:    &zeroSkipped,
		},
	}, identityScenarioMatrixPlanOptions{})
	if err != nil {
		t.Fatalf("planIdentityScenarioMatrix blocked returned error: %v", err)
	}
	if blockedPlan.PlanStatus != "blocked" || blockedPlan.Valid || !identityScenarioSuiteDiffPackHasAnyLabel(blockedPlan.GateFailures, []string{"max_skipped"}) {
		t.Fatalf("expected blocked matrix plan from skipped budget, got %#v", blockedPlan)
	}
	gateExplanation := explainIdentityScenarioMatrixGateFailuresFromSelection(blockedPlan.Selection)
	if len(gateExplanation.Failures) != 1 || gateExplanation.Failures[0].Gate != "max_skipped" || len(gateExplanation.Failures[0].AffectedScenarios) != 1 {
		t.Fatalf("unexpected matrix gate explanation: %#v", gateExplanation)
	}
	gateMarkdown, err := formatIdentityScenarioMatrixGateFailureExplainReport(gateExplanation, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixGateFailureExplainReport markdown returned error: %v", err)
	}
	if !strings.Contains(string(gateMarkdown), "Skipped matrix cases exceeded") || !strings.Contains(string(gateMarkdown), "reader-allowed") {
		t.Fatalf("expected matrix gate markdown to explain skipped budget, got:\n%s", string(gateMarkdown))
	}
	selectionMarkdown, err := formatIdentityScenarioMatrixSelectionReport(selection, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixSelectionReport markdown returned error: %v", err)
	}
	for _, expected := range []string{"# Iket Identity Scenario Matrix Selection: orders-authz-matrix", "- valid: `true`", "`cases[1]`", "`writer-denied`", "orders:write", "Skip Reason"} {
		if !strings.Contains(string(selectionMarkdown), expected) {
			t.Fatalf("expected matrix selection markdown to contain %q, got:\n%s", expected, string(selectionMarkdown))
		}
	}
	explanation, err := explainIdentityScenarioMatrixCase(matrixPath, "writer-denied")
	if err != nil {
		t.Fatalf("explainIdentityScenarioMatrixCase returned error: %v", err)
	}
	if explanation.CaseIndex != 1 || explanation.CaseSelector != "cases[1]" || explanation.CaseName != "writer-denied" {
		t.Fatalf("unexpected matrix case explanation identity: %#v", explanation)
	}
	if explanation.EffectiveCase.Owner != "security" || strings.Join(explanation.EffectiveCase.Labels, ",") != "authz,prod,negative" || explanation.EffectiveCase.Subject != "bob" || explanation.Scenario.SampleClaims["scope"] != "orders:write" || explanation.Scenario.AuthorizationPolicy != "orders_read" {
		t.Fatalf("unexpected matrix case explanation expansion: %#v", explanation)
	}
	explanationMarkdown, err := formatIdentityScenarioMatrixCaseExplainReport(explanation, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCaseExplainReport markdown returned error: %v", err)
	}
	for _, expected := range []string{"# Iket Identity Scenario Matrix Case Explanation: writer-denied", "`cases[1]`", "orders:write", "iket gateway identity-scenario matrix"} {
		if !strings.Contains(string(explanationMarkdown), expected) {
			t.Fatalf("expected matrix case explanation markdown to contain %q, got:\n%s", expected, string(explanationMarkdown))
		}
	}
	scenarioOutputDir := filepath.Join(root, "generated")
	scenarioOutput := filepath.Join(scenarioOutputDir, "writer-denied.yaml")
	if err := writeIdentityScenarioMatrixCaseScenario(scenarioOutput, matrixPath, explanation.Scenario, "yaml", false); err != nil {
		t.Fatalf("writeIdentityScenarioMatrixCaseScenario returned error: %v", err)
	}
	writtenScenario, err := loadIdentityScenarioSpec(scenarioOutput)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec for written matrix case returned error: %v", err)
	}
	if writtenScenario.Name != "writer-denied" || writtenScenario.Owner != "security" || strings.Join(writtenScenario.Labels, ",") != "authz,prod,negative" || writtenScenario.Config != configPath || writtenScenario.SampleClaims["scope"] != "orders:write" {
		t.Fatalf("unexpected written matrix case scenario: %#v", writtenScenario)
	}
	writtenData, err := os.ReadFile(scenarioOutput)
	if err != nil {
		t.Fatalf("failed to read written matrix case scenario: %v", err)
	}
	if !strings.Contains(string(writtenData), "config: ../config.yaml") {
		t.Fatalf("expected written matrix case scenario to use portable config path, got:\n%s", string(writtenData))
	}
	jsonScenario, err := formatIdentityScenarioMatrixCaseScenario(explanation.Scenario, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCaseScenario json returned error: %v", err)
	}
	if !strings.Contains(string(jsonScenario), `"name": "writer-denied"`) || !strings.Contains(string(jsonScenario), `"scope": "orders:write"`) {
		t.Fatalf("unexpected matrix case scenario json:\n%s", string(jsonScenario))
	}
	suiteOutput := filepath.Join(root, "exported", "orders-matrix-suite.yaml")
	suiteCaseDir := filepath.Join(root, "exported", "cases")
	if err := writeIdentityScenarioMatrixSuite(matrixPath, spec, identityScenarioMatrixSuiteWriteOptions{
		Output:      suiteOutput,
		ScenarioDir: suiteCaseDir,
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			RequireOwner:  true,
			MinSelected:   1,
		},
	}, false); err != nil {
		t.Fatalf("writeIdentityScenarioMatrixSuite returned error: %v", err)
	}
	writtenSuite, err := loadIdentityScenarioSuiteSpec(suiteOutput)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteSpec for written matrix suite returned error: %v", err)
	}
	if writtenSuite.Name != "orders-authz-matrix" || writtenSuite.Owner != "platform" || strings.Join(writtenSuite.Labels, ",") != "authz,prod" || len(writtenSuite.Scenarios) != 1 || writtenSuite.Scenarios[0].Name != "writer-denied" {
		t.Fatalf("unexpected written matrix suite: %#v", writtenSuite)
	}
	if writtenSuite.Scenarios[0].Owner != "security" || strings.Join(writtenSuite.Scenarios[0].Labels, ",") != "authz,prod,negative" {
		t.Fatalf("expected written matrix suite to preserve case governance metadata: %#v", writtenSuite.Scenarios[0])
	}
	if filepath.Base(writtenSuite.Scenarios[0].Path) != "02-writer-denied.yaml" {
		t.Fatalf("expected stable generated matrix case filename, got %q", writtenSuite.Scenarios[0].Path)
	}
	writtenSuiteScenario, err := loadIdentityScenarioSpec(writtenSuite.Scenarios[0].Path)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec for written suite scenario returned error: %v", err)
	}
	if writtenSuiteScenario.Owner != "security" || strings.Join(writtenSuiteScenario.Labels, ",") != "authz,prod,negative" || writtenSuiteScenario.Config != configPath || writtenSuiteScenario.SampleClaims["scope"] != "orders:write" {
		t.Fatalf("unexpected written suite scenario: %#v", writtenSuiteScenario)
	}
	suiteData, err := os.ReadFile(suiteOutput)
	if err != nil {
		t.Fatalf("failed to read written matrix suite: %v", err)
	}
	if !strings.Contains(string(suiteData), "cases/02-writer-denied.yaml") {
		t.Fatalf("expected written matrix suite to reference generated scenario relatively, got:\n%s", string(suiteData))
	}
	if err := writeIdentityScenarioMatrixSuite(matrixPath, spec, identityScenarioMatrixSuiteWriteOptions{
		Output:      suiteOutput,
		ScenarioDir: suiteCaseDir,
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			RequireOwner:  true,
			MinSelected:   1,
		},
	}, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected writeIdentityScenarioMatrixSuite overwrite error, got %v", err)
	}
	markdown, err := formatIdentityScenarioSuiteReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteReport markdown returned error: %v", err)
	}
	for _, expected := range []string{"# Iket Identity Scenario Suite: orders-authz-matrix", "reader-allowed", "writer-denied"} {
		if !strings.Contains(string(markdown), expected) {
			t.Fatalf("expected matrix markdown to contain %q, got:\n%s", expected, string(markdown))
		}
	}
}

func TestIdentityScenarioMatrixMergesDefaultClaimsAndExpectations(t *testing.T) {
	allowed := true
	scenario := identityScenarioScenarioFromMatrixCase(identityScenarioMatrixSpec{
		Config:              "config.yaml",
		Provider:            "main",
		ClaimMap:            "default",
		AuthorizationPolicy: "orders",
		Route: identityScenarioRouteInput{
			Path:   "/orders",
			Method: "GET",
		},
		Defaults: identityScenarioMatrixCaseSpec{
			ClientID: "iket-test",
			Owner:    "platform",
			Labels:   []string{"authz", "prod"},
			Tenant:   "acme",
			Groups:   []string{"orders"},
			Expect: identityScenarioExpectations{
				AuthorizationAllowed: &allowed,
			},
		},
	}, identityScenarioMatrixCaseSpec{
		Name:    "reader",
		Labels:  []string{"positive"},
		Subject: "alice",
		Scopes:  []string{"orders:read"},
		Claims: map[string]interface{}{
			"custom": "value",
		},
		Expect: identityScenarioExpectations{
			RouteAccessOutcome: "allowed",
		},
	}, 0)
	if scenario.Name != "reader" || scenario.SampleClaims["sub"] != "alice" || scenario.SampleClaims["tenant_id"] != "acme" {
		t.Fatalf("unexpected matrix scenario claims: %#v", scenario)
	}
	if scenario.Owner != "platform" || strings.Join(scenario.Labels, ",") != "authz,prod,positive" {
		t.Fatalf("expected matrix scenario governance metadata to merge, got %#v", scenario)
	}
	if scenario.SampleClaims["scope"] != "orders:read" || scenario.SampleClaims["custom"] != "value" {
		t.Fatalf("expected matrix scenario to include scopes and custom claims: %#v", scenario.SampleClaims)
	}
	if scenario.Expect.AuthorizationAllowed == nil || !*scenario.Expect.AuthorizationAllowed || scenario.Expect.RouteAccessOutcome != "allowed" {
		t.Fatalf("expected default and case expectations to merge, got %#v", scenario.Expect)
	}
}

func findIdentityScenarioRunReportForTest(reports []identityScenarioRunReport, name string) (identityScenarioRunReport, bool) {
	for _, report := range reports {
		if report.Name == name {
			return report, true
		}
	}
	return identityScenarioRunReport{}, false
}

func TestValidateIdentityScenarioMatrixFileAndFormats(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {Type: "api_key"},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject: "sub",
					Scopes:  []string{"scopes"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_key": {
					Type:     "api_key",
					Provider: "main",
					ClaimMap: "default",
					Header:   "X-API-Key",
				},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_read": {ScopesAny: []string{"orders:read"}},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                "/orders",
								Method:              "GET",
								AuthStrategy:        "main_key",
								AuthorizationPolicy: "orders_read",
								Backends:            []iketconfig.Backend{{URLPattern: "/"}},
							},
						},
					},
				},
			},
		},
	}
	configData, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configData, 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}
	matrixPath := filepath.Join(root, "matrix.yaml")
	matrixYAML := `name: orders-authz-matrix
config: ./config.yaml
provider: main
claimMap: default
authorizationPolicy: orders_read
route:
  path: /orders
  method: GET
defaults:
  owner: platform
  labels: [authz]
cases:
  - name: reader-allowed
    labels: [positive]
    subject: alice
    scopes: [orders:read]
    expect:
      routeAccessOutcome: allowed
  - name: writer-denied
    owner: security
    labels: [negative]
    subject: bob
    scopes: [orders:write]
    expect:
      routeAccessOutcome: denied
`
	if err := os.WriteFile(matrixPath, []byte(matrixYAML), 0644); err != nil {
		t.Fatalf("failed to write matrix: %v", err)
	}

	report := validateIdentityScenarioMatrixFile(matrixPath)
	if !report.Valid || report.Kind != "matrix" || report.ScenarioCount != 2 || report.SelectedCount != 2 || report.Errors != 0 {
		t.Fatalf("unexpected matrix validation report: %#v", report)
	}
	if got := report.Scenarios[0].ScenarioFile; got != matrixPath+"#cases[0]" {
		t.Fatalf("expected matrix case location, got %q", got)
	}
	markdown, err := formatIdentityScenarioSuiteValidationReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "# Iket Identity Scenario Matrix Validation: orders-authz-matrix") {
		t.Fatalf("expected matrix markdown title, got:\n%s", string(markdown))
	}
	junit, err := formatIdentityScenarioSuiteValidationReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport junit returned error: %v", err)
	}
	if !strings.Contains(string(junit), `classname="identity-scenario.validate-matrix.scenario"`) {
		t.Fatalf("expected matrix JUnit classname, got:\n%s", string(junit))
	}
	governed := validateIdentityScenarioMatrixFileWithOptions(matrixPath, identityScenarioMatrixSelectionOptions{
		Governance: identityScenarioSuiteValidationGovernanceOptions{
			Owners:        []string{"security"},
			IncludeLabels: []string{"negative"},
			MinSelected:   1,
			RequireOwner:  true,
		},
	})
	if !governed.Valid || governed.SelectedCount != 1 || governed.SkippedCount != 1 || governed.ScenarioCount != 1 || strings.Join(governed.OwnerFilters, ",") != "security" {
		t.Fatalf("unexpected governed matrix validation report: %#v", governed)
	}
}

func TestValidateIdentityScenarioMatrixFileReportsMatrixShapeErrors(t *testing.T) {
	root := t.TempDir()
	matrixPath := filepath.Join(root, "matrix.yaml")
	matrixYAML := `defaults:
  name: ignored-default
route:
  method: GET
cases: []
`
	if err := os.WriteFile(matrixPath, []byte(matrixYAML), 0644); err != nil {
		t.Fatalf("failed to write matrix: %v", err)
	}
	report := validateIdentityScenarioMatrixFile(matrixPath)
	if report.Valid || report.Errors == 0 {
		t.Fatalf("expected invalid matrix report, got %#v", report)
	}
	if report.Warnings == 0 {
		t.Fatalf("expected defaults.name warning, got %#v", report)
	}
	text := renderIdentityScenarioSuiteValidationText(report)
	for _, expected := range []string{"Identity scenario matrix validation", "ERROR route.path", "ERROR cases", "WARN  defaults.name"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected matrix validation text to contain %q, got:\n%s", expected, text)
		}
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsAdoptionFilters(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:     "./scenarios/orders-suite.yaml",
		Preset:        "adoption",
		Owners:        []string{"orders"},
		IncludeLabels: []string{"prod"},
		ExcludeLabels: []string{"legacy"},
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate adoption returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"name: Iket Identity Scenario Suite",
		"Identity scenario suite (adoption)",
		"  workflow_dispatch:\n  pull_request:\n  push:\n    branches:\n      - main",
		"permissions:\n  contents: read",
		"    runs-on: ubuntu-latest",
		"iket gateway identity-scenario explain-ci-preset adoption",
		"iket gateway identity-scenario plan-suite './scenarios/orders-suite.yaml'",
		"iket-identity-suite-plan.md",
		"--output 'iket-identity-suite-plan.md' || status=$?",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Suite run plan' >> \"$GITHUB_STEP_SUMMARY\"",
		"cat 'iket-identity-suite-plan.md' >> \"$GITHUB_STEP_SUMMARY\"",
		"--selected-suite-output 'iket-identity-suite.selected.yaml'",
		"--artifact-prefix 'iket-identity-suite'",
		"iket gateway identity-scenario list-suite './scenarios/orders-suite.yaml'",
		"--adoption-ci",
		"--owner 'orders'",
		"--include-label 'prod'",
		"--exclude-label 'legacy'",
		"iket gateway identity-scenario explain-gate-failures './scenarios/orders-suite.yaml'",
		"iket-identity-suite-gate-failures.md",
		"if [ -n \"${GITHUB_STEP_SUMMARY:-}\" ] && [ -f 'iket-identity-suite-gate-failures.md' ]; then",
		"exit \"$status\"",
		"iket gateway identity-scenario write-selected-suite './scenarios/orders-suite.yaml'",
		"iket gateway identity-scenario validate-suite 'iket-identity-suite.selected.yaml'",
		"iket-identity-suite-validation.junit.xml",
		"Explain CI failure artifacts",
		"iket gateway identity-scenario explain-ci-failure",
		"iket gateway identity-scenario explain-ci-failure \\\n            'iket-identity-suite-plan.md' \\\n            'iket-identity-suite-selection.md' \\\n            'iket-identity-suite-gate-failures.md'",
		"--ignore-missing",
		"--output 'iket-identity-suite-failure-explanation.md'",
		"cat 'iket-identity-suite-failure-explanation.md' >> \"$GITHUB_STEP_SUMMARY\"",
		"uses: actions/upload-artifact@v4",
		"name: iket-identity-scenario-suite",
		"iket-identity-suite-failure-explanation.md",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected adoption workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "Run live selected suite") {
		t.Fatalf("adoption workflow should not include live suite steps by default, got:\n%s", output)
	}
	if strings.Contains(output, "concurrency:") {
		t.Fatalf("adoption workflow should not include concurrency by default, got:\n%s", output)
	}
	if strings.Contains(output, "    env:\n") {
		t.Fatalf("adoption workflow should not include job env by default, got:\n%s", output)
	}
	for _, unexpected := range []string{"timeout-minutes:", "environment:", "retention-days:", "if-no-files-found:"} {
		if strings.Contains(output, unexpected) {
			t.Fatalf("adoption workflow should not include %s by default, got:\n%s", unexpected, output)
		}
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsFailureSummaryOnly(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:          "./scenarios/orders-suite.yaml",
		FailureSummaryOnly: true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate summary-only returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"iket gateway identity-scenario explain-ci-failure",
		"--summary-only \\\n            --ignore-missing",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected summary-only workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsFailureAnnotations(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:              "./scenarios/orders-suite.yaml",
		FailureAnnotations:     true,
		FailureSummaryOnly:     true,
		FailureAnnotationLimit: 2,
		ArtifactPrefix:         "orders-identity",
		WithLiveSuite:          true,
		SelectedSuiteOutput:    "orders.selected.yaml",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate annotations returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"Annotate CI failure artifacts",
		"orders-identity-plan.md",
		"orders-identity-live.junit.xml",
		"--summary-only \\\n            --annotation-limit 2 \\\n            --ignore-missing \\\n            --format github-annotations || status=$?",
		"Explain CI failure artifacts",
		"--output 'orders-identity-failure-explanation.md'",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected annotation workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsFailureSARIF(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:          "./scenarios/orders-suite.yaml",
		FailureSARIF:       true,
		FailureSummaryOnly: true,
		ArtifactPrefix:     "orders-identity",
		WithLiveSuite:      true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate sarif returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"Generate CI failure SARIF",
		"orders-identity-live.junit.xml",
		"--summary-only \\\n            --sarif-run-id 'orders-identity' \\\n            --ignore-missing \\\n            --format sarif \\\n            --output 'orders-identity-failure-explanation.sarif' || status=$?",
		"orders-identity-failure-explanation.sarif",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected SARIF workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "github/codeql-action/upload-sarif") {
		t.Fatalf("failure-sarif should not upload SARIF unless failure-sarif-upload is enabled, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsFailureSARIFUpload(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:            "./scenarios/orders-suite.yaml",
		FailureSARIFCategory: "orders-suite",
		FailureSARIFUploadIf: "github.event_name != 'pull_request'",
		ArtifactPrefix:       "orders-identity",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate sarif upload returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"permissions:\n  contents: read\n  security-events: write",
		"Generate CI failure SARIF",
		"--sarif-run-id 'orders-suite' \\",
		"--format sarif \\\n            --output 'orders-identity-failure-explanation.sarif' || status=$?",
		"Upload CI failure SARIF",
		"if: always() && (hashFiles('orders-identity-failure-explanation.sarif') != '') && (github.event_name != 'pull_request')",
		"github/codeql-action/upload-sarif@v3",
		"sarif_file: orders-identity-failure-explanation.sarif",
		"category: orders-suite",
		"orders-identity-failure-explanation.sarif",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected SARIF upload workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsStrictLiveSuite(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SuitePath:               "suites/prod-identity.yaml",
		Preset:                  "strict",
		WorkflowName:            "Iket Prod Identity Gates",
		RunName:                 "Prod identity @ ${{ github.ref_name }} by ${{ github.actor }}",
		JobName:                 "Prod identity federation gate",
		ArtifactName:            "prod-identity-reports",
		SelectedSuiteOutput:     "artifacts/prod-identity.selected.yaml",
		ArtifactPrefix:          "prod-identity",
		Runner:                  "self-hosted-linux",
		Environment:             "prod-identity",
		TimeoutMinutes:          30,
		ArtifactRetentionDays:   14,
		ArtifactIfNoFilesFound:  "error",
		Env:                     []string{"IKET_IDENTITY_PROVIDER=prod", "IKET_SCENARIO_MODE=live"},
		SecretEnv:               []string{"IKET_LDAP_TEST_PASSWORD=IKET_LDAP_TEST_PASSWORD"},
		Permissions:             []string{"id-token=write", "actions=read", "contents=none"},
		BaselinePath:            "baselines/prod-identity.yaml",
		InstallCommand:          "curl -fsSL https://example.invalid/install-iket.sh | sh",
		WithLiveSuite:           true,
		LiveSuiteIf:             "github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'",
		DisableWorkflowDispatch: true,
		ConcurrencyGroup:        "prod-identity-${{ github.ref }}",
		Branches:                []string{"main", "release/*"},
		TriggerPaths:            []string{"suites/prod-identity.yaml", "scenarios/prod/**", "config/**"},
		Schedules:               []string{"17 3 * * 1"},
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate strict returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"name: Iket Prod Identity Gates",
		"run-name: Prod identity @ ${{ github.ref_name }} by ${{ github.actor }}",
		"name: Prod identity federation gate",
		"name: prod-identity-reports",
		"runs-on: self-hosted-linux",
		"timeout-minutes: 30",
		"environment: prod-identity",
		"    env:\n      IKET_IDENTITY_PROVIDER: prod\n      IKET_SCENARIO_MODE: live\n      IKET_LDAP_TEST_PASSWORD: ${{ secrets.IKET_LDAP_TEST_PASSWORD }}",
		"permissions:\n  contents: none\n  id-token: write\n  actions: read",
		"  pull_request:\n    paths:\n      - suites/prod-identity.yaml\n      - scenarios/prod/**\n      - config/**\n  push:\n    branches:\n      - main\n      - release/*\n    paths:\n      - suites/prod-identity.yaml\n      - scenarios/prod/**\n      - config/**\n  schedule:\n    - cron: '17 3 * * 1'",
		"concurrency:\n  group: prod-identity-${{ github.ref }}\n  cancel-in-progress: true",
		"          curl -fsSL https://example.invalid/install-iket.sh | sh\n",
		"iket command was not found after --install-command.",
		"iket gateway identity-scenario explain-ci-preset strict",
		"iket gateway identity-scenario plan-suite 'suites/prod-identity.yaml'",
		"--selected-suite-output 'artifacts/prod-identity.selected.yaml'",
		"--artifact-prefix 'prod-identity' \\\n            --baseline 'baselines/prod-identity.yaml' \\\n            --with-live-suite",
		"--with-live-suite",
		"iket gateway identity-scenario explain-gate-failures 'suites/prod-identity.yaml'",
		"--strict-ci",
		"--output 'artifacts/prod-identity.selected.yaml'",
		"Run live selected suite (JUnit)",
		"      - name: Run live selected suite (JUnit)\n        if: github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'",
		"--baseline 'baselines/prod-identity.yaml'",
		"prod-identity-live.junit.xml",
		"prod-identity-live.md",
		"      - name: Run live selected suite (Markdown)\n        if: always() && (github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Live suite run' >> \"$GITHUB_STEP_SUMMARY\"",
		"cat 'prod-identity-live.md' >> \"$GITHUB_STEP_SUMMARY\"",
		"Explain CI failure artifacts",
		"iket gateway identity-scenario explain-ci-failure \\\n            'prod-identity-plan.md' \\\n            'prod-identity-selection.md' \\\n            'prod-identity-gate-failures.md'",
		"'prod-identity-live.junit.xml'",
		"'prod-identity-live.md'",
		"--output 'prod-identity-failure-explanation.md'",
		"retention-days: 14",
		"if-no-files-found: error",
		"      - name: Upload live reports\n        if: always() && (github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')",
		"name: prod-identity-reports-live",
		"path: |\n            prod-identity-live.junit.xml\n            prod-identity-live.md",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected strict workflow to contain %q, got:\n%s", expected, output)
		}
	}
	uploadReportsIndex := strings.Index(output, "      - name: Upload reports\n")
	uploadLiveReportsIndex := strings.Index(output, "      - name: Upload live reports\n")
	if uploadReportsIndex < 0 || uploadLiveReportsIndex < 0 || uploadLiveReportsIndex < uploadReportsIndex {
		t.Fatalf("expected gated live reports to use a separate upload step after dry reports, got:\n%s", output)
	}
	dryUploadBlock := output[uploadReportsIndex:uploadLiveReportsIndex]
	for _, unexpected := range []string{"prod-identity-live.junit.xml", "prod-identity-live.md"} {
		if strings.Contains(dryUploadBlock, unexpected) {
			t.Fatalf("dry upload step should not include gated live artifact %q, got:\n%s", unexpected, output)
		}
	}
	if strings.Contains(output, "--adoption-ci") {
		t.Fatalf("strict workflow should not include adoption preset flag, got:\n%s", output)
	}
	if strings.Contains(output, "workflow_dispatch:") {
		t.Fatalf("strict workflow disabled manual dispatch, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateBaselineImpliesLiveSuite(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		BaselinePath: "baselines/identity-suite.yaml",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate baseline returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"iket gateway identity-scenario plan-suite './scenarios/identity-suite.yaml'",
		"--artifact-prefix 'iket-identity-suite' \\\n            --baseline 'baselines/identity-suite.yaml' \\\n            --with-live-suite",
		"--with-live-suite",
		"Run live selected suite (JUnit)",
		"Run live selected suite (Markdown)",
		"--baseline 'baselines/identity-suite.yaml'",
		"iket-identity-suite-live.junit.xml",
		"iket-identity-suite-live.md",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected baseline workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "Upload live reports") {
		t.Fatalf("unconditional baseline workflow should keep live artifacts in the main upload step, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateLiveSuiteConditionImpliesLiveSuite(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		LiveSuiteIf: "github.event_name == 'workflow_dispatch'",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate live-suite-if returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"--with-live-suite",
		"Run live selected suite (JUnit)",
		"if: github.event_name == 'workflow_dispatch'",
		"Run live selected suite (Markdown)",
		"if: always() && (github.event_name == 'workflow_dispatch')",
		"iket-identity-suite-live.junit.xml",
		"iket-identity-suite-live.md",
		"      - name: Upload live reports\n        if: always() && (github.event_name == 'workflow_dispatch')",
		"name: iket-identity-scenario-suite-live",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected live-suite-if workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsAdoptionFilters(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:        "./scenarios/orders-authz-matrix.yaml",
		Preset:            "adoption",
		CaseSelectors:     []string{"reader-allowed"},
		Owners:            []string{"security"},
		IncludeLabels:     []string{"prod"},
		ExcludeLabels:     []string{"legacy"},
		TriggerPaths:      []string{"scenarios/**", "config/**"},
		EnableConcurrency: true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate adoption returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"name: Iket Identity Scenario Matrix",
		"Identity scenario matrix (adoption)",
		"identity-scenario-matrix:",
		"iket gateway identity-scenario explain-ci-preset adoption",
		"iket gateway identity-scenario plan-matrix './scenarios/orders-authz-matrix.yaml'",
		"--adoption-ci",
		"--case 'reader-allowed'",
		"--owner 'security'",
		"--include-label 'prod'",
		"--exclude-label 'legacy'",
		"--selected-suite-output 'iket-identity-matrix.selected-suite.yaml'",
		"--scenario-dir 'iket-identity-matrix-cases'",
		"--artifact-prefix 'iket-identity-matrix'",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Matrix run plan' >> \"$GITHUB_STEP_SUMMARY\"",
		"iket gateway identity-scenario list-matrix './scenarios/orders-authz-matrix.yaml'",
		"iket gateway identity-scenario explain-matrix-gate-failures './scenarios/orders-authz-matrix.yaml'",
		"iket-identity-matrix-gate-failures.md",
		"iket gateway identity-scenario write-matrix-suite './scenarios/orders-authz-matrix.yaml'",
		"iket gateway identity-scenario validate-matrix './scenarios/orders-authz-matrix.yaml'",
		"iket-identity-matrix-validation.junit.xml",
		"Validate selected matrix suite (JUnit)",
		"iket gateway identity-scenario validate-suite 'iket-identity-matrix.selected-suite.yaml'",
		"iket-identity-matrix-selected-suite-validation.junit.xml",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Selected matrix suite validation' >> \"$GITHUB_STEP_SUMMARY\"",
		"Explain CI failure artifacts",
		"iket gateway identity-scenario explain-ci-failure",
		"iket gateway identity-scenario explain-ci-failure \\\n            'iket-identity-matrix-plan.md' \\\n            'iket-identity-matrix-selection.md' \\\n            'iket-identity-matrix-gate-failures.md'",
		"--output 'iket-identity-matrix-failure-explanation.md'",
		"uses: actions/upload-artifact@v4",
		"name: iket-identity-scenario-matrix",
		"iket-identity-matrix.selected-suite.yaml",
		"iket-identity-matrix-cases",
		"iket-identity-matrix-selected-suite-validation.md",
		"concurrency:\n  group: iket-identity-matrix-${{ github.workflow }}-${{ github.ref }}\n  cancel-in-progress: true",
		"  pull_request:\n    paths:\n      - scenarios/**\n      - config/**",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix adoption workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "Run live matrix") {
		t.Fatalf("matrix adoption workflow should not include live matrix steps by default, got:\n%s", output)
	}
	if strings.Contains(output, "Run live selected matrix suite") {
		t.Fatalf("matrix adoption workflow should not include live selected suite steps by default, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsFailureSummaryOnly(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:         "./scenarios/orders-authz-matrix.yaml",
		FailureSummaryOnly: true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate summary-only returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"iket gateway identity-scenario explain-ci-failure",
		"--summary-only \\\n            --ignore-missing",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix summary-only workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsFailureAnnotations(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:             "./scenarios/orders-authz-matrix.yaml",
		FailureAnnotationLimit: 3,
		ArtifactPrefix:         "orders-matrix",
		WithLiveMatrix:         true,
		WithLiveSelectedSuite:  true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate annotations returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"Annotate CI failure artifacts",
		"orders-matrix-plan.md",
		"orders-matrix-selected-suite-validation.junit.xml",
		"orders-matrix-live.junit.xml",
		"orders-matrix-selected-suite-live.junit.xml",
		"--annotation-limit 3 \\\n            --ignore-missing \\\n            --format github-annotations || status=$?",
		"Explain CI failure artifacts",
		"--output 'orders-matrix-failure-explanation.md'",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix annotation workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsFailureSARIF(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:                "./scenarios/orders-authz-matrix.yaml",
		FailureSARIF:              true,
		FailureSummaryOnly:        true,
		ArtifactPrefix:            "orders-matrix",
		WithLiveMatrix:            true,
		WithLiveSelectedSuite:     true,
		SelectedSuiteOutput:       "orders-matrix.selected.yaml",
		SelectedSuiteBaselinePath: "baselines/orders-selected-suite.yaml",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate sarif returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"Generate CI failure SARIF",
		"orders-matrix-selected-suite-validation.junit.xml",
		"orders-matrix-live.junit.xml",
		"orders-matrix-selected-suite-live.junit.xml",
		"--summary-only \\\n            --sarif-run-id 'orders-matrix' \\\n            --ignore-missing \\\n            --format sarif \\\n            --output 'orders-matrix-failure-explanation.sarif' || status=$?",
		"orders-matrix-failure-explanation.sarif",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix SARIF workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "github/codeql-action/upload-sarif") {
		t.Fatalf("matrix failure-sarif should not upload SARIF unless failure-sarif-upload is enabled, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsFailureSARIFUpload(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:                "./scenarios/orders-authz-matrix.yaml",
		FailureSARIFUpload:        true,
		ArtifactPrefix:            "orders-matrix",
		WithLiveMatrix:            true,
		WithLiveSelectedSuite:     true,
		SelectedSuiteOutput:       "orders-matrix.selected.yaml",
		SelectedSuiteBaselinePath: "baselines/orders-selected-suite.yaml",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate sarif upload returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"permissions:\n  contents: read\n  security-events: write",
		"Generate CI failure SARIF",
		"orders-matrix-selected-suite-live.junit.xml",
		"--sarif-run-id 'orders-matrix' \\",
		"--format sarif \\\n            --output 'orders-matrix-failure-explanation.sarif' || status=$?",
		"Upload CI failure SARIF",
		"if: always() && (hashFiles('orders-matrix-failure-explanation.sarif') != '')",
		"github/codeql-action/upload-sarif@v3",
		"sarif_file: orders-matrix-failure-explanation.sarif",
		"category: orders-matrix",
		"orders-matrix-failure-explanation.sarif",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix SARIF upload workflow to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestIdentityScenarioCIWorkflowActionsStringEscapesSingleQuotes(t *testing.T) {
	if got, want := identityScenarioCIWorkflowActionsString("reports/team's-failure.sarif"), "'reports/team''s-failure.sarif'"; got != want {
		t.Fatalf("identityScenarioCIWorkflowActionsString() = %q, want %q", got, want)
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSupportsStrictLiveMatrix(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		MatrixPath:                "scenarios/prod/orders-authz-matrix.yaml",
		Preset:                    "strict",
		WorkflowName:              "Iket Prod Matrix Gates",
		RunName:                   "Prod matrix @ ${{ github.ref_name }}",
		JobName:                   "Prod matrix authorization gate",
		ArtifactName:              "prod-matrix-reports",
		SelectedSuiteOutput:       "artifacts/prod-matrix.selected-suite.yaml",
		ScenarioDir:               "artifacts/prod-matrix-cases",
		ArtifactPrefix:            "prod-matrix",
		Runner:                    "self-hosted-linux",
		Environment:               "prod-identity",
		TimeoutMinutes:            20,
		ArtifactRetentionDays:     7,
		ArtifactIfNoFilesFound:    "error",
		Env:                       []string{"IKET_IDENTITY_PROVIDER=prod"},
		SecretEnv:                 []string{"IKET_LDAP_TEST_PASSWORD=IKET_LDAP_TEST_PASSWORD"},
		Permissions:               []string{"id-token=write"},
		BaselinePath:              "baselines/prod-matrix.json",
		SelectedSuiteBaselinePath: "baselines/prod-matrix.selected-suite.yaml",
		InstallCommand:            "curl -fsSL https://example.invalid/install-iket.sh | sh",
		WithLiveMatrix:            true,
		WithLiveSelectedSuite:     true,
		LiveMatrixIf:              "github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'",
		DisableWorkflowDispatch:   true,
		ConcurrencyGroup:          "prod-matrix-${{ github.ref }}",
		Branches:                  []string{"main", "release/*"},
		Schedules:                 []string{"31 2 * * 1"},
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate strict returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"name: Iket Prod Matrix Gates",
		"run-name: Prod matrix @ ${{ github.ref_name }}",
		"name: Prod matrix authorization gate",
		"runs-on: self-hosted-linux",
		"timeout-minutes: 20",
		"environment: prod-identity",
		"permissions:\n  contents: read\n  id-token: write",
		"    env:\n      IKET_IDENTITY_PROVIDER: prod\n      IKET_LDAP_TEST_PASSWORD: ${{ secrets.IKET_LDAP_TEST_PASSWORD }}",
		"concurrency:\n  group: prod-matrix-${{ github.ref }}\n  cancel-in-progress: true",
		"iket gateway identity-scenario plan-matrix 'scenarios/prod/orders-authz-matrix.yaml'",
		"--strict-ci",
		"--with-live-matrix",
		"--with-live-selected-suite",
		"--artifact-prefix 'prod-matrix' \\\n            --baseline 'baselines/prod-matrix.json' \\\n            --with-live-matrix",
		"--selected-suite-baseline 'baselines/prod-matrix.selected-suite.yaml'",
		"--selected-suite-output 'artifacts/prod-matrix.selected-suite.yaml'",
		"--scenario-dir 'artifacts/prod-matrix-cases'",
		"iket gateway identity-scenario write-matrix-suite 'scenarios/prod/orders-authz-matrix.yaml'",
		"iket gateway identity-scenario validate-matrix 'scenarios/prod/orders-authz-matrix.yaml'",
		"Validate selected matrix suite (Markdown)",
		"iket gateway identity-scenario validate-suite 'artifacts/prod-matrix.selected-suite.yaml'",
		"prod-matrix-selected-suite-validation.junit.xml",
		"prod-matrix-selected-suite-validation.md",
		"Run live matrix (JUnit)",
		"      - name: Run live matrix (JUnit)\n        if: github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'",
		"iket gateway identity-scenario matrix 'scenarios/prod/orders-authz-matrix.yaml'",
		"--baseline 'baselines/prod-matrix.json'",
		"prod-matrix-live.junit.xml",
		"prod-matrix-live.md",
		"      - name: Run live matrix (Markdown)\n        if: always() && (github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Live matrix run' >> \"$GITHUB_STEP_SUMMARY\"",
		"Run live selected matrix suite (JUnit)",
		"      - name: Run live selected matrix suite (JUnit)\n        if: github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'",
		"iket gateway identity-scenario suite 'artifacts/prod-matrix.selected-suite.yaml'",
		"--baseline 'baselines/prod-matrix.selected-suite.yaml'",
		"prod-matrix-selected-suite-live.junit.xml",
		"prod-matrix-selected-suite-live.md",
		"      - name: Run live selected matrix suite (Markdown)\n        if: always() && (github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')",
		"printf '\\n\\n---\\n\\n## %s\\n\\n' 'Live selected matrix suite run' >> \"$GITHUB_STEP_SUMMARY\"",
		"iket gateway identity-scenario explain-ci-failure \\\n            'prod-matrix-plan.md' \\\n            'prod-matrix-selection.md' \\\n            'prod-matrix-gate-failures.md'",
		"      - name: Upload live reports\n        if: always() && (github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')",
		"name: prod-matrix-reports-live",
		"retention-days: 7",
		"if-no-files-found: error",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected matrix strict workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "workflow_dispatch:") {
		t.Fatalf("strict matrix workflow disabled manual dispatch, got:\n%s", output)
	}
	uploadReportsIndex := strings.Index(output, "      - name: Upload reports\n")
	uploadLiveReportsIndex := strings.Index(output, "      - name: Upload live reports\n")
	if uploadReportsIndex < 0 || uploadLiveReportsIndex < 0 || uploadLiveReportsIndex < uploadReportsIndex {
		t.Fatalf("expected gated live matrix reports to use a separate upload step after dry reports, got:\n%s", output)
	}
	dryUploadBlock := output[uploadReportsIndex:uploadLiveReportsIndex]
	for _, unexpected := range []string{"prod-matrix-live.junit.xml", "prod-matrix-live.md", "prod-matrix-selected-suite-live.junit.xml", "prod-matrix-selected-suite-live.md"} {
		if strings.Contains(dryUploadBlock, unexpected) {
			t.Fatalf("dry upload step should not include gated live artifact %q, got:\n%s", unexpected, output)
		}
	}
	liveUploadBlock := output[uploadLiveReportsIndex:]
	for _, expected := range []string{"prod-matrix-live.junit.xml", "prod-matrix-live.md", "prod-matrix-selected-suite-live.junit.xml", "prod-matrix-selected-suite-live.md"} {
		if !strings.Contains(liveUploadBlock, expected) {
			t.Fatalf("live upload step should include gated live artifact %q, got:\n%s", expected, output)
		}
	}
}

func TestFormatIdentityScenarioMatrixCIWorkflowTemplateSelectedSuiteBaselineImpliesLiveSelectedSuite(t *testing.T) {
	workflow, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		SelectedSuiteBaselinePath: "baselines/selected-suite.yaml",
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioMatrixCIWorkflowTemplate selected suite baseline returned error: %v", err)
	}
	output := string(workflow)
	for _, expected := range []string{
		"--with-live-selected-suite",
		"--selected-suite-baseline 'baselines/selected-suite.yaml'",
		"Run live selected matrix suite (JUnit)",
		"Run live selected matrix suite (Markdown)",
		"iket gateway identity-scenario suite 'iket-identity-matrix.selected-suite.yaml'",
		"--baseline 'baselines/selected-suite.yaml'",
		"iket-identity-matrix-selected-suite-live.junit.xml",
		"iket-identity-matrix-selected-suite-live.md",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected selected-suite baseline workflow to contain %q, got:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "Run live matrix") {
		t.Fatalf("selected-suite baseline should not imply live matrix steps, got:\n%s", output)
	}
	if strings.Contains(output, "Upload live reports") {
		t.Fatalf("ungated selected-suite baseline workflow should keep live artifacts in the main upload step, got:\n%s", output)
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateSupportsDefaultConcurrency(t *testing.T) {
	workflow, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		EnableConcurrency: true,
	})
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIWorkflowTemplate concurrency returned error: %v", err)
	}
	output := string(workflow)
	expected := "concurrency:\n  group: iket-identity-scenario-${{ github.workflow }}-${{ github.ref }}\n  cancel-in-progress: true"
	if !strings.Contains(output, expected) {
		t.Fatalf("expected workflow to contain default concurrency block %q, got:\n%s", expected, output)
	}
}

func TestFormatIdentityScenarioCIWorkflowTemplateRejectsInvalidOperationalControls(t *testing.T) {
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{TimeoutMinutes: -1}); err == nil || !strings.Contains(err.Error(), "--timeout-minutes") {
		t.Fatalf("expected timeout validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{ArtifactRetentionDays: -1}); err == nil || !strings.Contains(err.Error(), "--artifact-retention-days") {
		t.Fatalf("expected artifact retention validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{ArtifactIfNoFilesFound: "explode"}); err == nil || !strings.Contains(err.Error(), "--artifact-if-no-files-found") {
		t.Fatalf("expected artifact missing-file behavior validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{Permissions: []string{"id-token=admin"}}); err == nil || !strings.Contains(err.Error(), "--permission level") {
		t.Fatalf("expected permission level validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{Permissions: []string{"id_token=write"}}); err == nil || !strings.Contains(err.Error(), "--permission scope") {
		t.Fatalf("expected permission scope validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{Permissions: []string{"id-token=write", "id-token=read"}}); err == nil || !strings.Contains(err.Error(), "duplicate workflow permission scope") {
		t.Fatalf("expected duplicate permission validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{Env: []string{"BROKEN"}}); err == nil || !strings.Contains(err.Error(), "--env") {
		t.Fatalf("expected env validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{SecretEnv: []string{"IKET_LDAP_PASSWORD=GITHUB_TOKEN"}}); err == nil || !strings.Contains(err.Error(), "--secret-env") {
		t.Fatalf("expected secret env validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{
		Env:       []string{"IKET_MODE=prod"},
		SecretEnv: []string{"IKET_MODE=IKET_MODE_SECRET"},
	}); err == nil || !strings.Contains(err.Error(), "duplicate workflow env key") {
		t.Fatalf("expected duplicate env validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{LiveSuiteIf: "${{ github.event_name == 'schedule' }}"}); err == nil || !strings.Contains(err.Error(), "--live-suite-if") {
		t.Fatalf("expected live suite condition validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{LiveMatrixIf: "${{ github.event_name == 'schedule' }}"}); err == nil || !strings.Contains(err.Error(), "--live-matrix-if") {
		t.Fatalf("expected live matrix condition validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{FailureSARIFUploadIf: "${{ github.event_name == 'schedule' }}"}); err == nil || !strings.Contains(err.Error(), "--failure-sarif-upload-if") {
		t.Fatalf("expected failure SARIF upload condition validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioCIWorkflowOptions{FailureSARIFUploadIf: "${{ github.event_name == 'schedule' }}"}); err == nil || !strings.Contains(err.Error(), "--failure-sarif-upload-if") {
		t.Fatalf("expected matrix failure SARIF upload condition validation error, got %v", err)
	}
	if _, err := formatIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions{FailureSARIFCategory: "orders\nsuite"}); err == nil || !strings.Contains(err.Error(), "--failure-sarif-category") {
		t.Fatalf("expected failure SARIF category validation error, got %v", err)
	}
}

func TestWriteIdentityScenarioCIWorkflowTemplateRefusesOverwriteWithoutForce(t *testing.T) {
	root := t.TempDir()
	outputPath := filepath.Join(root, ".github", "workflows", "identity.yml")
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		t.Fatalf("MkdirAll workflow dir returned error: %v", err)
	}
	if err := os.WriteFile(outputPath, []byte("old"), 0644); err != nil {
		t.Fatalf("WriteFile existing workflow returned error: %v", err)
	}
	options := identityScenarioCIWorkflowOptions{Output: outputPath}
	if err := writeIdentityScenarioCIWorkflowTemplate(outputPath, options, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected workflow overwrite guard error, got %v", err)
	}
	if data, err := os.ReadFile(outputPath); err != nil || string(data) != "old" {
		t.Fatalf("expected existing workflow to remain unchanged, data=%q err=%v", string(data), err)
	}
	if err := writeIdentityScenarioCIWorkflowTemplate(outputPath, options, true); err != nil {
		t.Fatalf("writeIdentityScenarioCIWorkflowTemplate with force returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("ReadFile forced workflow returned error: %v", err)
	}
	if !strings.Contains(string(data), "name: Iket Identity Scenario Suite") {
		t.Fatalf("expected forced workflow write to replace file, got:\n%s", string(data))
	}
}

func TestWriteIdentityScenarioInitTemplateRefusesOverwriteWithoutForce(t *testing.T) {
	root := t.TempDir()
	outputPath := filepath.Join(root, "scenario.yaml")
	if err := os.WriteFile(outputPath, []byte("old"), 0644); err != nil {
		t.Fatalf("WriteFile existing scenario returned error: %v", err)
	}
	if err := writeIdentityScenarioInitTemplate(outputPath, "new", false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected overwrite guard error, got %v", err)
	}
	if data, err := os.ReadFile(outputPath); err != nil || string(data) != "old" {
		t.Fatalf("expected existing scenario to remain unchanged, data=%q err=%v", string(data), err)
	}

	suiteOutputPath := filepath.Join(root, "suite.yaml")
	if err := os.WriteFile(suiteOutputPath, []byte("old"), 0644); err != nil {
		t.Fatalf("WriteFile existing suite returned error: %v", err)
	}
	if err := writeIdentityScenarioSuiteInitTemplate(suiteOutputPath, "new", false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected suite overwrite guard error, got %v", err)
	}
	if data, err := os.ReadFile(suiteOutputPath); err != nil || string(data) != "old" {
		t.Fatalf("expected existing suite to remain unchanged, data=%q err=%v", string(data), err)
	}
}

func TestValidateIdentityScenarioFileReportsValidLocalScenario(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://issuer.example.com",
				},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {Subject: "sub"},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {ScopesAny: []string{"orders.read"}},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{Path: "/orders", Method: "GET", Backends: []iketconfig.Backend{{URLPattern: "/"}}},
						},
					},
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}
	tokenPath := filepath.Join(root, "orders-reader.jwt")
	if err := os.WriteFile(tokenPath, []byte("opaque-token"), 0644); err != nil {
		t.Fatalf("WriteFile token returned error: %v", err)
	}
	scenarioPath := filepath.Join(root, "orders-reader.yaml")
	scenarioYAML := `
name: orders-reader
config: ./config.yaml
provider: main
claimMap: default
authorizationPolicy: orders_access
bearerTokenFile: ./orders-reader.jwt
route:
  path: /orders
  method: GET
expect:
  routeMatched: true
`
	if err := os.WriteFile(scenarioPath, []byte(strings.TrimSpace(scenarioYAML)), 0644); err != nil {
		t.Fatalf("WriteFile scenario returned error: %v", err)
	}

	report := validateIdentityScenarioFile(scenarioPath)
	if !report.Valid || report.Errors != 0 {
		t.Fatalf("expected valid scenario report, got %#v", report)
	}
}

func TestValidateIdentityScenarioFileReportsLDAPExpectationWithoutBindInputs(t *testing.T) {
	root := t.TempDir()
	scenarioPath := filepath.Join(root, "directory-bind.yaml")
	scenarioYAML := `
name: directory-bind
provider: directory
expect:
  ldapBindSubject: alice
`
	if err := os.WriteFile(scenarioPath, []byte(strings.TrimSpace(scenarioYAML)), 0644); err != nil {
		t.Fatalf("WriteFile scenario returned error: %v", err)
	}

	report := validateIdentityScenarioFile(scenarioPath)
	if report.Valid || report.Errors == 0 {
		t.Fatalf("expected invalid scenario report, got %#v", report)
	}
	found := false
	for _, check := range report.Checks {
		if check.Level == "error" && strings.Contains(check.Message, "LDAP bind expectations require") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected LDAP bind expectation validation error, got %#v", report.Checks)
	}
}

func TestFormatIdentityScenarioValidationReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := identityScenarioValidationReport{
		ScenarioFile: "directory-bind.yaml",
		Name:         "directory-bind",
		Provider:     "directory",
		Valid:        false,
		Errors:       1,
		Warnings:     1,
		Checks: []identityScenarioValidationCheck{
			{Level: "ok", Field: "provider", Message: `scenario provider is set to "directory"`},
			{Level: "warning", Field: "config", Message: "no local config path supplied"},
			{Level: "error", Field: "expect", Message: "LDAP bind expectations require ldapUsername and ldapPasswordRef"},
		},
	}

	junit, err := formatIdentityScenarioValidationReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioValidationReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="3" failures="1">`,
		`<testcase name="expect" classname="identity-scenario.validate">`,
		`<failure message="validation error">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected validation JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioValidationReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioValidationReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario Validation: directory-bind",
		"- valid: `false`",
		"| `error` | `expect` | LDAP bind expectations require ldapUsername and ldapPasswordRef |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected validation Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}

	warningOnly := identityScenarioValidationReport{
		ScenarioFile: "nameless.yaml",
		Name:         "nameless",
		Valid:        true,
		Warnings:     1,
		Checks: []identityScenarioValidationCheck{
			{Level: "warning", Field: "name", Message: "scenario name is empty"},
		},
	}
	applyIdentityScenarioValidationWarningGate(&warningOnly, true)
	if warningOnly.Valid || !warningOnly.WarningGateFailed {
		t.Fatalf("expected warning gate to fail validation report, got %#v", warningOnly)
	}
	gatedJUnit, err := formatIdentityScenarioValidationReport(warningOnly, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioValidationReport gated junit returned error: %v", err)
	}
	gatedJUnitText := string(gatedJUnit)
	for _, expected := range []string{
		`<testsuites tests="1" failures="1">`,
		`<failure message="validation warning promoted">`,
	} {
		if !strings.Contains(gatedJUnitText, expected) {
			t.Fatalf("expected warning-gated validation JUnit output to contain %q, got:\n%s", expected, gatedJUnitText)
		}
	}

	warningBudget := identityScenarioValidationReport{
		ScenarioFile: "nameless.yaml",
		Name:         "nameless",
		Valid:        true,
		Warnings:     1,
		Checks: []identityScenarioValidationCheck{
			{Level: "warning", Field: "name", Message: "scenario name is empty"},
		},
	}
	maxWarnings := 0
	applyIdentityScenarioValidationWarningPolicy(&warningBudget, identityScenarioValidationWarningPolicy{MaxWarnings: &maxWarnings})
	if warningBudget.Valid || warningBudget.WarningGateFailed || !warningBudget.WarningBudgetFailed {
		t.Fatalf("expected warning budget to fail validation report without fail-on-warning, got %#v", warningBudget)
	}
	budgetJUnit, err := formatIdentityScenarioValidationReport(warningBudget, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioValidationReport budget junit returned error: %v", err)
	}
	budgetJUnitText := string(budgetJUnit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="1">`,
		`<failure message="validation warning budget exceeded">`,
	} {
		if !strings.Contains(budgetJUnitText, expected) {
			t.Fatalf("expected warning-budgeted validation JUnit output to contain %q, got:\n%s", expected, budgetJUnitText)
		}
	}
}

func TestValidateIdentityScenarioSuiteFileAndFormats(t *testing.T) {
	root := t.TempDir()
	validScenarioPath := filepath.Join(root, "orders-reader.yaml")
	if err := os.WriteFile(validScenarioPath, []byte(strings.TrimSpace(`
name: orders-reader
provider: main
`)), 0644); err != nil {
		t.Fatalf("WriteFile valid scenario returned error: %v", err)
	}
	invalidScenarioPath := filepath.Join(root, "directory-bind.yaml")
	if err := os.WriteFile(invalidScenarioPath, []byte(strings.TrimSpace(`
name: directory-bind
provider: directory
expect:
  ldapBindSubject: alice
`)), 0644); err != nil {
		t.Fatalf("WriteFile invalid scenario returned error: %v", err)
	}
	suitePath := filepath.Join(root, "suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: federation-pack
scenarios:
  - orders-reader.yaml
  - directory-bind.yaml
`)), 0644); err != nil {
		t.Fatalf("WriteFile suite returned error: %v", err)
	}

	report := validateIdentityScenarioSuiteFile(suitePath)
	if report.Valid || report.Errors == 0 || report.ScenarioCount != 2 {
		t.Fatalf("expected invalid suite report with two scenarios, got %#v", report)
	}
	if got := report.Scenarios[0].ScenarioFile; got != validScenarioPath {
		t.Fatalf("expected suite validation to resolve scenario path %q, got %q", validScenarioPath, got)
	}

	junit, err := formatIdentityScenarioSuiteValidationReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="3" failures="1">`,
		`<testcase name="directory-bind" classname="identity-scenario.validate-suite.scenario">`,
		`<failure message="scenario validation failed">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected suite validation JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioSuiteValidationReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Validation: federation-pack",
		"| failed | `directory-bind` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected suite validation Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}

	warningSuitePath := filepath.Join(root, "warning-suite.yaml")
	if err := os.WriteFile(warningSuitePath, []byte(strings.TrimSpace(`
scenarios:
  - orders-reader.yaml
`)), 0644); err != nil {
		t.Fatalf("WriteFile warning suite returned error: %v", err)
	}
	warningSuite := validateIdentityScenarioSuiteFile(warningSuitePath)
	if !warningSuite.Valid || warningSuite.Warnings == 0 {
		t.Fatalf("expected warning-only suite to remain valid before gate, got %#v", warningSuite)
	}
	applyIdentityScenarioSuiteValidationWarningGate(&warningSuite, true)
	if warningSuite.Valid || !warningSuite.WarningGateFailed {
		t.Fatalf("expected warning gate to fail suite validation report, got %#v", warningSuite)
	}
	gatedJUnit, err := formatIdentityScenarioSuiteValidationReport(warningSuite, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport warning gate junit returned error: %v", err)
	}
	gatedJUnitText := string(gatedJUnit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="2">`,
		`<failure message="suite validation warning promoted">`,
		`<failure message="scenario validation failed">`,
	} {
		if !strings.Contains(gatedJUnitText, expected) {
			t.Fatalf("expected warning-gated suite validation JUnit output to contain %q, got:\n%s", expected, gatedJUnitText)
		}
	}

	budgetSuite := validateIdentityScenarioSuiteFile(warningSuitePath)
	maxWarnings := 0
	applyIdentityScenarioSuiteValidationWarningPolicy(&budgetSuite, identityScenarioValidationWarningPolicy{MaxWarnings: &maxWarnings})
	if budgetSuite.Valid || budgetSuite.WarningGateFailed || !budgetSuite.WarningBudgetFailed {
		t.Fatalf("expected warning budget to fail suite validation report without fail-on-warning, got %#v", budgetSuite)
	}
	budgetJUnit, err := formatIdentityScenarioSuiteValidationReport(budgetSuite, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport budget junit returned error: %v", err)
	}
	budgetJUnitText := string(budgetJUnit)
	for _, expected := range []string{
		`<testsuites tests="3" failures="2">`,
		`<failure message="suite validation warning budget exceeded">`,
		`<failure message="scenario validation failed">`,
	} {
		if !strings.Contains(budgetJUnitText, expected) {
			t.Fatalf("expected warning-budgeted suite validation JUnit output to contain %q, got:\n%s", expected, budgetJUnitText)
		}
	}
}

func TestValidateIdentityScenarioSuiteFileSupportsGovernanceFilters(t *testing.T) {
	root := t.TempDir()
	for _, scenario := range []string{"orders-reader.yaml", "billing-reader.yaml", "legacy-reader.yaml"} {
		if err := os.WriteFile(filepath.Join(root, scenario), []byte(strings.TrimSpace(`
name: `+strings.TrimSuffix(scenario, ".yaml")+`
provider: main
`)), 0644); err != nil {
			t.Fatalf("WriteFile %s returned error: %v", scenario, err)
		}
	}
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, orders]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}

	report := validateIdentityScenarioSuiteFileWithOptions(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	})
	if !report.Valid || report.TotalScenarios != 3 || report.SelectedCount != 1 || report.SkippedCount != 2 || report.ScenarioCount != 1 {
		t.Fatalf("expected one selected valid scenario with two skipped, got %#v", report)
	}
	if got := report.Scenarios[0]; got.Owner != "orders" || got.SkipReason != "" {
		t.Fatalf("expected selected scenario to carry owner and merged labels, got %#v", got)
	}
	for _, expectedLabel := range []string{"release-2026-05", "orders", "prod"} {
		if !identityScenarioSuiteDiffPackHasAnyLabel(report.Scenarios[0].Labels, []string{expectedLabel}) {
			t.Fatalf("expected selected scenario labels to include %q, got %#v", expectedLabel, report.Scenarios[0].Labels)
		}
	}
	for _, skipped := range report.Scenarios[1:] {
		if skipped.SkipReason == "" {
			t.Fatalf("expected non-selected scenarios to include skip reasons, got %#v", report.Scenarios)
		}
	}

	missingOwner := validateIdentityScenarioSuiteFileWithOptions(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"billing"},
		RequireOwner:  true,
	})
	if missingOwner.Valid || missingOwner.Errors == 0 {
		t.Fatalf("expected require-owner to fail selected scenario without owner, got %#v", missingOwner)
	}

	minSelected := validateIdentityScenarioSuiteFileWithOptions(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"missing"},
		MinSelected:   1,
	})
	if minSelected.Valid || minSelected.SelectedCount != 0 || minSelected.SkippedCount != 3 {
		t.Fatalf("expected min-selected gate to fail empty filtered selection, got %#v", minSelected)
	}

	maxSkipped := 1
	skippedBudget := validateIdentityScenarioSuiteFileWithOptions(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		MaxSkipped:    &maxSkipped,
	})
	if skippedBudget.Valid || !skippedBudget.SkippedBudgetFailed || skippedBudget.SkippedCount != 2 {
		t.Fatalf("expected max-skipped budget to fail suite validation, got %#v", skippedBudget)
	}
	failOnSkipped := validateIdentityScenarioSuiteFileWithOptions(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		FailOnSkipped: true,
	})
	if failOnSkipped.Valid || !failOnSkipped.SkippedGateFailed || failOnSkipped.SkippedCount != 2 {
		t.Fatalf("expected fail-on-skipped to fail suite validation, got %#v", failOnSkipped)
	}
	skippedBudgetJUnit, err := formatIdentityScenarioSuiteValidationReport(skippedBudget, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteValidationReport skipped budget junit returned error: %v", err)
	}
	if !strings.Contains(string(skippedBudgetJUnit), `max_skipped`) || !strings.Contains(string(skippedBudgetJUnit), `skipped scenario count 2 exceeds --max-skipped 1`) {
		t.Fatalf("expected skipped-budget suite validation JUnit output to include max_skipped failure, got:\n%s", string(skippedBudgetJUnit))
	}
}

func TestListIdentityScenarioSuiteSelectionSupportsGovernanceFilters(t *testing.T) {
	root := t.TempDir()
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, oidc]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}

	report, err := listIdentityScenarioSuiteSelection(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioSuiteSelection returned error: %v", err)
	}
	if !report.Valid || report.TotalScenarios != 3 || report.SelectedCount != 1 || report.SkippedCount != 2 || report.MetadataErrorCount != 0 {
		t.Fatalf("expected one selected valid scenario with two skipped, got %#v", report)
	}
	if got := report.Scenarios[0]; !got.Selected || got.Owner != "orders" || got.SkipReason != "" {
		t.Fatalf("expected selected scenario to carry owner and selection state, got %#v", got)
	}
	if got := report.Scenarios[0].ScenarioFile; got != filepath.Join(root, "orders-reader.yaml") {
		t.Fatalf("expected suite selection to resolve scenario path, got %q", got)
	}
	for _, expectedLabel := range []string{"release-2026-05", "oidc", "prod"} {
		if !identityScenarioSuiteDiffPackHasAnyLabel(report.Scenarios[0].Labels, []string{expectedLabel}) {
			t.Fatalf("expected selected scenario labels to include %q, got %#v", expectedLabel, report.Scenarios[0].Labels)
		}
	}
	for _, skipped := range report.Scenarios[1:] {
		if skipped.Selected || skipped.SkipReason == "" {
			t.Fatalf("expected non-selected scenarios to include skip reasons, got %#v", report.Scenarios)
		}
	}

	missingOwner, err := listIdentityScenarioSuiteSelection(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"billing"},
		RequireOwner:  true,
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioSuiteSelection missing-owner returned error: %v", err)
	}
	if missingOwner.Valid || missingOwner.MetadataErrorCount != 1 || !identityScenarioSuiteDiffPackHasAnyLabel(missingOwner.GateFailures, []string{"metadata"}) {
		t.Fatalf("expected require-owner to fail selected scenario without owner, got %#v", missingOwner)
	}
	if got := missingOwner.Scenarios[1]; !got.Selected || !identityScenarioSuiteDiffPackHasAnyLabel(got.MetadataErrors, []string{"owner_required"}) {
		t.Fatalf("expected selected billing scenario to carry owner_required metadata error, got %#v", got)
	}

	maxSkipped := 0
	skippedBudget, err := listIdentityScenarioSuiteSelection(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		MaxSkipped:    &maxSkipped,
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioSuiteSelection skipped-budget returned error: %v", err)
	}
	if skippedBudget.Valid || !skippedBudget.SkippedBudgetFailed || skippedBudget.SkippedCount != 2 || !identityScenarioSuiteDiffPackHasAnyLabel(skippedBudget.GateFailures, []string{"max_skipped"}) {
		t.Fatalf("expected max-skipped budget to fail suite selection, got %#v", skippedBudget)
	}

	markdown, err := formatIdentityScenarioSuiteSelectionReport(skippedBudget, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteSelectionReport markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Selection: governed-suite",
		"- max_skipped: 0",
		"| skipped | `billing-reader` |",
		"`excluded_by_include_label_filter`",
	} {
		if !strings.Contains(string(markdown), expected) {
			t.Fatalf("expected suite selection Markdown to contain %q, got:\n%s", expected, string(markdown))
		}
	}

	jsonReport, err := formatIdentityScenarioSuiteSelectionReport(skippedBudget, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteSelectionReport json returned error: %v", err)
	}
	for _, expected := range []string{
		`"selected_count": 1`,
		`"skipped_budget_failed": true`,
		`"max_skipped": 0`,
		`"skip_reason": "excluded_by_include_label_filter"`,
	} {
		if !strings.Contains(string(jsonReport), expected) {
			t.Fatalf("expected suite selection JSON to contain %q, got:\n%s", expected, string(jsonReport))
		}
	}
}

func TestExplainIdentityScenarioSuiteSelectionReportsFilterReasons(t *testing.T) {
	root := t.TempDir()
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, oidc]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}

	skipped, err := explainIdentityScenarioSuiteSelection(suitePath, "billing-reader", identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioSuiteSelection skipped returned error: %v", err)
	}
	if !skipped.Valid || skipped.Selected || skipped.SkipReason != "excluded_by_include_label_filter" || skipped.ScenarioIndex != 1 {
		t.Fatalf("expected billing scenario to be skipped by include label filter, got %#v", skipped)
	}
	if len(skipped.FilterExplanations) == 0 || skipped.FilterExplanations[0].Name != "include_label" || skipped.FilterExplanations[0].Matched {
		t.Fatalf("expected include-label explanation to show mismatch, got %#v", skipped.FilterExplanations)
	}

	missingOwner, err := explainIdentityScenarioSuiteSelection(suitePath, "billing-reader.yaml", identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"billing"},
		RequireOwner:  true,
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioSuiteSelection missing-owner returned error: %v", err)
	}
	if missingOwner.Valid || !missingOwner.Selected || !identityScenarioSuiteDiffPackHasAnyLabel(missingOwner.MetadataErrors, []string{"owner_required"}) || !identityScenarioSuiteDiffPackHasAnyLabel(missingOwner.GateFailures, []string{"metadata"}) {
		t.Fatalf("expected missing owner to fail selected explanation, got %#v", missingOwner)
	}

	maxSkipped := 0
	skippedBudget, err := explainIdentityScenarioSuiteSelection(suitePath, "legacy-reader", identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		MaxSkipped:    &maxSkipped,
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioSuiteSelection skipped-budget returned error: %v", err)
	}
	if skippedBudget.Valid || !skippedBudget.SkippedBudgetFailed || skippedBudget.SkippedCount != 2 || !identityScenarioSuiteDiffPackHasAnyLabel(skippedBudget.GateFailures, []string{"max_skipped"}) {
		t.Fatalf("expected skipped budget to fail explanation, got %#v", skippedBudget)
	}

	markdown, err := formatIdentityScenarioSuiteSelectionExplainReport(skippedBudget, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteSelectionExplainReport markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Selection Explanation: governed-suite",
		"- skip_reason: `excluded_by_include_label_filter`",
		"- max_skipped: 0",
		"| `include_label` | `true` | `false` | `prod` | scenario has none of the included labels |",
	} {
		if !strings.Contains(string(markdown), expected) {
			t.Fatalf("expected suite selection explanation Markdown to contain %q, got:\n%s", expected, string(markdown))
		}
	}

	jsonReport, err := formatIdentityScenarioSuiteSelectionExplainReport(skippedBudget, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteSelectionExplainReport json returned error: %v", err)
	}
	for _, expected := range []string{
		`"selector": "legacy-reader"`,
		`"scenario_index": 2`,
		`"skip_reason": "excluded_by_include_label_filter"`,
		`"skipped_budget_failed": true`,
		`"name": "include_label"`,
	} {
		if !strings.Contains(string(jsonReport), expected) {
			t.Fatalf("expected suite selection explanation JSON to contain %q, got:\n%s", expected, string(jsonReport))
		}
	}
}

func TestExplainIdentityScenarioSuiteGateFailuresReportsRemediation(t *testing.T) {
	root := t.TempDir()
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, oidc]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}

	maxSkipped := 0
	report, err := explainIdentityScenarioSuiteGateFailures(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"billing"},
		RequireOwner:  true,
		MinSelected:   2,
		MaxSkipped:    &maxSkipped,
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioSuiteGateFailures returned error: %v", err)
	}
	if report.Valid || strings.Join(report.GateFailures, ",") != "metadata,min_selected,max_skipped" || len(report.Failures) != 3 {
		t.Fatalf("expected metadata, min_selected, and max_skipped failures, got %#v", report)
	}
	if report.Failures[0].Gate != "metadata" || len(report.Failures[0].AffectedScenarios) != 1 || !identityScenarioSuiteDiffPackHasAnyLabel(report.Failures[0].AffectedScenarios[0].MetadataErrors, []string{"owner_required"}) {
		t.Fatalf("expected metadata explanation to include owner_required billing scenario, got %#v", report.Failures[0])
	}
	if report.Failures[2].Gate != "max_skipped" || len(report.Failures[2].AffectedScenarios) != 2 {
		t.Fatalf("expected max_skipped explanation to include two skipped scenarios, got %#v", report.Failures[2])
	}

	markdown, err := formatIdentityScenarioSuiteGateFailureExplainReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteGateFailureExplainReport markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Gate Failures: governed-suite",
		"- gate_failures: `metadata, min_selected, max_skipped`",
		"### `metadata`",
		"selected scenario metadata error(s)",
		"### `min_selected`",
		"Selected 1 scenario(s), below the required minimum of 2.",
		"### `max_skipped`",
		"`owner_required`",
	} {
		if !strings.Contains(string(markdown), expected) {
			t.Fatalf("expected gate failure Markdown to contain %q, got:\n%s", expected, string(markdown))
		}
	}

	jsonReport, err := formatIdentityScenarioSuiteGateFailureExplainReport(report, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteGateFailureExplainReport json returned error: %v", err)
	}
	for _, expected := range []string{
		`"gate": "metadata"`,
		`"gate": "min_selected"`,
		`"gate": "max_skipped"`,
		`"remediation": "Relax filters, increase --max-skipped during adoption, or split unrelated scenarios into another suite so the budget reflects intent."`,
	} {
		if !strings.Contains(string(jsonReport), expected) {
			t.Fatalf("expected gate failure JSON to contain %q, got:\n%s", expected, string(jsonReport))
		}
	}

	clean, err := explainIdentityScenarioSuiteGateFailures(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioSuiteGateFailures clean returned error: %v", err)
	}
	if !clean.Valid || len(clean.GateFailures) != 0 || len(clean.Failures) != 0 {
		t.Fatalf("expected clean gate explanation to have no failures, got %#v", clean)
	}
	cleanMarkdown, err := formatIdentityScenarioSuiteGateFailureExplainReport(clean, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteGateFailureExplainReport clean markdown returned error: %v", err)
	}
	if !strings.Contains(string(cleanMarkdown), "No gate failures.") {
		t.Fatalf("expected clean gate explanation to say no failures, got:\n%s", string(cleanMarkdown))
	}
}

func TestPlanIdentityScenarioSuiteReportsNextCommands(t *testing.T) {
	root := t.TempDir()
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
description: governed federation scenarios
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, oidc]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}

	maxSkipped := 0
	blocked, err := planIdentityScenarioSuite(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"billing"},
		RequireOwner:  true,
		MinSelected:   2,
		MaxSkipped:    &maxSkipped,
	}, identityScenarioSuitePlanOptions{})
	if err != nil {
		t.Fatalf("planIdentityScenarioSuite blocked returned error: %v", err)
	}
	if blocked.PlanStatus != "blocked" || !blocked.DryRun || blocked.Valid || strings.Join(blocked.GateFailures, ",") != "metadata,min_selected,max_skipped" {
		t.Fatalf("expected blocked dry plan with gate failures, got %#v", blocked)
	}
	if !identityScenarioSuiteDiffPackHasAnyLabel(blocked.NextCommands, []string{"# Fix gate failures, or intentionally relax filters and budgets, before writing the selected suite."}) {
		t.Fatalf("expected blocked plan to include fix guidance, got %#v", blocked.NextCommands)
	}
	for _, command := range blocked.NextCommands {
		if strings.Contains(command, "write-selected-suite") {
			t.Fatalf("blocked plan should not recommend write-selected-suite, got %#v", blocked.NextCommands)
		}
	}
	if len(blocked.BaselineRefreshCommands) != 0 {
		t.Fatalf("blocked plan should not recommend baseline refresh commands, got %#v", blocked.BaselineRefreshCommands)
	}

	markdown, err := formatIdentityScenarioSuitePlanReport(blocked, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuitePlanReport markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Plan: governed-suite",
		"- plan_status: `blocked`",
		"- selected_suite_output: `iket-identity-suite.selected.yaml`",
		"Dry run only: scenario files are not validated",
		"iket gateway identity-scenario explain-gate-failures",
		"iket-identity-suite-gate-failures.md",
		"### `metadata`",
		"| skipped | `orders-reader` | `",
	} {
		if !strings.Contains(string(markdown), expected) {
			t.Fatalf("expected suite plan Markdown to contain %q, got:\n%s", expected, string(markdown))
		}
	}

	jsonReport, err := formatIdentityScenarioSuitePlanReport(blocked, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuitePlanReport json returned error: %v", err)
	}
	for _, expected := range []string{
		`"plan_status": "blocked"`,
		`"dry_run": true`,
		`"artifact_prefix": "iket-identity-suite"`,
		`"gate_failures": [`,
		`"gate_explanation": {`,
	} {
		if !strings.Contains(string(jsonReport), expected) {
			t.Fatalf("expected suite plan JSON to contain %q, got:\n%s", expected, string(jsonReport))
		}
	}

	ready, err := planIdentityScenarioSuite(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	}, identityScenarioSuitePlanOptions{
		SelectedSuiteOutput: "artifacts/orders.selected.yaml",
		BaselinePath:        "baselines/orders-suite.yaml",
		ArtifactPrefix:      "orders-identity",
	})
	if err != nil {
		t.Fatalf("planIdentityScenarioSuite ready returned error: %v", err)
	}
	if ready.PlanStatus != "ready" || !ready.Valid || len(ready.GateFailures) != 0 {
		t.Fatalf("expected ready plan without gate failures, got %#v", ready)
	}
	hasWriteCommand := false
	hasValidateCommand := false
	for _, command := range ready.NextCommands {
		hasWriteCommand = hasWriteCommand || strings.Contains(command, "iket gateway identity-scenario write-selected-suite")
		hasValidateCommand = hasValidateCommand || strings.Contains(command, "iket gateway identity-scenario validate-suite 'artifacts/orders.selected.yaml'") && strings.Contains(command, "orders-identity-validation.junit.xml")
	}
	if !hasWriteCommand || !hasValidateCommand {
		t.Fatalf("expected ready plan to include write and validate commands, got %#v", ready.NextCommands)
	}
	hasLiveCommand := false
	for _, command := range ready.NextCommands {
		hasLiveCommand = hasLiveCommand || strings.Contains(command, "iket gateway identity-scenario suite 'artifacts/orders.selected.yaml'") && strings.Contains(command, "--baseline 'baselines/orders-suite.yaml'") && strings.Contains(command, "orders-identity-live.md")
	}
	if !ready.WithLiveSuite || ready.SelectedSuiteOutput != "artifacts/orders.selected.yaml" || ready.BaselinePath != "baselines/orders-suite.yaml" || ready.ArtifactPrefix != "orders-identity" || !hasLiveCommand {
		t.Fatalf("expected ready plan to include custom live commands, got report=%#v commands=%#v", ready, ready.NextCommands)
	}
	if len(ready.BaselineRefreshCommands) != 2 {
		t.Fatalf("expected ready plan to include selected-suite baseline refresh commands, got %#v", ready.BaselineRefreshCommands)
	}
	hasRefreshWriteCommand := false
	hasRefreshBaselineCommand := false
	for _, command := range ready.BaselineRefreshCommands {
		hasRefreshWriteCommand = hasRefreshWriteCommand || strings.Contains(command, "iket gateway identity-scenario write-selected-suite") && strings.Contains(command, "--output 'artifacts/orders.selected.yaml'")
		hasRefreshBaselineCommand = hasRefreshBaselineCommand || strings.Contains(command, "iket gateway identity-scenario suite 'artifacts/orders.selected.yaml'") && strings.Contains(command, "--write-baseline --baseline 'baselines/orders-suite.yaml'")
	}
	if !hasRefreshWriteCommand || !hasRefreshBaselineCommand {
		t.Fatalf("expected baseline refresh commands to write the selected suite and baseline, got %#v", ready.BaselineRefreshCommands)
	}
	readyMarkdown, err := formatIdentityScenarioSuitePlanReport(ready, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuitePlanReport ready markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"- baseline_path: `baselines/orders-suite.yaml`",
		"## Baseline Refresh Commands",
		"Review live results before committing refreshed baselines",
		"iket gateway identity-scenario write-selected-suite",
		"iket gateway identity-scenario suite 'artifacts/orders.selected.yaml'",
		"--write-baseline --baseline 'baselines/orders-suite.yaml'",
	} {
		if !strings.Contains(string(readyMarkdown), expected) {
			t.Fatalf("expected ready suite plan Markdown to contain %q, got:\n%s", expected, string(readyMarkdown))
		}
	}
}

func TestWriteIdentityScenarioSuiteSelectedManifestSupportsFilters(t *testing.T) {
	root := t.TempDir()
	suitePath := filepath.Join(root, "governed-suite.yaml")
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: governed-suite
description: governed federation scenarios
labels: [release-2026-05]
scenarios:
  - path: orders-reader.yaml
    owner: orders
    labels: [prod, oidc]
  - path: billing-reader.yaml
    labels: [billing]
  - path: legacy-reader.yaml
    owner: legacy
    labels: [legacy]
`)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}
	outputPath := filepath.Join(root, "selected", "orders-suite.yaml")

	report, err := listIdentityScenarioSuiteSelection(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioSuiteSelection returned error: %v", err)
	}
	manifest, err := identityScenarioSuiteSelectedManifestFromSelection(report, outputPath)
	if err != nil {
		t.Fatalf("identityScenarioSuiteSelectedManifestFromSelection returned error: %v", err)
	}
	if len(manifest.Scenarios) != 1 {
		t.Fatalf("expected one selected scenario in manifest, got %#v", manifest)
	}
	if got := manifest.Scenarios[0]; got.Path != "../orders-reader.yaml" || got.Owner != "orders" || !identityScenarioSuiteDiffPackHasAnyLabel(got.Labels, []string{"release-2026-05", "prod", "oidc"}) {
		t.Fatalf("unexpected selected scenario manifest entry: %#v", got)
	}
	if err := writeIdentityScenarioSuiteSelectedManifest(outputPath, suitePath, manifest, false); err != nil {
		t.Fatalf("writeIdentityScenarioSuiteSelectedManifest returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("ReadFile selected suite returned error: %v", err)
	}
	var written identityScenarioSuiteSpec
	if err := yaml.Unmarshal(data, &written); err != nil {
		t.Fatalf("selected suite YAML did not parse: %v\n%s", err, string(data))
	}
	if written.Name != "governed-suite" || written.Description != "governed federation scenarios" || len(written.Scenarios) != 1 {
		t.Fatalf("unexpected written selected suite: %#v", written)
	}
	if err := writeIdentityScenarioSuiteSelectedManifest(outputPath, suitePath, manifest, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected existing selected suite write to require force, got %v", err)
	}
	if err := writeIdentityScenarioSuiteSelectedManifest(suitePath, suitePath, manifest, true); err == nil || !strings.Contains(err.Error(), "--output must be different") {
		t.Fatalf("expected source/output collision to fail, got %v", err)
	}

	maxSkipped := 0
	skippedBudget, err := listIdentityScenarioSuiteSelection(suitePath, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		MaxSkipped:    &maxSkipped,
	})
	if err != nil {
		t.Fatalf("listIdentityScenarioSuiteSelection skipped-budget returned error: %v", err)
	}
	if _, err := identityScenarioSuiteSelectedManifestFromSelection(skippedBudget, outputPath); err == nil || !strings.Contains(err.Error(), "max_skipped") {
		t.Fatalf("expected skipped-budget selection to refuse selected suite manifest, got %v", err)
	}
}

func TestIdentityScenarioSuiteStrictCIDefaultsHonorExplicitOverrides(t *testing.T) {
	cmd := &cobra.Command{}
	minSelected := 0
	requireOwner := false
	maxSkipped := -1
	maxWarnings := -1
	cmd.Flags().IntVar(&minSelected, "min-selected", 0, "")
	cmd.Flags().BoolVar(&requireOwner, "require-owner", false, "")
	cmd.Flags().IntVar(&maxSkipped, "max-skipped", -1, "")
	cmd.Flags().IntVar(&maxWarnings, "max-warnings", -1, "")

	applyIdentityScenarioSuiteStrictCIDefaults(cmd, true, true, &minSelected, &requireOwner, &maxSkipped, &maxWarnings)
	if minSelected != 1 || !requireOwner || maxSkipped != 0 || maxWarnings != 0 {
		t.Fatalf("strict-ci defaults were not applied: min=%d owner=%t maxSkipped=%d maxWarnings=%d", minSelected, requireOwner, maxSkipped, maxWarnings)
	}

	overrideCmd := &cobra.Command{}
	overrideMinSelected := 0
	overrideRequireOwner := false
	overrideMaxSkipped := -1
	overrideMaxWarnings := -1
	overrideCmd.Flags().IntVar(&overrideMinSelected, "min-selected", 0, "")
	overrideCmd.Flags().BoolVar(&overrideRequireOwner, "require-owner", false, "")
	overrideCmd.Flags().IntVar(&overrideMaxSkipped, "max-skipped", -1, "")
	overrideCmd.Flags().IntVar(&overrideMaxWarnings, "max-warnings", -1, "")
	if err := overrideCmd.Flags().Set("min-selected", "0"); err != nil {
		t.Fatalf("Set min-selected returned error: %v", err)
	}
	if err := overrideCmd.Flags().Set("require-owner", "false"); err != nil {
		t.Fatalf("Set require-owner returned error: %v", err)
	}
	if err := overrideCmd.Flags().Set("max-skipped", "2"); err != nil {
		t.Fatalf("Set max-skipped returned error: %v", err)
	}
	if err := overrideCmd.Flags().Set("max-warnings", "4"); err != nil {
		t.Fatalf("Set max-warnings returned error: %v", err)
	}

	applyIdentityScenarioSuiteStrictCIDefaults(overrideCmd, true, true, &overrideMinSelected, &overrideRequireOwner, &overrideMaxSkipped, &overrideMaxWarnings)
	if overrideMinSelected != 0 || overrideRequireOwner || overrideMaxSkipped != 2 || overrideMaxWarnings != 4 {
		t.Fatalf("strict-ci defaults did not honor explicit overrides: min=%d owner=%t maxSkipped=%d maxWarnings=%d", overrideMinSelected, overrideRequireOwner, overrideMaxSkipped, overrideMaxWarnings)
	}
}

func TestIdentityScenarioSuiteAdoptionCIDefaultsHonorExplicitOverrides(t *testing.T) {
	cmd := &cobra.Command{}
	minSelected := 0
	requireOwner := false
	cmd.Flags().IntVar(&minSelected, "min-selected", 0, "")
	cmd.Flags().BoolVar(&requireOwner, "require-owner", false, "")

	applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, true, &minSelected, &requireOwner)
	if minSelected != 1 || !requireOwner {
		t.Fatalf("adoption-ci defaults were not applied: min=%d owner=%t", minSelected, requireOwner)
	}

	overrideCmd := &cobra.Command{}
	overrideMinSelected := 0
	overrideRequireOwner := false
	overrideCmd.Flags().IntVar(&overrideMinSelected, "min-selected", 0, "")
	overrideCmd.Flags().BoolVar(&overrideRequireOwner, "require-owner", false, "")
	if err := overrideCmd.Flags().Set("min-selected", "0"); err != nil {
		t.Fatalf("Set min-selected returned error: %v", err)
	}
	if err := overrideCmd.Flags().Set("require-owner", "false"); err != nil {
		t.Fatalf("Set require-owner returned error: %v", err)
	}

	applyIdentityScenarioSuiteAdoptionCIDefaults(overrideCmd, true, &overrideMinSelected, &overrideRequireOwner)
	if overrideMinSelected != 0 || overrideRequireOwner {
		t.Fatalf("adoption-ci defaults did not honor explicit overrides: min=%d owner=%t", overrideMinSelected, overrideRequireOwner)
	}

	if err := validateIdentityScenarioSuiteCIPresetFlags(true, true); err == nil || !strings.Contains(err.Error(), "--strict-ci cannot be combined with --adoption-ci") {
		t.Fatalf("expected strict/adoption preset conflict, got %v", err)
	}
}

func TestIdentityScenarioSuiteExplainCIPresetSupportsJSONAndMarkdown(t *testing.T) {
	strict, err := identityScenarioSuiteExplainCIPreset("strict")
	if err != nil {
		t.Fatalf("identityScenarioSuiteExplainCIPreset strict returned error: %v", err)
	}
	if strict.Name != "strict" || !strict.HonorsExplicitOverrides || !identityScenarioSuiteDiffPackHasAnyLabel(strict.MutuallyExclusive, []string{"--adoption-ci"}) {
		t.Fatalf("unexpected strict CI preset explanation: %#v", strict)
	}
	strictJSON, err := formatIdentityScenarioSuiteCIPresetExplain(strict, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteCIPresetExplain json returned error: %v", err)
	}
	for _, expected := range []string{
		`"name": "strict"`,
		`"--max-warnings"`,
		`"honors_explicit_overrides": true`,
	} {
		if !strings.Contains(string(strictJSON), expected) {
			t.Fatalf("expected strict preset JSON to contain %q, got:\n%s", expected, string(strictJSON))
		}
	}

	adoption, err := identityScenarioSuiteExplainCIPreset("adoption-ci")
	if err != nil {
		t.Fatalf("identityScenarioSuiteExplainCIPreset adoption returned error: %v", err)
	}
	if adoption.Name != "adoption" || !identityScenarioSuiteDiffPackHasAnyLabel(adoption.UnsetByDefault, []string{"--max-skipped"}) {
		t.Fatalf("unexpected adoption CI preset explanation: %#v", adoption)
	}
	adoptionMarkdown, err := formatIdentityScenarioSuiteCIPresetExplain(adoption, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteCIPresetExplain markdown returned error: %v", err)
	}
	for _, expected := range []string{
		"# Iket Identity Scenario CI Preset: adoption",
		"| --require-owner | true |",
		"## Unset By Default",
		"- --max-skipped",
	} {
		if !strings.Contains(string(adoptionMarkdown), expected) {
			t.Fatalf("expected adoption preset Markdown to contain %q, got:\n%s", expected, string(adoptionMarkdown))
		}
	}

	if _, err := identityScenarioSuiteExplainCIPreset("unknown"); err == nil || !strings.Contains(err.Error(), "choose strict or adoption") {
		t.Fatalf("expected unsupported preset error, got %v", err)
	}
}

func TestExplainIdentityScenarioCIFailuresParsesJUnitJSONAndMissingArtifacts(t *testing.T) {
	root := t.TempDir()
	planPath := filepath.Join(root, "orders-suite-plan.md")
	junitPath := filepath.Join(root, "orders-live.junit.xml")
	jsonPath := filepath.Join(root, "orders-suite.json")
	missingPath := filepath.Join(root, "orders-live.md")
	planMarkdown := "# Iket Identity Scenario Suite Plan: orders-suite\n\n" +
		"- suite_file: `scenarios/orders-suite.yaml`\n" +
		"- baseline_path: `baselines/orders-suite.yaml`\n" +
		"- total_scenarios: 2\n" +
		"- selected_count: 1\n" +
		"- skipped_count: 1\n" +
		"- gate_failures: `none`\n\n" +
		"## Selection\n\n" +
		"| Status | Name | File | Owner | Labels | Skip Reason | Metadata Errors |\n" +
		"| --- | --- | --- | --- | --- | --- | --- |\n" +
		"| selected | `orders-reader` | `orders-reader.yaml` | `orders` | `prod, oidc` | `` | `` |\n" +
		"| skipped | `legacy-reader` | `legacy-reader.yaml` | `legacy` | `legacy` | `label excluded` | `` |\n\n" +
		"## Next Commands\n\n" +
		"```sh\n" +
		"iket gateway identity-scenario list-suite 'scenarios/orders-suite.yaml' --format markdown --output 'reports/orders-selection.md'\n" +
		"iket gateway identity-scenario suite 'artifacts/orders.selected.yaml' --baseline 'baselines/orders-suite.yaml' --format markdown\n" +
		"```\n\n" +
		"## Baseline Refresh Commands\n\n" +
		"Review live results before committing refreshed baselines.\n\n" +
		"```sh\n" +
		"iket gateway identity-scenario write-selected-suite 'scenarios/orders-suite.yaml' --output 'artifacts/orders.selected.yaml'\n" +
		"iket gateway identity-scenario suite 'artifacts/orders.selected.yaml' --write-baseline --baseline 'baselines/orders-suite.yaml'\n" +
		"```\n"
	if err := os.WriteFile(planPath, []byte(planMarkdown), 0644); err != nil {
		t.Fatalf("failed to write plan fixture: %v", err)
	}
	junit := `<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="1" failures="1">
  <testsuite name="orders-live" tests="1" failures="1">
    <testcase name="route_access_outcome" classname="identity-scenario.suite">
      <failure message="expected allowed">route_access_outcome: "allowed" -&gt; "denied"</failure>
    </testcase>
  </testsuite>
</testsuites>
`
	if err := os.WriteFile(junitPath, []byte(junit), 0644); err != nil {
		t.Fatalf("failed to write junit fixture: %v", err)
	}
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"],
  "scenarios": [
    {
      "name": "orders-reader",
      "scenario_file": "scenarios/orders-reader.yaml",
      "success": false,
      "report": {
        "route_access_audit": {
          "outcome": "denied",
          "reason": "authorization_policy_denied",
          "authenticated": true,
          "route": {
            "path": "/orders",
            "methods": ["GET"],
            "service_name": "orders"
          },
          "controls": {
            "strategy_name": "main_jwt",
            "strategy_type": "oidc_jwt",
            "authorization_policy": "orders_access"
          },
          "principal": {
            "source": "jwt",
            "subject": "user-123",
            "tenant": "beta",
            "scopes": ["orders.read"]
          },
          "requirements": ["authorization policy orders_access"],
          "notes": ["authorization_policy denial reason: tenant_mismatch"]
        }
      },
      "expectation_results": [
        {"field": "route_access_outcome", "expected": "allowed", "actual": "denied", "success": false}
      ]
    }
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{planPath, junitPath, jsonPath, missingPath}, identityScenarioCIFailureOptions{IgnoreMissing: true})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	if report.Success || report.Status != "failed" || report.FailureCount != 3 {
		t.Fatalf("unexpected CI failure report summary: %#v", report)
	}
	if len(report.Findings) == 0 || !strings.HasPrefix(report.Findings[0].Fingerprint, "isf-") {
		t.Fatalf("expected findings to include stable fingerprints, got %#v", report.Findings)
	}
	if len(report.MissingArtifacts) != 1 || report.MissingArtifacts[0] != missingPath {
		t.Fatalf("expected missing artifact to be recorded, got %#v", report.MissingArtifacts)
	}
	hasPlanArtifactSummary := false
	hasMissingArtifactSummary := false
	hasJSONArtifactSummary := false
	for _, summary := range report.ArtifactSummaries {
		switch summary.Artifact {
		case planPath:
			hasPlanArtifactSummary = summary.Source == "markdown" && summary.Status == "parsed" && summary.FindingCount == 0 && summary.SelectionSummary && summary.PlanCommandCount == 2 && summary.BaselineRefreshCommandCount == 2
		case missingPath:
			hasMissingArtifactSummary = summary.Source == "missing" && summary.Status == "missing"
		case jsonPath:
			hasJSONArtifactSummary = summary.Source == "json" && summary.Status == "parsed" && summary.FindingCount == 2
		}
	}
	if !hasPlanArtifactSummary || !hasMissingArtifactSummary || !hasJSONArtifactSummary {
		t.Fatalf("expected artifact summaries for plan/missing/json artifacts, got %#v", report.ArtifactSummaries)
	}
	hasMissingStatusSummary := false
	hasMarkdownStatusSummary := false
	hasJSONStatusSummary := false
	hasJUnitStatusSummary := false
	for _, summary := range report.ArtifactStatusSummaries {
		switch {
		case summary.Source == "missing" && summary.Status == "missing":
			hasMissingStatusSummary = summary.Count == 1 && len(summary.Artifacts) == 1 && summary.Artifacts[0] == missingPath
		case summary.Source == "markdown" && summary.Status == "parsed":
			hasMarkdownStatusSummary = summary.Count == 1 && len(summary.Artifacts) == 1 && summary.Artifacts[0] == planPath
		case summary.Source == "json" && summary.Status == "parsed":
			hasJSONStatusSummary = summary.Count == 1 && len(summary.Artifacts) == 1 && summary.Artifacts[0] == jsonPath
		case summary.Source == "junit" && summary.Status == "parsed":
			hasJUnitStatusSummary = summary.Count == 1 && len(summary.Artifacts) == 1 && summary.Artifacts[0] == junitPath
		}
	}
	if !hasMissingStatusSummary || !hasMarkdownStatusSummary || !hasJSONStatusSummary || !hasJUnitStatusSummary {
		t.Fatalf("expected artifact status summaries for missing/markdown/json/junit artifacts, got %#v", report.ArtifactStatusSummaries)
	}
	hasFailureSeveritySummary := false
	for _, summary := range report.SeveritySummaries {
		if summary.Severity == "failure" && summary.AnnotationLevel == "error" && summary.Count == 3 && strings.Contains(strings.Join(summary.Findings, ","), "gate_failures") && strings.Contains(strings.Join(summary.Findings, ","), "route_access_outcome") {
			hasFailureSeveritySummary = true
		}
	}
	if !hasFailureSeveritySummary {
		t.Fatalf("expected failure severity summary, got %#v", report.SeveritySummaries)
	}
	hasGateFindingSummary := false
	hasJUnitFindingSummary := false
	hasJSONRouteAuditFinding := false
	expectedAuditSummaryFragment := "principal=source=jwt subject=user-123 tenant=beta scopes=orders.read"
	for _, summary := range report.FindingSummaries {
		if summary.Source == "json" && summary.Finding == "gate_failures" && summary.Count == 1 && strings.Contains(strings.Join(summary.GateFailures, ","), "max_skipped") {
			hasGateFindingSummary = len(summary.Fingerprints) == 1 && strings.HasPrefix(summary.Fingerprints[0], "isf-")
		}
		if summary.Source == "junit" && summary.Finding == "route_access_outcome" && summary.Count == 1 {
			hasJUnitFindingSummary = true
		}
	}
	if !hasGateFindingSummary || !hasJUnitFindingSummary {
		t.Fatalf("expected gate and junit finding summaries, got %#v", report.FindingSummaries)
	}
	for _, finding := range report.Findings {
		if finding.Source == "json" && finding.Name == "route_access_outcome" && strings.Contains(finding.AuditSummary, expectedAuditSummaryFragment) && strings.Contains(finding.AuditSummary, "controls=strategy=main_jwt(oidc_jwt) authorization_policy=orders_access") {
			hasJSONRouteAuditFinding = true
		}
	}
	if !hasJSONRouteAuditFinding {
		t.Fatalf("expected JSON route access finding to include audit summary, got %#v", report.Findings)
	}
	hasGateSummary := false
	for _, summary := range report.GateSummaries {
		if summary.Gate == "max_skipped" && summary.Mentions == 1 && len(summary.Targets) == 1 && summary.Targets[0] == "scenarios/orders-suite.yaml" && strings.Contains(summary.ReproduceCommand, "explain-gate-failures") {
			hasGateSummary = true
		}
	}
	if !hasGateSummary {
		t.Fatalf("expected max_skipped gate summary, got %#v", report.GateSummaries)
	}
	hasReproduceCommandSummary := false
	hasPlanCommandSummary := false
	hasBaselineRefreshCommandSummary := false
	for _, summary := range report.CommandSummaries {
		switch summary.Category {
		case "reproduce":
			hasReproduceCommandSummary = summary.Count == 3 && strings.Contains(summary.FirstCommand, "identity-scenario suite")
		case "plan":
			hasPlanCommandSummary = summary.Count == 2 && strings.Contains(summary.FirstCommand, "identity-scenario list-suite")
		case "baseline_refresh":
			hasBaselineRefreshCommandSummary = summary.Count == 2 && strings.Contains(summary.FirstCommand, "identity-scenario write-selected-suite")
		}
	}
	if !hasReproduceCommandSummary || !hasPlanCommandSummary || !hasBaselineRefreshCommandSummary {
		t.Fatalf("expected reproduce/plan/baseline command summaries, got %#v", report.CommandSummaries)
	}
	hasSuiteTargetSummary := false
	hasScenarioTargetSummary := false
	for _, summary := range report.TargetSummaries {
		if summary.Kind == "suite" && summary.Target == "scenarios/orders-suite.yaml" && summary.FindingCount == 1 && strings.Contains(strings.Join(summary.GateFailures, ","), "max_skipped") {
			hasSuiteTargetSummary = len(summary.Fingerprints) == 1 && strings.HasPrefix(summary.Fingerprints[0], "isf-")
		}
		if summary.Kind == "scenario" && summary.Target == "scenarios/orders-reader.yaml" && summary.FindingCount == 1 {
			hasScenarioTargetSummary = len(summary.Fingerprints) == 1 && strings.HasPrefix(summary.Fingerprints[0], "isf-")
		}
	}
	if !hasSuiteTargetSummary || !hasScenarioTargetSummary {
		t.Fatalf("expected suite and scenario target summaries with fingerprints, got %#v", report.TargetSummaries)
	}
	hasPlanSelectionSummary := false
	hasOwnerRollup := false
	hasLabelRollup := false
	for _, summary := range report.SelectionSummaries {
		if summary.Kind == "suite" && summary.File == "scenarios/orders-suite.yaml" && summary.Total == 2 && summary.Selected == 1 && summary.Skipped == 1 {
			hasPlanSelectionSummary = true
			for _, owner := range summary.OwnerSummary {
				if owner.Name == "orders" && owner.Selected == 1 {
					hasOwnerRollup = true
				}
			}
			for _, label := range summary.LabelSummary {
				if label.Name == "prod" && label.Selected == 1 {
					hasLabelRollup = true
				}
			}
		}
	}
	if !hasPlanSelectionSummary {
		t.Fatalf("expected plan selection summary to be recorded, got %#v", report.SelectionSummaries)
	}
	if !hasOwnerRollup || !hasLabelRollup {
		t.Fatalf("expected plan owner/label rollups to be recorded, got %#v", report.SelectionSummaries)
	}
	if len(report.PlanCommands) != 2 {
		t.Fatalf("expected plan next commands to be recorded, got %#v", report.PlanCommands)
	}
	if len(report.BaselineRefreshCommands) != 2 {
		t.Fatalf("expected plan baseline refresh commands to be recorded, got %#v", report.BaselineRefreshCommands)
	}
	text := renderIdentityScenarioCIFailureText(report)
	for _, expected := range []string{
		"route_access_outcome",
		"gate_failures: max_skipped",
		"iket gateway identity-scenario suite <selected-suite.yaml> --format markdown",
		"iket gateway identity-scenario explain-gate-failures 'scenarios/orders-suite.yaml' --format markdown",
		"iket gateway identity-scenario run 'scenarios/orders-reader.yaml' --format markdown",
		"Artifact status summaries:",
		fmt.Sprintf("missing/missing: count=1 artifacts=%s", missingPath),
		fmt.Sprintf("markdown/parsed: count=1 artifacts=%s", planPath),
		fmt.Sprintf("json/parsed: count=1 artifacts=%s", jsonPath),
		fmt.Sprintf("junit/parsed: count=1 artifacts=%s", junitPath),
		"Severity summaries:",
		fmt.Sprintf("failure: level=error count=3 findings=gate_failures,route_access_outcome artifacts=%s,%s", junitPath, jsonPath),
		"Artifact summaries:",
		fmt.Sprintf("- %s: source=markdown status=parsed fingerprint=iah-", planPath),
		fmt.Sprintf("- %s: source=missing status=missing fingerprint=iah-", missingPath),
		"Target summaries:",
		fmt.Sprintf("suite scenarios/orders-suite.yaml: findings=1 gate_failures=max_skipped artifacts=%s next=iket gateway identity-scenario explain-gate-failures 'scenarios/orders-suite.yaml' --format markdown", jsonPath),
		fmt.Sprintf("scenario scenarios/orders-reader.yaml: findings=1 artifacts=%s next=iket gateway identity-scenario run 'scenarios/orders-reader.yaml' --format markdown", jsonPath),
		"audit: outcome=denied; reason=authorization_policy_denied; authenticated=true; route=path=/orders service_name=orders methods=GET; " + expectedAuditSummaryFragment,
		"Gate summaries:",
		fmt.Sprintf("max_skipped: mentions=1 targets=scenarios/orders-suite.yaml artifacts=%s next=iket gateway identity-scenario explain-gate-failures 'scenarios/orders-suite.yaml' --format markdown", jsonPath),
		"Finding summaries:",
		"fingerprints=isf-",
		fmt.Sprintf("json/failure gate_failures: count=1 message=gate failures: max_skipped gate_failures=max_skipped artifacts=%s", jsonPath),
		fmt.Sprintf("json/failure route_access_outcome: count=1 message=route_access_outcome expectation failed artifacts=%s audits=outcome=denied; reason=authorization_policy_denied", jsonPath),
		"audits=outcome=denied; reason=authorization_policy_denied; authenticated=true; route=path=/orders service_name=orders methods=GET; " + expectedAuditSummaryFragment,
		fmt.Sprintf("junit/failure route_access_outcome: count=1 message=expected allowed artifacts=%s", junitPath),
		"Command summaries:",
		"reproduce: count=3 first=iket gateway identity-scenario suite <selected-suite.yaml> --format markdown",
		"plan: count=2 first=iket gateway identity-scenario list-suite 'scenarios/orders-suite.yaml' --format markdown --output 'reports/orders-selection.md'",
		"baseline_refresh: count=2 first=iket gateway identity-scenario write-selected-suite 'scenarios/orders-suite.yaml' --output 'artifacts/orders.selected.yaml'",
		"Selection summaries:",
		"suite scenarios/orders-suite.yaml: total=2 selected=1 skipped=1 metadata_errors=0",
		"owners: orders selected=1; legacy skipped=1",
		"labels: oidc selected=1; prod selected=1; legacy skipped=1",
		"Plan commands:",
		"iket gateway identity-scenario suite 'artifacts/orders.selected.yaml' --baseline 'baselines/orders-suite.yaml' --format markdown",
		"Baseline refresh commands:",
		"iket gateway identity-scenario suite 'artifacts/orders.selected.yaml' --write-baseline --baseline 'baselines/orders-suite.yaml'",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected CI failure text to contain %q, got:\n%s", expected, text)
		}
	}
	markdown, err := formatIdentityScenarioCIFailureReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "# Identity Scenario CI Failure Summary") || !strings.Contains(string(markdown), "## Next Commands") {
		t.Fatalf("expected markdown failure summary with next commands, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Artifact Status Summary") || !strings.Contains(string(markdown), fmt.Sprintf("| missing | missing | 1 | %s |", missingPath)) {
		t.Fatalf("expected markdown failure summary with artifact status summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Severity Summary") || !strings.Contains(string(markdown), fmt.Sprintf("| failure | error | 3 | gate_failures, route_access_outcome | %s, %s |", junitPath, jsonPath)) {
		t.Fatalf("expected markdown failure summary with severity summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Artifact Summary") || !strings.Contains(string(markdown), fmt.Sprintf("| %s | markdown | parsed | 0 | true | 2 | 2 | `iah-", planPath)) {
		t.Fatalf("expected markdown failure summary with artifact summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Target Summary") || !strings.Contains(string(markdown), "| kind | target | findings | gate failures | artifacts | fingerprints | next command |") || !strings.Contains(string(markdown), fmt.Sprintf("| suite | scenarios/orders-suite.yaml | 1 | max_skipped | %s | isf-", jsonPath)) {
		t.Fatalf("expected markdown failure summary with target summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Gate Summary") || !strings.Contains(string(markdown), fmt.Sprintf("| max_skipped | 1 | scenarios/orders-suite.yaml | %s | `iket gateway identity-scenario explain-gate-failures 'scenarios/orders-suite.yaml' --format markdown` |", jsonPath)) {
		t.Fatalf("expected markdown failure summary with gate summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Finding Summary") || !strings.Contains(string(markdown), "| source | severity | finding | count | message | gate failures | artifacts | audit summaries | fingerprints | next command |") || !strings.Contains(string(markdown), fmt.Sprintf("| json | failure | gate_failures | 1 | gate failures: max_skipped | max_skipped | %s |", jsonPath)) {
		t.Fatalf("expected markdown failure summary with finding summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), expectedAuditSummaryFragment) || !strings.Contains(string(markdown), "authorization_policy_denied") {
		t.Fatalf("expected markdown finding summary to include route access audit rollup, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Findings") || !strings.Contains(string(markdown), "audit: outcome=denied") || !strings.Contains(string(markdown), expectedAuditSummaryFragment) {
		t.Fatalf("expected markdown failure findings to include route access audit summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "| fingerprints |") || !strings.Contains(string(markdown), "`isf-") {
		t.Fatalf("expected markdown failure summary to include fingerprints, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Command Summary") || !strings.Contains(string(markdown), "| reproduce | 3 | `iket gateway identity-scenario suite <selected-suite.yaml> --format markdown` |") {
		t.Fatalf("expected markdown failure summary with command summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Plan Commands") || !strings.Contains(string(markdown), "iket gateway identity-scenario list-suite") {
		t.Fatalf("expected markdown failure summary with plan commands, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Selection Summary") || !strings.Contains(string(markdown), "| suite | `scenarios/orders-suite.yaml` | 2 | 1 | 1 | 0 | `none` | orders selected=1; legacy skipped=1 | oidc selected=1; prod selected=1; legacy skipped=1 |") {
		t.Fatalf("expected markdown failure summary with selection summary, got:\n%s", string(markdown))
	}
	if !strings.Contains(string(markdown), "## Baseline Refresh Commands") || !strings.Contains(string(markdown), "Review live results before committing refreshed baselines") {
		t.Fatalf("expected markdown failure summary with baseline refresh commands, got:\n%s", string(markdown))
	}

	annotations, err := formatIdentityScenarioCIFailureReport(report, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport github annotations returned error: %v", err)
	}
	annotationText := string(annotations)
	for _, expected := range []string{
		fmt.Sprintf("::warning title=Iket identity artifact missing::artifact=%s source=missing status=missing", missingPath),
		fmt.Sprintf("::error file=scenarios/orders-reader.yaml,title=Iket identity route_access_outcome::artifact=%s | source=json | severity=failure | message=route_access_outcome expectation failed | audit=outcome=denied", jsonPath),
		expectedAuditSummaryFragment,
		"controls=strategy=main_jwt(oidc_jwt) authorization_policy=orders_access",
		fmt.Sprintf("::error file=scenarios/orders-suite.yaml,title=Iket identity gate_failures::artifact=%s | source=json | severity=failure | message=gate failures: max_skipped | gate_failures=max_skipped | next=iket gateway identity-scenario explain-gate-failures 'scenarios/orders-suite.yaml' --format markdown", jsonPath),
		fmt.Sprintf("::error title=Iket identity route_access_outcome::artifact=%s | source=junit | severity=failure | message=expected allowed | next=iket gateway identity-scenario suite <selected-suite.yaml> --format markdown", junitPath),
		"target_kind=scenario | target=scenarios/orders-reader.yaml | fingerprint=isf-",
		"target_kind=suite | target=scenarios/orders-suite.yaml | fingerprint=isf-",
		fmt.Sprintf("target_kind=artifact | target=%s | fingerprint=isf-", junitPath),
		fmt.Sprintf("target_kind=artifact target=%s fingerprint=iah-", missingPath),
	} {
		if !strings.Contains(annotationText, expected) {
			t.Fatalf("expected GitHub annotations to contain %q, got:\n%s", expected, annotationText)
		}
	}
	limitedAnnotationReport := report
	limitedAnnotationReport.AnnotationLimit = 2
	limitedAnnotations, err := formatIdentityScenarioCIFailureReport(limitedAnnotationReport, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport limited github annotations returned error: %v", err)
	}
	limitedAnnotationText := string(limitedAnnotations)
	if strings.Count(limitedAnnotationText, "::error ") != 2 {
		t.Fatalf("expected limited GitHub annotations to emit 2 detailed errors, got:\n%s", limitedAnnotationText)
	}
	if !strings.Contains(limitedAnnotationText, "::warning title=Iket identity annotations truncated::annotation_limit=2 emitted_findings=2 omitted_findings=1 failure_count=3") {
		t.Fatalf("expected limited GitHub annotations to include truncation warning, got:\n%s", limitedAnnotationText)
	}
	if !strings.Contains(limitedAnnotationText, "omitted_errors=1") {
		t.Fatalf("expected limited GitHub annotations to include omitted error count, got:\n%s", limitedAnnotationText)
	}

	sarifReport := report
	sarifReport.SARIFRunID = "orders-identity"
	sarifBytes, err := formatIdentityScenarioCIFailureReport(sarifReport, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport sarif returned error: %v", err)
	}
	sarif := string(sarifBytes)
	for _, expected := range []string{
		`"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`,
		`"artifacts": [`,
		`"automationDetails": {`,
		`"analysisTarget"`,
		`"baseline_refresh_command_count": 2`,
		`"category": "identity-scenario-ci-failure"`,
		`"defaultConfiguration": {`,
		`"finding_count": 2`,
		`"fullDescription": {`,
		`"helpUri": "https://iket-gateway.github.io/docs/identity-federation/#ci-failure-sarif"`,
		`"id": "orders-identity"`,
		`"kind": "artifact_health"`,
		`"kind": "finding"`,
		`"kind": "run_scenario"`,
		`"plan_command_count": 2`,
		`"precision": "high"`,
		`"properties": {`,
		`"remediation": {`,
		`"selection_summary": true`,
		`"shortDescription": {`,
		`"source": "missing"`,
		`"status": "missing"`,
		`"tags": [`,
		`"artifactHealthFingerprint": "iah-`,
		`"authorization"`,
		`"regression"`,
		`"artifact_count": 4`,
		`"audit_summary": "outcome=denied; reason=authorization_policy_denied; authenticated=true; route=path=/orders service_name=orders methods=GET; principal=source=jwt subject=user-123 tenant=beta scopes=orders.read`,
		`"failure_count": 3`,
		`"index": 3`,
		`"index": 2`,
		`"iket_status": "failed"`,
		`"iket_success": false`,
		`"missing_artifact_count": 1`,
		`"parsed_artifact_count": 3`,
		`"sarif_run_id": "orders-identity"`,
		`"summary_only": false`,
		`"name": "iket identity-scenario explain-ci-failure"`,
		`"ruleId": "identity-scenario.ci-failure.artifact-missing"`,
		`"ruleId": "identity-scenario.ci-failure.failure"`,
		`"level": "error"`,
		`"partialFingerprints": {`,
		`"primaryLocationLineHash": "isf-`,
		`"relatedLocations": [`,
		`"commands": [`,
		`"command": "iket gateway identity-scenario run 'scenarios/orders-reader.yaml' --format markdown"`,
		`"description": "Local command to reproduce or explain this CI finding."`,
		`"id": 1`,
		`"target": "scenarios/orders-reader.yaml"`,
		`"target_kind": "scenario"`,
		`"text": "originating CI artifact"`,
		fmt.Sprintf(`"uri": "%s"`, missingPath),
		fmt.Sprintf(`"uri": "%s"`, jsonPath),
		`"uri": "scenarios/orders-reader.yaml"`,
		`"uri": "scenarios/orders-suite.yaml"`,
		`"fingerprint": "iah-`,
		`"fingerprint": "isf-`,
		`"gate_failures": [`,
		`"reproduce_command": "iket gateway identity-scenario run 'scenarios/orders-reader.yaml' --format markdown"`,
	} {
		if !strings.Contains(sarif, expected) {
			t.Fatalf("expected SARIF output to contain %q, got:\n%s", expected, sarif)
		}
	}

	summaryOnlyReport := report
	summaryOnlyReport.SummaryOnly = true
	summaryMarkdown, err := formatIdentityScenarioCIFailureReport(summaryOnlyReport, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport summary-only markdown returned error: %v", err)
	}
	for _, expected := range []string{"## Artifact Status Summary", "## Severity Summary", "## Artifact Summary", "## Target Summary", "## Gate Summary", "## Finding Summary", "## Command Summary", "Summary-only report: detailed findings and command lists omitted."} {
		if !strings.Contains(string(summaryMarkdown), expected) {
			t.Fatalf("expected summary-only markdown to contain %q, got:\n%s", expected, string(summaryMarkdown))
		}
	}
	for _, unexpected := range []string{"## Findings", "## Next Commands", "## Plan Commands", "## Baseline Refresh Commands"} {
		if strings.Contains(string(summaryMarkdown), unexpected) {
			t.Fatalf("expected summary-only markdown to omit %q, got:\n%s", unexpected, string(summaryMarkdown))
		}
	}
	summaryJSON, err := formatIdentityScenarioCIFailureReport(summaryOnlyReport, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport summary-only json returned error: %v", err)
	}
	if !strings.Contains(string(summaryJSON), `"summary_only": true`) || !strings.Contains(string(summaryJSON), `"artifact_status_summaries"`) || !strings.Contains(string(summaryJSON), `"severity_summaries"`) || !strings.Contains(string(summaryJSON), `"finding_summaries"`) {
		t.Fatalf("expected summary-only json to keep summary fields, got:\n%s", string(summaryJSON))
	}
	for _, unexpected := range []string{"\n  \"findings\"", "\n  \"next_commands\"", "\n  \"plan_commands\"", "\n  \"baseline_refresh_commands\""} {
		if strings.Contains(string(summaryJSON), unexpected) {
			t.Fatalf("expected summary-only json to omit %q, got:\n%s", unexpected, string(summaryJSON))
		}
	}
	summaryAnnotations, err := formatIdentityScenarioCIFailureReport(summaryOnlyReport, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport summary-only github annotations returned error: %v", err)
	}
	if !strings.Contains(string(summaryAnnotations), "Iket identity scenario CI failed") || !strings.Contains(string(summaryAnnotations), "failure_count=3") {
		t.Fatalf("expected summary-only github annotations to include compact failure count, got:\n%s", string(summaryAnnotations))
	}
	if !strings.Contains(string(summaryAnnotations), "errors=3") {
		t.Fatalf("expected summary-only github annotations to include severity counts, got:\n%s", string(summaryAnnotations))
	}
	if strings.Contains(string(summaryAnnotations), "route_access_outcome") {
		t.Fatalf("expected summary-only github annotations to omit detailed findings, got:\n%s", string(summaryAnnotations))
	}
	summarySARIFBytes, err := formatIdentityScenarioCIFailureReport(summaryOnlyReport, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport summary-only sarif returned error: %v", err)
	}
	summarySARIF := string(summarySARIFBytes)
	if !strings.Contains(summarySARIF, `"ruleId": "identity-scenario.ci-failure.summary"`) || !strings.Contains(summarySARIF, `"failure_count": 3`) || !strings.Contains(summarySARIF, `"summary_only": true`) || !strings.Contains(summarySARIF, `"level": "error"`) {
		t.Fatalf("expected summary-only SARIF to include compact summary result, got:\n%s", summarySARIF)
	}
	if strings.Contains(summarySARIF, `"ruleId": "identity-scenario.ci-failure.failure"`) || strings.Contains(summarySARIF, "route_access_outcome expectation failed") {
		t.Fatalf("expected summary-only SARIF to omit detailed findings, got:\n%s", summarySARIF)
	}
	if _, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{SARIFRunID: "orders\nidentity"}); err == nil || !strings.Contains(err.Error(), "--sarif-run-id") {
		t.Fatalf("expected SARIF run id validation error, got %v", err)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersByFingerprint(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "orders-suite.json")
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"],
  "scenarios": [
    {
      "name": "orders-reader",
      "scenario_file": "scenarios/orders-reader.yaml",
      "success": false,
      "expectation_results": [
        {"field": "route_access_outcome", "expected": "allowed", "actual": "denied", "success": false}
      ]
    }
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected unfiltered report to include 2 findings, got %#v", report.Findings)
	}
	gateFingerprint := ""
	routeFingerprint := ""
	for _, finding := range report.Findings {
		switch {
		case len(finding.GateFailures) > 0:
			gateFingerprint = finding.Fingerprint
		case finding.Name == "route_access_outcome":
			routeFingerprint = finding.Fingerprint
		}
	}
	if !strings.HasPrefix(gateFingerprint, "isf-") || !strings.HasPrefix(routeFingerprint, "isf-") {
		t.Fatalf("expected gate and route fingerprints, got gate=%q route=%q findings=%#v", gateFingerprint, routeFingerprint, report.Findings)
	}

	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Fingerprints: []string{" " + strings.ToUpper(gateFingerprint) + " , " + gateFingerprint + " "},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures filtered returned error: %v", err)
	}
	if filtered.Success || filtered.Status != "failed" || filtered.FailureCount != 1 || len(filtered.Findings) != 1 {
		t.Fatalf("expected filtered report to contain one blocking finding, got %#v", filtered)
	}
	if len(filtered.FingerprintFilters) != 1 || filtered.FingerprintFilters[0] != gateFingerprint {
		t.Fatalf("expected normalized fingerprint filter, got %#v", filtered.FingerprintFilters)
	}
	if filtered.Findings[0].Fingerprint != gateFingerprint || filtered.Findings[0].Name != "orders-suite" {
		t.Fatalf("expected only gate finding after filtering, got %#v", filtered.Findings)
	}
	if len(filtered.NextCommands) != 1 || !strings.Contains(filtered.NextCommands[0], "explain-gate-failures") {
		t.Fatalf("expected filtered next commands to include only gate reproduction, got %#v", filtered.NextCommands)
	}
	if len(filtered.ArtifactSummaries) != 1 || filtered.ArtifactSummaries[0].FindingCount != 1 {
		t.Fatalf("expected artifact finding count to reflect filtered findings, got %#v", filtered.ArtifactSummaries)
	}
	if len(filtered.SeveritySummaries) != 1 || filtered.SeveritySummaries[0].Count != 1 {
		t.Fatalf("expected filtered severity summary, got %#v", filtered.SeveritySummaries)
	}
	if len(filtered.FindingSummaries) != 1 || len(filtered.FindingSummaries[0].Fingerprints) != 1 || filtered.FindingSummaries[0].Fingerprints[0] != gateFingerprint {
		t.Fatalf("expected filtered finding summary with gate fingerprint, got %#v", filtered.FindingSummaries)
	}
	if len(filtered.TargetSummaries) != 1 || len(filtered.TargetSummaries[0].Fingerprints) != 1 || filtered.TargetSummaries[0].Fingerprints[0] != gateFingerprint {
		t.Fatalf("expected filtered target summary with gate fingerprint, got %#v", filtered.TargetSummaries)
	}
	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "fingerprint_filters: "+gateFingerprint) || strings.Contains(text, routeFingerprint) {
		t.Fatalf("expected text report to show only filtered fingerprint, got:\n%s", text)
	}
	markdown, err := formatIdentityScenarioCIFailureReport(filtered, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport filtered markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "- fingerprint_filters: `"+gateFingerprint+"`") || strings.Contains(string(markdown), "route_access_outcome expectation failed") {
		t.Fatalf("expected markdown report to show only filtered finding, got:\n%s", string(markdown))
	}
	jsonData, err := formatIdentityScenarioCIFailureReport(filtered, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport filtered json returned error: %v", err)
	}
	if !strings.Contains(string(jsonData), `"fingerprint_filters"`) || !strings.Contains(string(jsonData), gateFingerprint) || strings.Contains(string(jsonData), routeFingerprint) {
		t.Fatalf("expected json report to include only filtered fingerprint, got:\n%s", string(jsonData))
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport filtered annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "fingerprint="+gateFingerprint) || strings.Contains(string(annotations), routeFingerprint) {
		t.Fatalf("expected filtered annotations to include only gate fingerprint, got:\n%s", string(annotations))
	}

	unmatched, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Fingerprints: []string{"isf-no-match"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unmatched filter returned error: %v", err)
	}
	if !unmatched.Success || unmatched.Status != "passed" || unmatched.FailureCount != 0 || len(unmatched.Findings) != 0 || len(unmatched.NextCommands) != 0 {
		t.Fatalf("expected unmatched fingerprint filter to produce an empty successful drilldown, got %#v", unmatched)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersByArtifactHealthFingerprint(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "orders-suite.json")
	missingPath := filepath.Join(root, "orders-live.md")
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{jsonPath, missingPath}, identityScenarioCIFailureOptions{IgnoreMissing: true})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	missingFingerprint := ""
	for _, summary := range report.ArtifactSummaries {
		if summary.Artifact == missingPath {
			missingFingerprint = identityScenarioCIFailureArtifactHealthFingerprintValue(summary)
		}
	}
	if !strings.HasPrefix(missingFingerprint, "iah-") {
		t.Fatalf("expected missing artifact health fingerprint, got %q from %#v", missingFingerprint, report.ArtifactSummaries)
	}

	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath, missingPath}, identityScenarioCIFailureOptions{
		IgnoreMissing: true,
		Fingerprints:  []string{strings.ToUpper(missingFingerprint)},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures artifact-health filtered returned error: %v", err)
	}
	if !filtered.Success || filtered.Status != "passed" || filtered.FailureCount != 0 || len(filtered.Findings) != 0 || len(filtered.NextCommands) != 0 {
		t.Fatalf("expected artifact-health fingerprint drilldown to keep findings empty and advisory, got %#v", filtered)
	}
	if len(filtered.FingerprintFilters) != 1 || filtered.FingerprintFilters[0] != missingFingerprint {
		t.Fatalf("expected normalized artifact-health fingerprint filter, got %#v", filtered.FingerprintFilters)
	}
	if len(filtered.MissingArtifacts) != 1 || filtered.MissingArtifacts[0] != missingPath || len(filtered.ArtifactSummaries) != 1 {
		t.Fatalf("expected only matching missing artifact context, got missing=%#v summaries=%#v", filtered.MissingArtifacts, filtered.ArtifactSummaries)
	}
	if filtered.ArtifactSummaries[0].Artifact != missingPath || filtered.ArtifactSummaries[0].Status != "missing" || filtered.ArtifactSummaries[0].Fingerprint != missingFingerprint {
		t.Fatalf("expected filtered artifact summary to carry missing health fingerprint, got %#v", filtered.ArtifactSummaries[0])
	}
	if len(filtered.ArtifactStatusSummaries) != 1 || filtered.ArtifactStatusSummaries[0].Status != "missing" || filtered.ArtifactStatusSummaries[0].Artifacts[0] != missingPath {
		t.Fatalf("expected filtered artifact status summary for missing artifact, got %#v", filtered.ArtifactStatusSummaries)
	}

	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "fingerprint="+missingFingerprint) || !strings.Contains(text, missingPath) || strings.Contains(text, jsonPath) {
		t.Fatalf("expected text drilldown to include only matching artifact-health fingerprint, got:\n%s", text)
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport filtered annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "fingerprint="+missingFingerprint) || !strings.Contains(string(annotations), "target_kind=artifact") || strings.Contains(string(annotations), jsonPath) {
		t.Fatalf("expected filtered annotations to include only artifact-health fingerprint, got:\n%s", string(annotations))
	}
	sarifBytes, err := formatIdentityScenarioCIFailureReport(filtered, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport filtered sarif returned error: %v", err)
	}
	sarif := string(sarifBytes)
	if !strings.Contains(sarif, `"artifactHealthFingerprint": "`+missingFingerprint+`"`) || !strings.Contains(sarif, `"ruleId": "identity-scenario.ci-failure.artifact-missing"`) || strings.Contains(sarif, jsonPath) {
		t.Fatalf("expected filtered SARIF to include only matching artifact-health result, got:\n%s", sarif)
	}

	unmatched, err := explainIdentityScenarioCIFailures([]string{jsonPath, missingPath}, identityScenarioCIFailureOptions{
		IgnoreMissing: true,
		Fingerprints:  []string{"iah-no-match"},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unmatched artifact-health filter returned error: %v", err)
	}
	if !unmatched.Success || unmatched.Status != "passed" || len(unmatched.Findings) != 0 || len(unmatched.ArtifactSummaries) != 0 || len(unmatched.MissingArtifacts) != 0 {
		t.Fatalf("expected unmatched artifact-health fingerprint to produce an empty drilldown, got %#v", unmatched)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersByAuditSummary(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "orders-suite.json")
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"],
  "scenarios": [
    {
      "name": "orders-reader",
      "scenario_file": "scenarios/orders-reader.yaml",
      "success": false,
      "report": {
        "route_access_audit": {
          "outcome": "denied",
          "reason": "authorization_policy_denied",
          "authenticated": true,
          "route": {
            "path": "/orders",
            "methods": ["GET"],
            "service_name": "orders"
          },
          "controls": {
            "strategy_name": "main_jwt",
            "strategy_type": "oidc_jwt",
            "authorization_policy": "orders_access"
          },
          "principal": {
            "source": "jwt",
            "subject": "user-123",
            "tenant": "beta",
            "scopes": ["orders.read"]
          },
          "requirements": ["authorization policy orders_access"],
          "notes": ["authorization_policy denial reason: tenant_mismatch"]
        }
      },
      "expectation_results": [
        {"field": "route_access_outcome", "expected": "allowed", "actual": "denied", "success": false}
      ]
    }
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected unfiltered report to include gate and route findings, got %#v", report.Findings)
	}
	gateFingerprint := ""
	routeFingerprint := ""
	for _, finding := range report.Findings {
		switch {
		case len(finding.GateFailures) > 0:
			gateFingerprint = finding.Fingerprint
		case finding.Name == "route_access_outcome":
			routeFingerprint = finding.Fingerprint
		}
	}
	if !strings.HasPrefix(gateFingerprint, "isf-") || !strings.HasPrefix(routeFingerprint, "isf-") {
		t.Fatalf("expected gate and route fingerprints, got gate=%q route=%q findings=%#v", gateFingerprint, routeFingerprint, report.Findings)
	}

	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Audits: []string{" TENANT=Beta , tenant=beta "},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures audit filtered returned error: %v", err)
	}
	if filtered.Success || filtered.Status != "failed" || filtered.FailureCount != 1 || len(filtered.Findings) != 1 {
		t.Fatalf("expected audit filtered report to contain one blocking finding, got %#v", filtered)
	}
	if len(filtered.AuditFilters) != 1 || filtered.AuditFilters[0] != "tenant=beta" {
		t.Fatalf("expected normalized audit filter, got %#v", filtered.AuditFilters)
	}
	if filtered.Findings[0].Fingerprint != routeFingerprint || filtered.Findings[0].AuditSummary == "" || strings.Contains(filtered.Findings[0].AuditSummary, "max_skipped") {
		t.Fatalf("expected only audited route finding after filtering, got %#v", filtered.Findings)
	}
	if len(filtered.NextCommands) != 1 || !strings.Contains(filtered.NextCommands[0], "identity-scenario run") {
		t.Fatalf("expected audit filtered next commands to include scenario reproduction, got %#v", filtered.NextCommands)
	}
	if len(filtered.ArtifactSummaries) != 1 || filtered.ArtifactSummaries[0].FindingCount != 1 {
		t.Fatalf("expected artifact finding count to reflect audit-filtered findings, got %#v", filtered.ArtifactSummaries)
	}
	if len(filtered.FindingSummaries) != 1 || filtered.FindingSummaries[0].Finding != "route_access_outcome" || filtered.FindingSummaries[0].Fingerprints[0] != routeFingerprint {
		t.Fatalf("expected audit filtered finding summary with route fingerprint, got %#v", filtered.FindingSummaries)
	}
	if len(filtered.FindingSummaries[0].AuditSummaries) != 1 || !strings.Contains(filtered.FindingSummaries[0].AuditSummaries[0], "tenant=beta") {
		t.Fatalf("expected audit filtered finding summary to keep audit summary, got %#v", filtered.FindingSummaries)
	}
	if len(filtered.TargetSummaries) != 1 || filtered.TargetSummaries[0].Kind != "scenario" || filtered.TargetSummaries[0].Target != "scenarios/orders-reader.yaml" {
		t.Fatalf("expected audit filtered target summary for scenario, got %#v", filtered.TargetSummaries)
	}

	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "audit_filters: tenant=beta") || !strings.Contains(text, "audit: outcome=denied") || strings.Contains(text, gateFingerprint) {
		t.Fatalf("expected text report to show only audit-filtered finding, got:\n%s", text)
	}
	markdown, err := formatIdentityScenarioCIFailureReport(filtered, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport audit filtered markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "- audit_filters: `tenant=beta`") || !strings.Contains(string(markdown), "audit: outcome=denied") || strings.Contains(string(markdown), "gate failures: max_skipped") {
		t.Fatalf("expected markdown report to show only audit-filtered finding, got:\n%s", string(markdown))
	}
	jsonData, err := formatIdentityScenarioCIFailureReport(filtered, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport audit filtered json returned error: %v", err)
	}
	if !strings.Contains(string(jsonData), `"audit_filters"`) || !strings.Contains(string(jsonData), `"tenant=beta"`) || !strings.Contains(string(jsonData), routeFingerprint) || strings.Contains(string(jsonData), gateFingerprint) {
		t.Fatalf("expected json report to include only audit-filtered finding, got:\n%s", string(jsonData))
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport audit filtered annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "audit=outcome=denied") || !strings.Contains(string(annotations), "fingerprint="+routeFingerprint) || strings.Contains(string(annotations), gateFingerprint) {
		t.Fatalf("expected audit-filtered annotations to include only route fingerprint, got:\n%s", string(annotations))
	}
	sarifData, err := formatIdentityScenarioCIFailureReport(filtered, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport audit filtered sarif returned error: %v", err)
	}
	sarif := string(sarifData)
	if !strings.Contains(sarif, `"audit_filters": [`) || !strings.Contains(sarif, `"tenant=beta"`) || !strings.Contains(sarif, `"audit_summary": "outcome=denied`) || !strings.Contains(sarif, routeFingerprint) || strings.Contains(sarif, gateFingerprint) {
		t.Fatalf("expected audit-filtered SARIF to include only route finding, got:\n%s", sarif)
	}

	unmatched, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Audits: []string{"tenant=gamma"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unmatched audit filter returned error: %v", err)
	}
	if !unmatched.Success || unmatched.Status != "passed" || unmatched.FailureCount != 0 || len(unmatched.Findings) != 0 || len(unmatched.NextCommands) != 0 {
		t.Fatalf("expected unmatched audit filter to produce an empty successful drilldown, got %#v", unmatched)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersByArtifactTarget(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "orders-suite.json")
	missingPath := filepath.Join(root, "orders-live.md")
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath, missingPath}, identityScenarioCIFailureOptions{
		IgnoreMissing: true,
		Targets:       []string{" artifact:" + missingPath + " , artifact:" + missingPath + " "},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures artifact-target filtered returned error: %v", err)
	}
	if !filtered.Success || filtered.Status != "passed" || filtered.FailureCount != 0 || len(filtered.Findings) != 0 || len(filtered.NextCommands) != 0 {
		t.Fatalf("expected artifact-target drilldown to keep findings empty and advisory, got %#v", filtered)
	}
	if len(filtered.TargetFilters) != 1 || filtered.TargetFilters[0] != "artifact:"+missingPath {
		t.Fatalf("expected normalized artifact target filter, got %#v", filtered.TargetFilters)
	}
	if len(filtered.MissingArtifacts) != 1 || filtered.MissingArtifacts[0] != missingPath || len(filtered.ArtifactSummaries) != 1 {
		t.Fatalf("expected only matching missing artifact target context, got missing=%#v summaries=%#v", filtered.MissingArtifacts, filtered.ArtifactSummaries)
	}
	missingFingerprint := identityScenarioCIFailureArtifactHealthFingerprintValue(filtered.ArtifactSummaries[0])
	if filtered.ArtifactSummaries[0].Artifact != missingPath || filtered.ArtifactSummaries[0].Status != "missing" || !strings.HasPrefix(missingFingerprint, "iah-") {
		t.Fatalf("expected filtered artifact target summary to carry missing health fingerprint, got %#v", filtered.ArtifactSummaries[0])
	}

	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "target_filters: artifact:"+missingPath) || !strings.Contains(text, "fingerprint="+missingFingerprint) || strings.Contains(text, jsonPath) {
		t.Fatalf("expected text drilldown to include only matching artifact target, got:\n%s", text)
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport artifact-target annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "target_kind=artifact") || !strings.Contains(string(annotations), "target="+missingPath) || !strings.Contains(string(annotations), "fingerprint="+missingFingerprint) || strings.Contains(string(annotations), jsonPath) {
		t.Fatalf("expected filtered annotations to include only artifact target, got:\n%s", string(annotations))
	}
	sarifBytes, err := formatIdentityScenarioCIFailureReport(filtered, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport artifact-target sarif returned error: %v", err)
	}
	sarif := string(sarifBytes)
	if !strings.Contains(sarif, `"target_filters": [`) || !strings.Contains(sarif, `"artifact:`+missingPath+`"`) || !strings.Contains(sarif, `"artifactHealthFingerprint": "`+missingFingerprint+`"`) || strings.Contains(sarif, jsonPath) {
		t.Fatalf("expected filtered SARIF to include only matching artifact target, got:\n%s", sarif)
	}

	unprefixed, err := explainIdentityScenarioCIFailures([]string{jsonPath, missingPath}, identityScenarioCIFailureOptions{
		IgnoreMissing: true,
		Targets:       []string{missingPath},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unprefixed artifact-target filtered returned error: %v", err)
	}
	if len(unprefixed.ArtifactSummaries) != 1 || unprefixed.ArtifactSummaries[0].Artifact != missingPath || len(unprefixed.MissingArtifacts) != 1 {
		t.Fatalf("expected unprefixed artifact target to match missing artifact, got %#v", unprefixed)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersByTarget(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "orders-suite.json")
	jsonReport := `{
  "name": "orders-suite",
  "suite_file": "scenarios/orders-suite.yaml",
  "success": false,
  "gate_failures": ["max_skipped"],
  "scenarios": [
    {
      "name": "orders-reader",
      "scenario_file": "scenarios/orders-reader.yaml",
      "success": false,
      "expectation_results": [
        {"field": "route_access_outcome", "expected": "allowed", "actual": "denied", "success": false}
      ]
    }
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	gateFingerprint := ""
	routeFingerprint := ""
	for _, finding := range report.Findings {
		switch {
		case len(finding.GateFailures) > 0:
			gateFingerprint = finding.Fingerprint
		case finding.Name == "route_access_outcome":
			routeFingerprint = finding.Fingerprint
		}
	}
	if !strings.HasPrefix(gateFingerprint, "isf-") || !strings.HasPrefix(routeFingerprint, "isf-") {
		t.Fatalf("expected gate and route fingerprints, got gate=%q route=%q findings=%#v", gateFingerprint, routeFingerprint, report.Findings)
	}

	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Targets: []string{" scenario:scenarios/orders-reader.yaml , scenario:scenarios/orders-reader.yaml "},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures target filtered returned error: %v", err)
	}
	if filtered.Success || filtered.Status != "failed" || filtered.FailureCount != 1 || len(filtered.Findings) != 1 {
		t.Fatalf("expected target filtered report to contain one blocking finding, got %#v", filtered)
	}
	if len(filtered.TargetFilters) != 1 || filtered.TargetFilters[0] != "scenario:scenarios/orders-reader.yaml" {
		t.Fatalf("expected normalized target filter, got %#v", filtered.TargetFilters)
	}
	if filtered.Findings[0].Fingerprint != routeFingerprint || filtered.Findings[0].ScenarioFile != "scenarios/orders-reader.yaml" {
		t.Fatalf("expected only scenario finding after target filtering, got %#v", filtered.Findings)
	}
	if len(filtered.NextCommands) != 1 || !strings.Contains(filtered.NextCommands[0], "identity-scenario run") {
		t.Fatalf("expected filtered next commands to include only scenario reproduction, got %#v", filtered.NextCommands)
	}
	if len(filtered.ArtifactSummaries) != 1 || filtered.ArtifactSummaries[0].FindingCount != 1 {
		t.Fatalf("expected artifact finding count to reflect target-filtered findings, got %#v", filtered.ArtifactSummaries)
	}
	if len(filtered.TargetSummaries) != 1 || filtered.TargetSummaries[0].Kind != "scenario" || filtered.TargetSummaries[0].Target != "scenarios/orders-reader.yaml" || len(filtered.TargetSummaries[0].Fingerprints) != 1 || filtered.TargetSummaries[0].Fingerprints[0] != routeFingerprint {
		t.Fatalf("expected filtered target summary with scenario fingerprint, got %#v", filtered.TargetSummaries)
	}
	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "target_filters: scenario:scenarios/orders-reader.yaml") || strings.Contains(text, gateFingerprint) {
		t.Fatalf("expected text report to show only target-filtered finding, got:\n%s", text)
	}
	markdown, err := formatIdentityScenarioCIFailureReport(filtered, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport target filtered markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "- target_filters: `scenario:scenarios/orders-reader.yaml`") || strings.Contains(string(markdown), "gate failures: max_skipped") {
		t.Fatalf("expected markdown report to show only target-filtered finding, got:\n%s", string(markdown))
	}
	jsonData, err := formatIdentityScenarioCIFailureReport(filtered, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport target filtered json returned error: %v", err)
	}
	if !strings.Contains(string(jsonData), `"target_filters"`) || !strings.Contains(string(jsonData), routeFingerprint) || strings.Contains(string(jsonData), gateFingerprint) {
		t.Fatalf("expected json report to include only target-filtered fingerprint, got:\n%s", string(jsonData))
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport target filtered annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "fingerprint="+routeFingerprint) || strings.Contains(string(annotations), gateFingerprint) {
		t.Fatalf("expected target-filtered annotations to include only scenario fingerprint, got:\n%s", string(annotations))
	}

	unprefixed, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Targets: []string{"scenarios/orders-suite.yaml"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unprefixed target filter returned error: %v", err)
	}
	if unprefixed.FailureCount != 1 || len(unprefixed.Findings) != 1 || unprefixed.Findings[0].Fingerprint != gateFingerprint {
		t.Fatalf("expected unprefixed target filter to match suite finding, got %#v", unprefixed)
	}
	combined, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Fingerprints: []string{gateFingerprint},
		Targets:      []string{"scenario:scenarios/orders-reader.yaml"},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures combined filters returned error: %v", err)
	}
	if !combined.Success || combined.Status != "passed" || combined.FailureCount != 0 || len(combined.Findings) != 0 || len(combined.NextCommands) != 0 {
		t.Fatalf("expected fingerprint and target filters to compose, got %#v", combined)
	}
	unmatched, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Targets: []string{"scenario:no-match.yaml"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unmatched target filter returned error: %v", err)
	}
	if !unmatched.Success || unmatched.Status != "passed" || unmatched.FailureCount != 0 || len(unmatched.Findings) != 0 || len(unmatched.NextCommands) != 0 {
		t.Fatalf("expected unmatched target filter to produce an empty successful drilldown, got %#v", unmatched)
	}
}

func TestExplainIdentityScenarioCIFailuresFiltersBySeverity(t *testing.T) {
	root := t.TempDir()
	jsonPath := filepath.Join(root, "suite-diff-pack.json")
	jsonReport := `{
  "name": "identity-migration-pack",
  "suite_file": "scenarios/orders-suite.yaml",
  "cases": [
    {"name": "orders-warning", "outcome": "warning", "message": "reviewed migration drift"},
    {"name": "orders-failed", "outcome": "failed", "message": "unexpected migration drift"}
  ]
}
`
	if err := os.WriteFile(jsonPath, []byte(jsonReport), 0644); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected unfiltered report to include 2 findings, got %#v", report.Findings)
	}
	warningFingerprint := ""
	failureFingerprint := ""
	for _, finding := range report.Findings {
		switch identityScenarioCIFailureCanonicalSeverity(finding.Severity) {
		case "warning":
			warningFingerprint = finding.Fingerprint
		case "failure":
			failureFingerprint = finding.Fingerprint
		}
	}
	if !strings.HasPrefix(warningFingerprint, "isf-") || !strings.HasPrefix(failureFingerprint, "isf-") {
		t.Fatalf("expected warning and failure fingerprints, got warning=%q failure=%q findings=%#v", warningFingerprint, failureFingerprint, report.Findings)
	}

	filtered, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Severities: []string{" WARN , warning "},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures severity filtered returned error: %v", err)
	}
	if filtered.Success || filtered.Status != "failed" || filtered.FailureCount != 1 || len(filtered.Findings) != 1 {
		t.Fatalf("expected severity filtered report to contain one warning finding, got %#v", filtered)
	}
	if len(filtered.SeverityFilters) != 1 || filtered.SeverityFilters[0] != "warning" {
		t.Fatalf("expected normalized severity filter, got %#v", filtered.SeverityFilters)
	}
	if filtered.Findings[0].Fingerprint != warningFingerprint || identityScenarioCIFailureCanonicalSeverity(filtered.Findings[0].Severity) != "warning" {
		t.Fatalf("expected only warning finding after severity filtering, got %#v", filtered.Findings)
	}
	if len(filtered.NextCommands) != 1 || !strings.Contains(filtered.NextCommands[0], "identity-scenario suite") {
		t.Fatalf("expected filtered next commands to include suite reproduction, got %#v", filtered.NextCommands)
	}
	if len(filtered.ArtifactSummaries) != 1 || filtered.ArtifactSummaries[0].FindingCount != 1 {
		t.Fatalf("expected artifact finding count to reflect severity-filtered findings, got %#v", filtered.ArtifactSummaries)
	}
	if len(filtered.SeveritySummaries) != 1 || filtered.SeveritySummaries[0].Severity != "warning" || filtered.SeveritySummaries[0].Count != 1 {
		t.Fatalf("expected filtered warning severity summary, got %#v", filtered.SeveritySummaries)
	}
	text := renderIdentityScenarioCIFailureText(filtered)
	if !strings.Contains(text, "severity_filters: warning") || strings.Contains(text, failureFingerprint) {
		t.Fatalf("expected text report to show only severity-filtered warning, got:\n%s", text)
	}
	markdown, err := formatIdentityScenarioCIFailureReport(filtered, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport severity filtered markdown returned error: %v", err)
	}
	if !strings.Contains(string(markdown), "- severity_filters: `warning`") || strings.Contains(string(markdown), "unexpected migration drift") {
		t.Fatalf("expected markdown report to show only severity-filtered warning, got:\n%s", string(markdown))
	}
	jsonData, err := formatIdentityScenarioCIFailureReport(filtered, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport severity filtered json returned error: %v", err)
	}
	if !strings.Contains(string(jsonData), `"severity_filters"`) || !strings.Contains(string(jsonData), warningFingerprint) || strings.Contains(string(jsonData), failureFingerprint) {
		t.Fatalf("expected json report to include only severity-filtered warning, got:\n%s", string(jsonData))
	}
	annotations, err := formatIdentityScenarioCIFailureReport(filtered, "github-annotations")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport severity filtered annotations returned error: %v", err)
	}
	if !strings.Contains(string(annotations), "::warning ") || !strings.Contains(string(annotations), "fingerprint="+warningFingerprint) || strings.Contains(string(annotations), failureFingerprint) {
		t.Fatalf("expected severity-filtered annotations to include only warning fingerprint, got:\n%s", string(annotations))
	}
	sarifData, err := formatIdentityScenarioCIFailureReport(filtered, "sarif")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport severity filtered sarif returned error: %v", err)
	}
	sarif := string(sarifData)
	if !strings.Contains(sarif, `"ruleId": "identity-scenario.ci-failure.warning"`) || !strings.Contains(sarif, `"level": "warning"`) || !strings.Contains(sarif, warningFingerprint) || strings.Contains(sarif, failureFingerprint) {
		t.Fatalf("expected severity-filtered SARIF to include only warning finding, got:\n%s", sarif)
	}

	failureFiltered, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Severities: []string{"error"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures error severity filter returned error: %v", err)
	}
	if failureFiltered.FailureCount != 1 || len(failureFiltered.Findings) != 1 || failureFiltered.Findings[0].Fingerprint != failureFingerprint || failureFiltered.SeverityFilters[0] != "failure" {
		t.Fatalf("expected error alias to match failure finding, got %#v", failureFiltered)
	}
	combined, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{
		Fingerprints: []string{failureFingerprint},
		Severities:   []string{"warning"},
	})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures combined severity/fingerprint filters returned error: %v", err)
	}
	if !combined.Success || combined.Status != "passed" || combined.FailureCount != 0 || len(combined.Findings) != 0 || len(combined.NextCommands) != 0 {
		t.Fatalf("expected severity and fingerprint filters to compose, got %#v", combined)
	}
	unmatched, err := explainIdentityScenarioCIFailures([]string{jsonPath}, identityScenarioCIFailureOptions{Severities: []string{"notice"}})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures unmatched severity filter returned error: %v", err)
	}
	if !unmatched.Success || unmatched.Status != "passed" || unmatched.FailureCount != 0 || len(unmatched.Findings) != 0 || len(unmatched.NextCommands) != 0 {
		t.Fatalf("expected unmatched severity filter to produce an empty successful drilldown, got %#v", unmatched)
	}
}

func TestIdentityScenarioCIFailureGitHubAnnotationEscaping(t *testing.T) {
	report := identityScenarioCIFailureReport{
		Findings: []identityScenarioCIFailureFinding{
			{
				Artifact:         "reports/artifact%name\n.xml",
				Source:           "junit",
				Severity:         "failure",
				Name:             "policy: denied, 100%",
				Message:          "line1\nline2 100%",
				ScenarioFile:     "scenarios/orders,reader.yaml",
				ReproduceCommand: "iket gateway identity-scenario run 'scenarios/orders,reader.yaml' --format markdown",
			},
		},
	}
	annotations := renderIdentityScenarioCIFailureGitHubAnnotations(report)
	expected := fmt.Sprintf("::error file=scenarios/orders%%2Creader.yaml,title=Iket identity policy%%3A denied%%2C 100%%25::artifact=reports/artifact%%25name%%0A.xml | source=junit | severity=failure | message=line1 line2 100%%25 | next=iket gateway identity-scenario run 'scenarios/orders,reader.yaml' --format markdown | target_kind=scenario | target=scenarios/orders,reader.yaml | fingerprint=%s\n", identityScenarioCIFailureFindingFingerprint(report.Findings[0]))
	if annotations != expected {
		t.Fatalf("expected escaped github annotation %q, got %q", expected, annotations)
	}
}

func TestIdentityScenarioCIFailureGitHubAnnotationSeverityLevels(t *testing.T) {
	report := identityScenarioCIFailureReport{
		FailureCount: 1,
		Findings: []identityScenarioCIFailureFinding{
			{
				Artifact:         "reports/suite-diff.json",
				Source:           "json",
				Severity:         "warning",
				Name:             "migration drift",
				Message:          "suite diff case warning",
				ScenarioFile:     "scenarios/orders-reader.yaml",
				ReproduceCommand: "iket gateway identity-scenario suite-diff left.yaml right.yaml --format markdown",
			},
		},
	}
	annotations := renderIdentityScenarioCIFailureGitHubAnnotations(report)
	expected := fmt.Sprintf("::warning file=scenarios/orders-reader.yaml,title=Iket identity migration drift::artifact=reports/suite-diff.json | source=json | severity=warning | message=suite diff case warning | next=iket gateway identity-scenario suite-diff left.yaml right.yaml --format markdown | target_kind=scenario | target=scenarios/orders-reader.yaml | fingerprint=%s\n", identityScenarioCIFailureFindingFingerprint(report.Findings[0]))
	if annotations != expected {
		t.Fatalf("expected warning-level github annotation %q, got %q", expected, annotations)
	}
	report.SummaryOnly = true
	summaryAnnotations := renderIdentityScenarioCIFailureGitHubAnnotations(report)
	if !strings.HasPrefix(summaryAnnotations, "::warning title=Iket identity scenario CI failed::") {
		t.Fatalf("expected warning-level summary-only annotation, got %q", summaryAnnotations)
	}
	if !strings.Contains(summaryAnnotations, "warnings=1") || strings.Contains(summaryAnnotations, "errors=") {
		t.Fatalf("expected warning-level summary-only annotation to include warning count only, got %q", summaryAnnotations)
	}

	noticeOnlyReport := identityScenarioCIFailureReport{
		FailureCount: 1,
		SummaryOnly:  true,
		Findings: []identityScenarioCIFailureFinding{
			{
				Artifact: "reports/advisory.json",
				Source:   "json",
				Severity: "info",
				Name:     "baseline refresh available",
				Message:  "review baseline refresh",
			},
		},
	}
	noticeSummaryAnnotations := renderIdentityScenarioCIFailureGitHubAnnotations(noticeOnlyReport)
	if !strings.HasPrefix(noticeSummaryAnnotations, "::notice title=Iket identity scenario CI failed::") {
		t.Fatalf("expected notice-only summary annotation to use notice level, got %q", noticeSummaryAnnotations)
	}
	if !strings.Contains(noticeSummaryAnnotations, "notices=1") || strings.Contains(noticeSummaryAnnotations, "warnings=") || strings.Contains(noticeSummaryAnnotations, "errors=") {
		t.Fatalf("expected notice-only summary annotation to include notice count only, got %q", noticeSummaryAnnotations)
	}
}

func TestIdentityScenarioCIFailureGitHubAnnotationLimitPrioritizesErrors(t *testing.T) {
	report := identityScenarioCIFailureReport{
		FailureCount:    3,
		AnnotationLimit: 1,
		Findings: []identityScenarioCIFailureFinding{
			{
				Artifact:     "reports/adoption.json",
				Source:       "json",
				Severity:     "warning",
				Name:         "migration drift",
				Message:      "review migration drift",
				ScenarioFile: "scenarios/orders-reader.yaml",
			},
			{
				Artifact:     "reports/strict.json",
				Source:       "json",
				Severity:     "failure",
				Name:         "route_access_outcome",
				Message:      "route access denied",
				ScenarioFile: "scenarios/orders-admin.yaml",
			},
			{
				Artifact:     "reports/strict.json",
				Source:       "json",
				Severity:     "failure",
				Name:         "claim_map",
				Message:      "claim map missing role",
				ScenarioFile: "scenarios/orders-writer.yaml",
			},
		},
	}
	annotations := renderIdentityScenarioCIFailureGitHubAnnotations(report)
	if !strings.HasPrefix(annotations, "::error file=scenarios/orders-admin.yaml,title=Iket identity route_access_outcome::") {
		t.Fatalf("expected capped annotations to prioritize blocking error, got:\n%s", annotations)
	}
	if strings.Contains(annotations, "Iket identity migration drift") {
		t.Fatalf("expected capped annotations to omit earlier warning finding, got:\n%s", annotations)
	}
	if !strings.Contains(annotations, "::warning title=Iket identity annotations truncated::annotation_limit=1 emitted_findings=1 omitted_findings=2 failure_count=3 omitted_errors=1 omitted_warnings=1") {
		t.Fatalf("expected capped annotations to include truncation warning, got:\n%s", annotations)
	}
}

func TestIdentityScenarioCIFailureSeveritySummaries(t *testing.T) {
	findings := []identityScenarioCIFailureFinding{
		{
			Artifact: "reports/live.json",
			Source:   "json",
			Severity: "warn",
			Name:     "migration drift",
		},
		{
			Artifact: "reports/live.json",
			Source:   "json",
			Severity: "failure",
			Name:     "route_access_outcome",
		},
		{
			Artifact: "reports/plan.json",
			Source:   "json",
			Severity: "info",
			Name:     "baseline refresh",
		},
	}
	summaries := identityScenarioCIFailureBuildSeveritySummaries(findings)
	if len(summaries) != 3 {
		t.Fatalf("expected 3 severity summaries, got %#v", summaries)
	}
	expected := []identityScenarioCIFailureSeveritySummary{
		{Severity: "failure", AnnotationLevel: "error", Count: 1, Findings: []string{"route_access_outcome"}, Artifacts: []string{"reports/live.json"}},
		{Severity: "warning", AnnotationLevel: "warning", Count: 1, Findings: []string{"migration drift"}, Artifacts: []string{"reports/live.json"}},
		{Severity: "notice", AnnotationLevel: "notice", Count: 1, Findings: []string{"baseline refresh"}, Artifacts: []string{"reports/plan.json"}},
	}
	for index, want := range expected {
		got := summaries[index]
		if got.Severity != want.Severity || got.AnnotationLevel != want.AnnotationLevel || got.Count != want.Count || strings.Join(got.Findings, ",") != strings.Join(want.Findings, ",") || strings.Join(got.Artifacts, ",") != strings.Join(want.Artifacts, ",") {
			t.Fatalf("unexpected severity summary at index %d: got %#v want %#v", index, got, want)
		}
	}
}

func TestIdentityScenarioCIFailureFindingSummariesPrioritizeBlockingSeverity(t *testing.T) {
	findings := []identityScenarioCIFailureFinding{
		{
			Artifact: "reports/advisory.json",
			Source:   "json",
			Severity: "info",
			Name:     "baseline refresh",
			Message:  "review refreshed baseline",
		},
		{
			Artifact: "reports/adoption.json",
			Source:   "json",
			Severity: "warning",
			Name:     "migration drift",
			Message:  "review migration drift",
		},
		{
			Artifact: "reports/strict.json",
			Source:   "json",
			Severity: "failure",
			Name:     "route_access_outcome",
			Message:  "route access denied",
		},
	}
	summaries := identityScenarioCIFailureBuildFindingSummaries(findings)
	if len(summaries) != 3 {
		t.Fatalf("expected 3 finding summaries, got %#v", summaries)
	}
	expectedOrder := []string{"route_access_outcome", "migration drift", "baseline refresh"}
	for index, expected := range expectedOrder {
		if summaries[index].Finding != expected {
			t.Fatalf("expected finding summary %d to be %q, got %#v", index, expected, summaries)
		}
	}
}

func TestExplainIdentityScenarioCIFailuresSuggestsMatrixCommands(t *testing.T) {
	root := t.TempDir()
	matrixFile := "scenarios/orders-authz-matrix.yaml"
	gatePath := filepath.Join(root, "orders-matrix-gate-failures.md")
	validationPath := filepath.Join(root, "orders-matrix-validation.json")
	livePath := filepath.Join(root, "orders-matrix-live.json")
	junitPath := filepath.Join(root, "orders-matrix-validation.junit.xml")
	selectedSuiteJUnitPath := filepath.Join(root, "orders-matrix-selected-suite-validation.junit.xml")
	gateMarkdown := `# Iket Identity Scenario Matrix Gate Failures: orders-authz

- matrix_file: ` + "`" + matrixFile + "`" + `
- valid: ` + "`false`" + `
- gate_failures: ` + "`max_skipped`" + `
`
	if err := os.WriteFile(gatePath, []byte(gateMarkdown), 0644); err != nil {
		t.Fatalf("failed to write matrix gate markdown fixture: %v", err)
	}
	validationJSON := `{
  "name": "orders-authz",
  "matrix_file": "scenarios/orders-authz-matrix.yaml",
  "valid": false,
  "message": "matrix validation failed"
}
`
	if err := os.WriteFile(validationPath, []byte(validationJSON), 0644); err != nil {
		t.Fatalf("failed to write matrix validation json fixture: %v", err)
	}
	liveJSON := `{
  "name": "orders-authz",
  "matrix_file": "scenarios/orders-authz-matrix.yaml",
  "baseline_file": "baselines/orders-authz-matrix.json",
  "success": false,
  "scenarios": [
    {
      "name": "writer-denied",
      "success": false,
      "expectation_results": [
        {"field": "route_access_outcome", "expected": "denied", "actual": "allowed", "success": false}
      ]
    }
  ]
}
`
	if err := os.WriteFile(livePath, []byte(liveJSON), 0644); err != nil {
		t.Fatalf("failed to write matrix live json fixture: %v", err)
	}
	junit := `<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="orders-matrix-validation" tests="1" failures="1">
  <testcase name="matrix_file" classname="identity-scenario.validate-matrix">
    <failure message="matrix validation error">matrix_file: scenarios/orders-authz-matrix.yaml
route path is required</failure>
    <system-out>matrix_file=scenarios/orders-authz-matrix.yaml</system-out>
  </testcase>
</testsuite>
`
	if err := os.WriteFile(junitPath, []byte(junit), 0644); err != nil {
		t.Fatalf("failed to write matrix junit fixture: %v", err)
	}
	selectedSuiteJUnit, err := renderIdentityScenarioSuiteValidationJUnit(identityScenarioSuiteValidationReport{
		SuiteFile: "artifacts/orders-authz.selected-suite.yaml",
		Name:      "orders-authz.selected",
		Valid:     false,
		Errors:    1,
		Checks: []identityScenarioValidationCheck{
			{Level: "error", Field: "scenario_file", Message: "generated scenario file is missing"},
		},
	})
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteValidationJUnit selected suite returned error: %v", err)
	}
	if err := os.WriteFile(selectedSuiteJUnitPath, selectedSuiteJUnit, 0644); err != nil {
		t.Fatalf("failed to write selected suite junit fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{gatePath, validationPath, livePath, junitPath, selectedSuiteJUnitPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures matrix returned error: %v", err)
	}
	if report.Success || report.Status != "failed" || report.FailureCount != 5 {
		t.Fatalf("unexpected matrix CI failure report summary: %#v", report)
	}
	text := renderIdentityScenarioCIFailureText(report)
	for _, expected := range []string{
		"iket gateway identity-scenario explain-matrix-gate-failures 'scenarios/orders-authz-matrix.yaml' --format markdown",
		"iket gateway identity-scenario validate-matrix 'scenarios/orders-authz-matrix.yaml' --format markdown",
		"iket gateway identity-scenario matrix 'scenarios/orders-authz-matrix.yaml' --baseline 'baselines/orders-authz-matrix.json' --format markdown",
		"iket gateway identity-scenario validate-suite 'artifacts/orders-authz.selected-suite.yaml' --format markdown",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected matrix CI failure text to contain %q, got:\n%s", expected, text)
		}
	}
	if len(report.NextCommands) != 4 {
		t.Fatalf("expected matrix next commands to dedupe to 4 entries, got %#v", report.NextCommands)
	}
}

func TestExplainIdentityScenarioCIFailuresReportsCleanArtifacts(t *testing.T) {
	root := t.TempDir()
	junitPath := filepath.Join(root, "orders-validation.junit.xml")
	junit := `<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="orders-validation" tests="1" failures="0">
  <testcase name="orders-reader" classname="identity-scenario.validate-suite.scenario"></testcase>
</testsuite>
`
	if err := os.WriteFile(junitPath, []byte(junit), 0644); err != nil {
		t.Fatalf("failed to write junit fixture: %v", err)
	}
	report, err := explainIdentityScenarioCIFailures([]string{junitPath}, identityScenarioCIFailureOptions{})
	if err != nil {
		t.Fatalf("explainIdentityScenarioCIFailures returned error: %v", err)
	}
	if !report.Success || report.Status != "passed" || report.FailureCount != 0 {
		t.Fatalf("unexpected clean CI failure report: %#v", report)
	}
	data, err := formatIdentityScenarioCIFailureReport(report, "json")
	if err != nil {
		t.Fatalf("formatIdentityScenarioCIFailureReport json returned error: %v", err)
	}
	if !strings.Contains(string(data), `"status": "passed"`) {
		t.Fatalf("expected clean JSON status, got:\n%s", string(data))
	}
}

func TestFormatIdentityScenarioRunReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := identityScenarioRunReport{
		Name:         "orders-reader",
		ScenarioFile: "orders-reader.yaml",
		Provider:     "main",
		Source:       "local_config",
		Success:      false,
		Passed:       1,
		Failed:       1,
		Report: identityProviderTestReport{
			OK:       3,
			Warnings: 1,
			Failures: 0,
			RouteAccessAudit: &gateway.RouteAccessDecisionAudit{
				Authenticated: true,
				Controls: &gateway.RouteAccessDecisionControlsAudit{
					StrategyName:        "main_jwt",
					StrategyType:        "oidc_jwt",
					AuthorizationPolicy: "orders_access",
				},
				Principal: &gateway.RouteAccessDecisionPrincipalAudit{
					Source:   "jwt",
					Subject:  "user-123",
					ClientID: "doctor-client",
					Tenant:   "acme",
					Scopes:   []string{"orders.read"},
				},
				Requirements: []string{"authenticated principal satisfying auth_strategy main_jwt"},
				Notes:        []string{"authorization_policy denial reason: tenant_missing"},
			},
		},
		ExpectationResults: []identityScenarioExpectationResult{
			{Field: "normalized_subject", Expected: "user-123", Actual: "user-123", Success: true},
			{Field: "route_access_outcome", Expected: "allowed", Actual: "denied", Success: false},
		},
	}

	text := renderIdentityScenarioRunText(report)
	for _, expected := range []string{
		"Route access audit:",
		"route_access_authenticated: true",
		"route_access_principal: source=jwt subject=user-123 client_id=doctor-client tenant=acme scopes=orders.read",
		"route_access_controls: strategy=main_jwt(oidc_jwt) authorization_policy=orders_access",
		"route_access_notes: authorization_policy denial reason: tenant_missing",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("expected text output to contain %q, got:\n%s", expected, text)
		}
	}

	junit, err := formatIdentityScenarioRunReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioRunReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="1">`,
		`<testcase name="route_access_outcome"`,
		`<failure message="expectation failed">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioRunReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioRunReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario: orders-reader",
		"| failed | `route_access_outcome` | `allowed` | `denied` |",
		"## Route Access Audit",
		"| `route_access` | `true` | `source=jwt subject=user-123 client_id=doctor-client tenant=acme scopes=orders.read` | `strategy=main_jwt(oidc_jwt) authorization_policy=orders_access` | `authenticated principal satisfying auth_strategy main_jwt` | `authorization_policy denial reason: tenant_missing` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}
}

func TestFormatIdentityScenarioSuiteReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := identityScenarioSuiteRunReport{
		Name:          "orders-suite",
		SuiteFile:     "suite.yaml",
		Success:       false,
		ScenarioCount: 2,
		Passed:        1,
		Failed:        1,
		Scenarios: []identityScenarioRunReport{
			{Name: "reader", ScenarioFile: "reader.yaml", Provider: "main", Success: true, Passed: 1},
			{Name: "writer", ScenarioFile: "writer.yaml", Provider: "main", Success: false, Failed: 1},
		},
	}

	junit, err := formatIdentityScenarioSuiteReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="1">`,
		`<testcase name="writer"`,
		`<failure message="identity scenario failed">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected suite JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioSuiteReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario Suite: orders-suite",
		"| failed | `writer` | `main` | `` | `` | 0 | 1 | `writer.yaml` | `` | `` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected suite Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}
}

func TestFormatIdentityScenarioDiffReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := identityScenarioDiffReport{
		LeftScenario:    "orders-reader-v1.yaml",
		RightScenario:   "orders-reader-v2.yaml",
		Success:         true,
		DifferenceCount: 2,
		Differences: []identityScenarioDiffEntry{
			{Field: "normalized_subject", Left: "legacy-123", Right: "user-123"},
			{Field: "route_access_outcome", Left: "allowed", Right: "denied"},
		},
	}

	junit, err := formatIdentityScenarioDiffReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioDiffReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="0">`,
		`<testcase name="route_access_outcome" classname="identity-scenario.diff">`,
		`left=&#34;allowed&#34; right=&#34;denied&#34;`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected diff JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioDiffReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioDiffReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario Diff",
		"| `route_access_outcome` | `allowed` | `denied` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected diff Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}
}

func TestFormatIdentityScenarioSuiteDiffReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := identityScenarioSuiteDiffReport{
		LeftSuite:       "orders-suite-v1.yaml",
		RightSuite:      "orders-suite-v2.yaml",
		Success:         false,
		DifferenceCount: 1,
		Differences: []identityScenarioDiffEntry{
			{Field: "scenario.writer.summary", Left: "passed=1 failed=0", Right: "passed=0 failed=1"},
		},
	}

	junit, err := formatIdentityScenarioSuiteDiffReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteDiffReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="1">`,
		`<testcase name="scenario.writer.summary" classname="identity-scenario.suite-diff">`,
		`<failure message="identity scenario suite diff failed">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected suite diff JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioSuiteDiffReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteDiffReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Iket Identity Scenario Suite Diff",
		"| `scenario.writer.summary` | `passed=1 failed=0` | `passed=0 failed=1` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected suite diff Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}
}

func TestFormatIdentityScenarioBaselineVerificationReportSupportsJUnitAndMarkdown(t *testing.T) {
	report := newIdentityScenarioBaselineVerificationReport(
		"identity-scenario-diff",
		"Identity scenario diff baseline verification",
		"orders-reader.diff.yaml",
		[]identityScenarioDiffEntry{
			{Field: "route_access_outcome", Left: "allowed", Right: "denied"},
			{Field: "projected_headers.x-user", Left: "legacy-123", Right: "user-123"},
		},
		identityScenarioDiffReport{LeftScenario: "v1.yaml", RightScenario: "v2.yaml"},
	)

	junit, err := formatIdentityScenarioBaselineVerificationReport(report, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioBaselineVerificationReport junit returned error: %v", err)
	}
	junitText := string(junit)
	for _, expected := range []string{
		`<testsuites tests="2" failures="2">`,
		`<testcase name="route_access_outcome" classname="identity-scenario-diff.baseline">`,
		`<failure message="baseline mismatch">`,
	} {
		if !strings.Contains(junitText, expected) {
			t.Fatalf("expected baseline JUnit output to contain %q, got:\n%s", expected, junitText)
		}
	}

	markdown, err := formatIdentityScenarioBaselineVerificationReport(report, "markdown")
	if err != nil {
		t.Fatalf("formatIdentityScenarioBaselineVerificationReport markdown returned error: %v", err)
	}
	markdownText := string(markdown)
	for _, expected := range []string{
		"# Identity scenario diff baseline verification",
		"- matches: `false`",
		"| `route_access_outcome` | `allowed` | `denied` |",
	} {
		if !strings.Contains(markdownText, expected) {
			t.Fatalf("expected baseline Markdown output to contain %q, got:\n%s", expected, markdownText)
		}
	}

	matchReport := newIdentityScenarioBaselineVerificationReport(
		"identity-scenario-suite",
		"Identity scenario suite baseline verification",
		"orders-suite.baseline.yaml",
		nil,
		nil,
	)
	matchJUnit, err := formatIdentityScenarioBaselineVerificationReport(matchReport, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioBaselineVerificationReport match junit returned error: %v", err)
	}
	matchJUnitText := string(matchJUnit)
	for _, expected := range []string{
		`<testsuites tests="1" failures="0">`,
		`<testcase name="baseline_matches" classname="identity-scenario-suite.baseline">`,
	} {
		if !strings.Contains(matchJUnitText, expected) {
			t.Fatalf("expected matching baseline JUnit output to contain %q, got:\n%s", expected, matchJUnitText)
		}
	}
}

func TestRunIdentityScenarioSupportsRelativeTokenAndConfigFiles(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://issuer.example.com",
				},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject:  "sub",
					ClientID: "client_id",
					Tenant:   []string{"tenant_id"},
					Scopes:   []string{"scope"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {
					Type:     "oidc_jwt",
					Provider: "main",
					ClaimMap: "default",
				},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {
					Tenants: []string{"acme"},
				},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "minimal_user",
								Backends: []iketconfig.Backend{
									{URLPattern: "/"},
								},
							},
							{
								Path:                     "/orders-canary",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "tenant_only",
								Backends: []iketconfig.Backend{
									{URLPattern: "/", Host: "http://orders-canary.internal", Weight: 2},
								},
							},
						},
					},
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}

	primaryTokenPath := filepath.Join(root, "orders-reader.jwt")
	compareTokenPath := filepath.Join(root, "orders-writer.jwt")
	if err := os.WriteFile(primaryTokenPath, []byte(testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-123",
		"client_id": "doctor-client",
		"tenant_id": "acme",
		"scope":     "orders.read",
		"iss":       "https://issuer.example.com",
	})), 0644); err != nil {
		t.Fatalf("WriteFile primary token returned error: %v", err)
	}
	if err := os.WriteFile(compareTokenPath, []byte(testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-456",
		"client_id": "doctor-client",
		"tenant_id": "beta",
		"scope":     "orders.write",
		"iss":       "https://issuer.example.com",
	})), 0644); err != nil {
		t.Fatalf("WriteFile compare token returned error: %v", err)
	}

	scenarioPath := filepath.Join(root, "orders-access-scenario.yaml")
	scenarioYAML := `
name: orders-reader
description: Verify orders route access and compare-route drift
config: ./config.yaml
provider: main
authorizationPolicy: orders_access
route:
  path: /orders
  method: GET
compareRoute:
  path: /orders-canary
  method: GET
bearerTokenFile: ./orders-reader.jwt
compareBearerTokenFile: ./orders-writer.jwt
expect:
  normalizedSubject: user-123
  comparedNormalizedSubject: user-456
  routeMatched: true
  comparedRouteMatched: true
  routeAccessOutcome: allowed
  comparedRouteAccessOutcome: denied
  projectedHeaders:
    X-Iket-Subject: user-123
  comparedProjectedHeaders:
    X-Iket-Tenant: beta
  selectedBackendHost: http://orders.internal
  comparedSelectedBackendHost: http://orders-canary.internal
`
	if err := os.WriteFile(scenarioPath, []byte(strings.TrimSpace(scenarioYAML)), 0644); err != nil {
		t.Fatalf("WriteFile scenario returned error: %v", err)
	}

	spec, err := loadIdentityScenarioSpec(scenarioPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec returned error: %v", err)
	}
	report, err := runIdentityScenario(spec, scenarioPath, 2*time.Second)
	if err != nil {
		t.Fatalf("runIdentityScenario returned error: %v", err)
	}
	if !report.Success {
		t.Fatalf("expected successful scenario report, got %#v", report)
	}
	if report.Passed != 10 || report.Failed != 0 {
		t.Fatalf("expected all expectations to pass, got passed=%d failed=%d results=%#v", report.Passed, report.Failed, report.ExpectationResults)
	}
	if report.Report.NormalizedPrincipal == nil || report.Report.NormalizedPrincipal.Subject != "user-123" {
		t.Fatalf("expected normalized principal in nested report, got %#v", report.Report.NormalizedPrincipal)
	}
	if report.Report.ComparedSelectedBackend == nil || report.Report.ComparedSelectedBackend.EffectiveHost != "http://orders-canary.internal" {
		t.Fatalf("expected compared selected backend in nested report, got %#v", report.Report.ComparedSelectedBackend)
	}

	output := captureStdout(t, func() {
		if err := printIdentityScenarioRunReport(report); err != nil {
			t.Fatalf("printIdentityScenarioRunReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity scenario: orders-reader",
		"provider: main",
		"Expectation results:",
		"OK    normalized_subject expected=\"user-123\" actual=\"user-123\"",
		"OK    compared_projected_headers.X-Iket-Tenant expected=\"beta\" actual=\"beta\"",
		"Scenario summary: 10 passed, 0 failed",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestRunIdentityScenarioSupportsLDAPBindInputs(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"directory": {
					Type:       "ldap",
					URL:        "ldap://127.0.0.1:1",
					BaseDN:     "dc=example,dc=com",
					UserFilter: "(uid={{username}})",
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}

	scenarioPath := filepath.Join(root, "directory-bind.yaml")
	scenarioYAML := `
name: directory-bind
config: ./config.yaml
provider: directory
ldapUsername: alice
`
	if err := os.WriteFile(scenarioPath, []byte(strings.TrimSpace(scenarioYAML)), 0644); err != nil {
		t.Fatalf("WriteFile scenario returned error: %v", err)
	}

	spec, err := loadIdentityScenarioSpec(scenarioPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec returned error: %v", err)
	}
	if spec.LDAPUsername != "alice" {
		t.Fatalf("expected ldap username from scenario, got %q", spec.LDAPUsername)
	}
	report, err := runIdentityScenario(spec, scenarioPath, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("runIdentityScenario returned error: %v", err)
	}
	if report.Success {
		t.Fatalf("expected failed scenario report for incomplete LDAP bind inputs, got %#v", report)
	}
	if report.Report.LDAPUsername != "alice" {
		t.Fatalf("expected nested report to include LDAP username, got %#v", report.Report)
	}
	found := false
	for _, check := range report.Report.Checks {
		if strings.Contains(check.Message, "LDAP bind check requires both --ldap-username and --ldap-password-ref") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected incomplete LDAP bind check failure, got %#v", report.Report.Checks)
	}
}

func TestLoadIdentityScenarioResolvesRelativeLDAPPasswordFileRef(t *testing.T) {
	root := t.TempDir()
	scenarioDir := filepath.Join(root, "scenarios")
	secretDir := filepath.Join(scenarioDir, "secrets")
	if err := os.MkdirAll(secretDir, 0755); err != nil {
		t.Fatalf("MkdirAll secrets returned error: %v", err)
	}
	secretPath := filepath.Join(secretDir, "ldap-password.txt")
	if err := os.WriteFile(secretPath, []byte("directory-password"), 0600); err != nil {
		t.Fatalf("WriteFile secret returned error: %v", err)
	}

	scenarioPath := filepath.Join(scenarioDir, "directory-bind.yaml")
	scenarioYAML := `
name: directory-bind
config: ../config.yaml
provider: directory
ldapUsername: alice
ldapPasswordRef: file:./secrets/ldap-password.txt
`
	if err := os.WriteFile(scenarioPath, []byte(strings.TrimSpace(scenarioYAML)), 0644); err != nil {
		t.Fatalf("WriteFile scenario returned error: %v", err)
	}

	spec, err := loadIdentityScenarioSpec(scenarioPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec returned error: %v", err)
	}
	if spec.LDAPPasswordRef != "file:"+secretPath {
		t.Fatalf("expected scenario-relative LDAP password ref, got %q", spec.LDAPPasswordRef)
	}
}

func TestEvaluateIdentityScenarioExpectationsSupportsLDAPBindPrincipal(t *testing.T) {
	report := identityProviderTestReport{
		LDAPBindPrincipal: &simulatePrincipalSummary{
			Subject: "alice",
			Groups:  []string{"ops", "platform"},
			Roles:   []string{"directory-admin", "vpn-user"},
		},
	}
	expect := identityScenarioExpectations{
		LDAPBindSubject:   "alice",
		LDAPBindGroupsAll: []string{"platform", "ops"},
		LDAPBindRolesAll:  []string{"vpn-user"},
	}

	results := evaluateIdentityScenarioExpectations(report, expect)
	if len(results) != 3 {
		t.Fatalf("expected three LDAP expectation results, got %#v", results)
	}
	for _, result := range results {
		if !result.Success {
			t.Fatalf("expected LDAP expectation %s to pass, got %#v", result.Field, result)
		}
	}

	missingResults := evaluateIdentityScenarioExpectations(report, identityScenarioExpectations{
		LDAPBindGroupsAll: []string{"finance"},
	})
	if len(missingResults) != 1 || missingResults[0].Success {
		t.Fatalf("expected missing LDAP group expectation to fail, got %#v", missingResults)
	}
}

func TestRunIdentityScenarioSuiteSupportsRelativeScenarioFiles(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://issuer.example.com",
				},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject:  "sub",
					ClientID: "client_id",
					Tenant:   []string{"tenant_id"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {
					Type:     "oidc_jwt",
					Provider: "main",
					ClaimMap: "default",
				},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {
					Tenants: []string{"acme"},
				},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "minimal_user",
								Backends:                 []iketconfig.Backend{{URLPattern: "/"}},
							},
						},
					},
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}

	firstToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-123",
		"client_id": "doctor-client",
		"tenant_id": "acme",
		"iss":       "https://issuer.example.com",
	})
	secondToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-456",
		"client_id": "doctor-client",
		"tenant_id": "acme",
		"iss":       "https://issuer.example.com",
	})
	if err := os.WriteFile(filepath.Join(root, "first.jwt"), []byte(firstToken), 0644); err != nil {
		t.Fatalf("WriteFile first token returned error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "second.jwt"), []byte(secondToken), 0644); err != nil {
		t.Fatalf("WriteFile second token returned error: %v", err)
	}

	scenariosDir := filepath.Join(root, "scenarios")
	if err := os.MkdirAll(scenariosDir, 0755); err != nil {
		t.Fatalf("MkdirAll scenarios returned error: %v", err)
	}
	firstScenario := `
name: first
config: ../config.yaml
provider: main
route:
  path: /orders
  method: GET
bearerTokenFile: ../first.jwt
expect:
  normalizedSubject: user-123
  routeMatched: true
  routeAccessOutcome: allowed
`
	secondScenario := `
name: second
config: ../config.yaml
provider: main
route:
  path: /orders
  method: GET
bearerTokenFile: ../second.jwt
expect:
  normalizedSubject: user-456
  routeMatched: true
  routeAccessOutcome: allowed
`
	firstScenarioPath := filepath.Join(scenariosDir, "first.yaml")
	secondScenarioPath := filepath.Join(scenariosDir, "second.yaml")
	if err := os.WriteFile(firstScenarioPath, []byte(strings.TrimSpace(firstScenario)), 0644); err != nil {
		t.Fatalf("WriteFile first scenario returned error: %v", err)
	}
	if err := os.WriteFile(secondScenarioPath, []byte(strings.TrimSpace(secondScenario)), 0644); err != nil {
		t.Fatalf("WriteFile second scenario returned error: %v", err)
	}

	suitePath := filepath.Join(root, "orders-suite.yaml")
	suiteYAML := `
name: orders-suite
description: Run two route-aware identity scenarios
scenarios:
  - ./scenarios/first.yaml
  - ./scenarios/second.yaml
`
	if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(suiteYAML)), 0644); err != nil {
		t.Fatalf("WriteFile suite returned error: %v", err)
	}

	suiteSpec, err := loadIdentityScenarioSuiteSpec(suitePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteSpec returned error: %v", err)
	}
	report, err := runIdentityScenarioSuite(suiteSpec, suitePath, 2*time.Second)
	if err != nil {
		t.Fatalf("runIdentityScenarioSuite returned error: %v", err)
	}
	if !report.Success || report.ScenarioCount != 2 || report.Passed != 2 || report.Failed != 0 {
		t.Fatalf("expected successful suite report, got %#v", report)
	}
	if len(report.Scenarios) != 2 {
		t.Fatalf("expected two scenario reports, got %#v", report.Scenarios)
	}
	output := captureStdout(t, func() {
		if err := printIdentityScenarioSuiteRunReport(report); err != nil {
			t.Fatalf("printIdentityScenarioSuiteRunReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity scenario suite: orders-suite",
		"OK    first (",
		"OK    second (",
		"Suite summary: 2 selected scenarios, 0 skipped, 2 passed, 0 failed",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}

	governedSuitePath := filepath.Join(root, "governed-orders-suite.yaml")
	governedSuiteYAML := `
name: governed-orders-suite
labels: [release-2026-05]
scenarios:
  - path: ./scenarios/first.yaml
    owner: orders
    labels: [prod, oidc]
  - path: ./scenarios/second.yaml
    owner: platform
    labels: [staging, oidc]
`
	if err := os.WriteFile(governedSuitePath, []byte(strings.TrimSpace(governedSuiteYAML)), 0644); err != nil {
		t.Fatalf("WriteFile governed suite returned error: %v", err)
	}
	governedSpec, err := loadIdentityScenarioSuiteSpec(governedSuitePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteSpec governed returned error: %v", err)
	}
	filteredReport, err := runIdentityScenarioSuiteWithOptions(governedSpec, governedSuitePath, 2*time.Second, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		RequireOwner:  true,
		MinSelected:   1,
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteWithOptions filtered returned error: %v", err)
	}
	if !filteredReport.Success || filteredReport.TotalScenarios != 2 || filteredReport.SelectedCount != 1 || filteredReport.SkippedCount != 1 || filteredReport.Passed != 1 {
		t.Fatalf("expected filtered governed suite to run one scenario and skip one, got %#v", filteredReport)
	}
	if got := filteredReport.Scenarios[0]; got.Owner != "orders" || got.SkipReason != "" || !identityScenarioSuiteDiffPackHasAnyLabel(got.Labels, []string{"prod"}) {
		t.Fatalf("expected selected governed scenario metadata, got %#v", got)
	}
	if got := filteredReport.Scenarios[1]; got.SkipReason != "excluded_by_include_label_filter" {
		t.Fatalf("expected skipped governed scenario with include-label reason, got %#v", got)
	}
	maxSkipped := 0
	skippedBudgetReport, err := runIdentityScenarioSuiteWithOptions(governedSpec, governedSuitePath, 2*time.Second, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		MaxSkipped:    &maxSkipped,
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteWithOptions skipped budget returned error: %v", err)
	}
	if skippedBudgetReport.Success || !skippedBudgetReport.SkippedBudgetFailed || !identityScenarioSuiteDiffPackHasAnyLabel(skippedBudgetReport.GateFailures, []string{"max_skipped"}) {
		t.Fatalf("expected max-skipped gate to fail filtered suite run, got %#v", skippedBudgetReport)
	}
	failOnSkippedReport, err := runIdentityScenarioSuiteWithOptions(governedSpec, governedSuitePath, 2*time.Second, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"prod"},
		FailOnSkipped: true,
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteWithOptions fail-on-skipped returned error: %v", err)
	}
	if failOnSkippedReport.Success || !failOnSkippedReport.SkippedGateFailed || !identityScenarioSuiteDiffPackHasAnyLabel(failOnSkippedReport.GateFailures, []string{"fail_on_skipped"}) {
		t.Fatalf("expected fail-on-skipped gate to fail filtered suite run, got %#v", failOnSkippedReport)
	}
	emptySelectionReport, err := runIdentityScenarioSuiteWithOptions(governedSpec, governedSuitePath, 2*time.Second, identityScenarioSuiteValidationGovernanceOptions{
		IncludeLabels: []string{"missing"},
		MinSelected:   1,
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteWithOptions empty selection returned error: %v", err)
	}
	if emptySelectionReport.Success || emptySelectionReport.SelectedCount != 0 || !identityScenarioSuiteDiffPackHasAnyLabel(emptySelectionReport.GateFailures, []string{"min_selected"}) {
		t.Fatalf("expected min-selected gate to fail empty suite run selection, got %#v", emptySelectionReport)
	}
	gateJUnit, err := formatIdentityScenarioSuiteReport(emptySelectionReport, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioSuiteReport gate junit returned error: %v", err)
	}
	if !strings.Contains(string(gateJUnit), `<failure message="identity scenario suite gate failed">`) {
		t.Fatalf("expected gated suite JUnit failure, got:\n%s", string(gateJUnit))
	}
}

func TestRunIdentityScenarioDiffHighlightsContractDrift(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {Type: "oidc", Issuer: "https://issuer.example.com"},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject:  "sub",
					ClientID: "client_id",
					Tenant:   []string{"tenant_id"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {Type: "oidc_jwt", Provider: "main", ClaimMap: "default"},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {Tenants: []string{"acme"}},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "minimal_user",
								Backends:                 []iketconfig.Backend{{URLPattern: "/"}},
							},
							{
								Path:                     "/orders-canary",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "tenant_only",
								Backends:                 []iketconfig.Backend{{URLPattern: "/", Host: "http://orders-canary.internal", Weight: 2}},
							},
						},
					},
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}
	leftToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-123",
		"client_id": "doctor-client",
		"tenant_id": "acme",
		"iss":       "https://issuer.example.com",
	})
	rightToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-456",
		"client_id": "doctor-client",
		"tenant_id": "beta",
		"iss":       "https://issuer.example.com",
	})
	leftTokenPath := filepath.Join(root, "left.jwt")
	rightTokenPath := filepath.Join(root, "right.jwt")
	if err := os.WriteFile(leftTokenPath, []byte(leftToken), 0644); err != nil {
		t.Fatalf("WriteFile left token returned error: %v", err)
	}
	if err := os.WriteFile(rightTokenPath, []byte(rightToken), 0644); err != nil {
		t.Fatalf("WriteFile right token returned error: %v", err)
	}
	leftScenarioPath := filepath.Join(root, "left.yaml")
	rightScenarioPath := filepath.Join(root, "right.yaml")
	leftScenario := `
name: left
config: ./config.yaml
provider: main
authorizationPolicy: orders_access
route:
  path: /orders
  method: GET
bearerTokenFile: ./left.jwt
`
	rightScenario := `
name: right
config: ./config.yaml
provider: main
authorizationPolicy: orders_access
route:
  path: /orders-canary
  method: GET
bearerTokenFile: ./right.jwt
`
	if err := os.WriteFile(leftScenarioPath, []byte(strings.TrimSpace(leftScenario)), 0644); err != nil {
		t.Fatalf("WriteFile left scenario returned error: %v", err)
	}
	if err := os.WriteFile(rightScenarioPath, []byte(strings.TrimSpace(rightScenario)), 0644); err != nil {
		t.Fatalf("WriteFile right scenario returned error: %v", err)
	}
	leftSpec, err := loadIdentityScenarioSpec(leftScenarioPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec left returned error: %v", err)
	}
	rightSpec, err := loadIdentityScenarioSpec(rightScenarioPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSpec right returned error: %v", err)
	}
	report, err := runIdentityScenarioDiff(leftSpec, leftScenarioPath, rightSpec, rightScenarioPath, 2*time.Second)
	if err != nil {
		t.Fatalf("runIdentityScenarioDiff returned error: %v", err)
	}
	if !report.Success || report.DifferenceCount == 0 {
		t.Fatalf("expected successful diff with differences, got %#v", report)
	}
	output := captureStdout(t, func() {
		if err := printIdentityScenarioDiffReport(report); err != nil {
			t.Fatalf("printIdentityScenarioDiffReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity scenario diff",
		"normalized_subject: \"user-123\" -> \"user-456\"",
		"selected_backend_host: \"http://orders.internal\" -> \"http://orders-canary.internal\"",
		"route_path: \"/orders\" -> \"/orders-canary\"",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestIdentityScenarioDiffBaselineWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioDiffReport{
		LeftScenario:  filepath.Join(root, "left.yaml"),
		RightScenario: filepath.Join(root, "right.yaml"),
		Success:       true,
		Differences: []identityScenarioDiffEntry{
			{Field: "normalized_subject", Left: "user-123", Right: "user-456"},
			{Field: "selected_backend_host", Left: "http://orders.internal", Right: "http://orders-canary.internal"},
		},
	}
	baselinePath := filepath.Join(root, "diff-baseline.yaml")
	if err := writeIdentityScenarioDiffBaseline(baselinePath, report); err != nil {
		t.Fatalf("writeIdentityScenarioDiffBaseline returned error: %v", err)
	}
	baseline, err := loadIdentityScenarioDiffBaseline(baselinePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioDiffBaseline returned error: %v", err)
	}
	mismatches := diffIdentityScenarioBaseline(report, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected baseline to match, got %#v", mismatches)
	}
	modified := report
	modified.Differences = []identityScenarioDiffEntry{
		{Field: "normalized_subject", Left: "user-123", Right: "user-789"},
	}
	mismatches = diffIdentityScenarioBaseline(modified, baseline)
	if len(mismatches) == 0 {
		t.Fatalf("expected mismatches for modified report")
	}
	output := captureStdout(t, func() {
		err := printIdentityScenarioDiffBaselineVerification(baselinePath, mismatches)
		if err == nil {
			t.Fatalf("expected baseline verification to fail for mismatches")
		}
	})
	for _, expected := range []string{
		"Identity scenario diff baseline verification",
		"baseline_file: " + baselinePath,
		"normalized_subject:",
		"selected_backend_host:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestIdentityScenarioSuiteBaselineWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioSuiteRunReport{
		Name:      "orders-suite",
		SuiteFile: filepath.Join(root, "suite.yaml"),
		Success:   true,
		Passed:    2,
		Failed:    0,
		Scenarios: []identityScenarioRunReport{
			{
				Name:         "first",
				ScenarioFile: filepath.Join(root, "first.yaml"),
				Success:      true,
				Passed:       1,
				Failed:       0,
				Report: identityProviderTestReport{
					RoutePath:          "/orders",
					RouteAccessOutcome: "allowed",
					NormalizedPrincipal: &simulatePrincipalSummary{
						Subject: "user-123",
					},
				},
			},
			{
				Name:         "second",
				ScenarioFile: filepath.Join(root, "second.yaml"),
				Success:      true,
				Passed:       1,
				Failed:       0,
				Report: identityProviderTestReport{
					RoutePath:          "/orders-canary",
					RouteAccessOutcome: "allowed",
					NormalizedPrincipal: &simulatePrincipalSummary{
						Subject: "user-456",
					},
				},
			},
		},
	}
	baselinePath := filepath.Join(root, "suite-baseline.yaml")
	if err := writeIdentityScenarioSuiteBaseline(baselinePath, report); err != nil {
		t.Fatalf("writeIdentityScenarioSuiteBaseline returned error: %v", err)
	}
	baseline, err := loadIdentityScenarioSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteBaseline returned error: %v", err)
	}
	mismatches := diffIdentityScenarioSuiteBaseline(report, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected suite baseline to match, got %#v", mismatches)
	}
	modified := report
	modified.Scenarios = append([]identityScenarioRunReport(nil), report.Scenarios...)
	modified.Scenarios[1].Report.NormalizedPrincipal = &simulatePrincipalSummary{Subject: "user-789"}
	mismatches = diffIdentityScenarioSuiteBaseline(modified, baseline)
	if len(mismatches) == 0 {
		t.Fatalf("expected suite baseline mismatches for modified report")
	}
	output := captureStdout(t, func() {
		err := printIdentityScenarioSuiteBaselineVerification(baselinePath, mismatches)
		if err == nil {
			t.Fatalf("expected suite baseline verification to fail for mismatches")
		}
	})
	for _, expected := range []string{
		"Identity scenario suite baseline verification",
		"baseline_file: " + baselinePath,
		"scenario.second.normalized_subject:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestIdentityScenarioMatrixBaselineWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioSuiteRunReport{
		Name:      "orders-authz-matrix",
		SuiteFile: filepath.Join(root, "matrix.yaml"),
		Success:   true,
		Passed:    2,
		Failed:    0,
		Scenarios: []identityScenarioRunReport{
			{
				Name:         "reader-allowed",
				ScenarioFile: filepath.Join(root, "matrix.yaml#cases[0]"),
				Success:      true,
				Passed:       1,
				Failed:       0,
				Report: identityProviderTestReport{
					RoutePath:          "/orders",
					RouteAccessOutcome: "allowed",
					NormalizedPrincipal: &simulatePrincipalSummary{
						Subject: "alice",
					},
				},
			},
			{
				Name:         "writer-denied",
				ScenarioFile: filepath.Join(root, "matrix.yaml#cases[1]"),
				Success:      true,
				Passed:       1,
				Failed:       0,
				Report: identityProviderTestReport{
					RoutePath:          "/orders",
					RouteAccessOutcome: "denied",
					NormalizedPrincipal: &simulatePrincipalSummary{
						Subject: "bob",
					},
				},
			},
		},
	}
	baselinePath := filepath.Join(root, "matrix-baseline.yaml")
	if err := writeIdentityScenarioMatrixBaseline(baselinePath, report); err != nil {
		t.Fatalf("writeIdentityScenarioMatrixBaseline returned error: %v", err)
	}
	baseline, err := loadIdentityScenarioMatrixBaseline(baselinePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioMatrixBaseline returned error: %v", err)
	}
	mismatches := diffIdentityScenarioMatrixBaseline(report, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected matrix baseline to match, got %#v", mismatches)
	}
	filtered := report
	filtered.TotalScenarios = 2
	filtered.SelectedCount = 1
	filtered.ScenarioCount = 1
	filtered.Scenarios = append([]identityScenarioRunReport(nil), report.Scenarios[:1]...)
	mismatches = diffIdentityScenarioMatrixBaseline(filtered, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected filtered matrix baseline to ignore unselected baseline cases, got %#v", mismatches)
	}
	modified := report
	modified.Scenarios = append([]identityScenarioRunReport(nil), report.Scenarios...)
	modified.Scenarios[1].Report.RouteAccessOutcome = "allowed"
	mismatches = diffIdentityScenarioMatrixBaseline(modified, baseline)
	if len(mismatches) == 0 {
		t.Fatalf("expected matrix baseline mismatches for modified report")
	}
	output := captureStdout(t, func() {
		err := printIdentityScenarioMatrixBaselineVerification(baselinePath, mismatches)
		if err == nil {
			t.Fatalf("expected matrix baseline verification to fail for mismatches")
		}
	})
	for _, expected := range []string{
		"Identity scenario matrix baseline verification",
		"baseline_file: " + baselinePath,
		"scenario.writer-denied.route_access_outcome:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
	verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-matrix", "Identity scenario matrix baseline verification", baselinePath, nil, report)
	junit, err := formatIdentityScenarioBaselineVerificationReport(verification, "junit")
	if err != nil {
		t.Fatalf("formatIdentityScenarioBaselineVerificationReport matrix junit returned error: %v", err)
	}
	if !strings.Contains(string(junit), `classname="identity-scenario-matrix.baseline"`) {
		t.Fatalf("expected matrix baseline JUnit classname, got:\n%s", string(junit))
	}
}

func TestRunIdentityScenarioSuiteDiffHighlightsPackDrift(t *testing.T) {
	root := t.TempDir()
	cfg := iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {Type: "oidc", Issuer: "https://issuer.example.com"},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject: "sub",
					Tenant:  []string{"tenant_id"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {Type: "oidc_jwt", Provider: "main", ClaimMap: "default"},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {Tenants: []string{"acme"}},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "minimal_user",
								Backends:                 []iketconfig.Backend{{URLPattern: "/"}},
							},
							{
								Path:                     "/orders-canary",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "tenant_only",
								Backends:                 []iketconfig.Backend{{URLPattern: "/", Host: "http://orders-canary.internal", Weight: 2}},
							},
						},
					},
				},
			},
		},
	}
	configBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal returned error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), configBytes, 0644); err != nil {
		t.Fatalf("WriteFile config returned error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "reader.jwt"), []byte(testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-123",
		"tenant_id": "acme",
		"iss":       "https://issuer.example.com",
	})), 0644); err != nil {
		t.Fatalf("WriteFile reader token returned error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "writer.jwt"), []byte(testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-456",
		"tenant_id": "beta",
		"iss":       "https://issuer.example.com",
	})), 0644); err != nil {
		t.Fatalf("WriteFile writer token returned error: %v", err)
	}

	leftDir := filepath.Join(root, "left")
	rightDir := filepath.Join(root, "right")
	for _, dir := range []string{leftDir, rightDir} {
		if err := os.MkdirAll(filepath.Join(dir, "scenarios"), 0755); err != nil {
			t.Fatalf("MkdirAll scenarios returned error: %v", err)
		}
	}
	leftScenarioPath := filepath.Join(leftDir, "scenarios", "orders-reader.yaml")
	rightScenarioPath := filepath.Join(rightDir, "scenarios", "orders-reader.yaml")
	leftScenario := `
name: orders-reader
config: ../../config.yaml
provider: main
authorizationPolicy: orders_access
route:
  path: /orders
  method: GET
bearerTokenFile: ../../reader.jwt
`
	rightScenario := `
name: orders-reader
config: ../../config.yaml
provider: main
authorizationPolicy: orders_access
route:
  path: /orders-canary
  method: GET
bearerTokenFile: ../../writer.jwt
`
	if err := os.WriteFile(leftScenarioPath, []byte(strings.TrimSpace(leftScenario)), 0644); err != nil {
		t.Fatalf("WriteFile left scenario returned error: %v", err)
	}
	if err := os.WriteFile(rightScenarioPath, []byte(strings.TrimSpace(rightScenario)), 0644); err != nil {
		t.Fatalf("WriteFile right scenario returned error: %v", err)
	}
	leftSuitePath := filepath.Join(leftDir, "suite.yaml")
	rightSuitePath := filepath.Join(rightDir, "suite.yaml")
	leftSuite := `
name: orders-suite-v1
scenarios:
  - ./scenarios/orders-reader.yaml
`
	rightSuite := `
name: orders-suite-v2
scenarios:
  - ./scenarios/orders-reader.yaml
`
	if err := os.WriteFile(leftSuitePath, []byte(strings.TrimSpace(leftSuite)), 0644); err != nil {
		t.Fatalf("WriteFile left suite returned error: %v", err)
	}
	if err := os.WriteFile(rightSuitePath, []byte(strings.TrimSpace(rightSuite)), 0644); err != nil {
		t.Fatalf("WriteFile right suite returned error: %v", err)
	}

	leftSpec, err := loadIdentityScenarioSuiteSpec(leftSuitePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteSpec left returned error: %v", err)
	}
	rightSpec, err := loadIdentityScenarioSuiteSpec(rightSuitePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteSpec right returned error: %v", err)
	}
	report, err := runIdentityScenarioSuiteDiff(leftSpec, leftSuitePath, rightSpec, rightSuitePath, 2*time.Second)
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteDiff returned error: %v", err)
	}
	if report.DifferenceCount == 0 {
		t.Fatalf("expected suite diff to report drift, got %#v", report)
	}
	output := captureStdout(t, func() {
		if err := printIdentityScenarioSuiteDiffReport(report); err != nil {
			t.Fatalf("printIdentityScenarioSuiteDiffReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity scenario suite diff",
		"suite_name: \"orders-suite-v1\" -> \"orders-suite-v2\"",
		"scenario.orders-reader.normalized_subject: \"user-123\" -> \"user-456\"",
		"scenario.orders-reader.route_path: \"/orders\" -> \"/orders-canary\"",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestIdentityScenarioSuiteDiffBaselineWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioSuiteDiffReport{
		LeftSuite:       filepath.Join(root, "left-suite.yaml"),
		RightSuite:      filepath.Join(root, "right-suite.yaml"),
		Success:         true,
		DifferenceCount: 2,
		Differences: []identityScenarioDiffEntry{
			{Field: "suite_name", Left: "orders-suite-v1", Right: "orders-suite-v2"},
			{Field: "scenario.orders-reader.route_path", Left: "/orders", Right: "/orders-canary"},
		},
	}
	baselinePath := filepath.Join(root, "suite-diff-baseline.yaml")
	if err := writeIdentityScenarioSuiteDiffBaseline(baselinePath, report); err != nil {
		t.Fatalf("writeIdentityScenarioSuiteDiffBaseline returned error: %v", err)
	}
	baseline, err := loadIdentityScenarioSuiteDiffBaseline(baselinePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteDiffBaseline returned error: %v", err)
	}
	mismatches := diffIdentityScenarioSuiteDiffBaseline(report, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected suite diff baseline to match, got %#v", mismatches)
	}
	modified := report
	modified.Differences = []identityScenarioDiffEntry{
		{Field: "suite_name", Left: "orders-suite-v1", Right: "orders-suite-v3"},
	}
	mismatches = diffIdentityScenarioSuiteDiffBaseline(modified, baseline)
	if len(mismatches) == 0 {
		t.Fatalf("expected suite diff baseline mismatches for modified report")
	}
	output := captureStdout(t, func() {
		err := printIdentityScenarioSuiteDiffBaselineVerification(baselinePath, mismatches)
		if err == nil {
			t.Fatalf("expected suite diff baseline verification to fail for mismatches")
		}
	})
	for _, expected := range []string{
		"Identity scenario suite diff baseline verification",
		"baseline_file: " + baselinePath,
		"suite_name:",
		"scenario.orders-reader.route_path:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestRunIdentityScenarioSuiteDiffPackSupportsRelativeSuiteFiles(t *testing.T) {
	root := t.TempDir()
	leftSuitePath := filepath.Join(root, "left-suite.yaml")
	rightSuitePath := filepath.Join(root, "right-suite.yaml")
	if err := os.WriteFile(leftSuitePath, []byte(strings.TrimSpace(`
name: orders-suite-v1
scenarios: []
`)), 0644); err != nil {
		t.Fatalf("WriteFile left suite returned error: %v", err)
	}
	if err := os.WriteFile(rightSuitePath, []byte(strings.TrimSpace(`
name: orders-suite-v2
scenarios: []
`)), 0644); err != nil {
		t.Fatalf("WriteFile right suite returned error: %v", err)
	}

	packPath := filepath.Join(root, "suite-diff-pack.yaml")
	if err := os.WriteFile(packPath, []byte(strings.TrimSpace(`
name: release-pack
description: reviewed migration bundle
defaults:
  owner: platform
  labels:
    - release-v2
  severity: warn
  expectDifferences: false
cases:
  - name: orders
    labels:
      - orders
    leftSuite: ./left-suite.yaml
    rightSuite: ./right-suite.yaml
`)), 0644); err != nil {
		t.Fatalf("WriteFile pack returned error: %v", err)
	}

	spec, err := loadIdentityScenarioSuiteDiffPackSpec(packPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteDiffPackSpec returned error: %v", err)
	}
	if got, want := spec.Cases[0].LeftSuite, leftSuitePath; got != want {
		t.Fatalf("expected resolved left suite %q, got %q", want, got)
	}
	if got, want := spec.Cases[0].RightSuite, rightSuitePath; got != want {
		t.Fatalf("expected resolved right suite %q, got %q", want, got)
	}
	runReport, err := runIdentityScenarioSuiteDiffPack(spec, packPath, time.Second, identityScenarioSuiteDiffPackRunOptions{
		ExcludeLabels: []string{"release-v2"},
		RequireOwner:  true,
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteDiffPack returned error: %v", err)
	}
	if !runReport.Success || runReport.Status != "passed" || runReport.SelectedCount != 0 || runReport.SkippedCount != 1 {
		t.Fatalf("expected inherited metadata run to pass with one skipped case, got success=%t status=%q selected=%d skipped=%d", runReport.Success, runReport.Status, runReport.SelectedCount, runReport.SkippedCount)
	}
	if got, want := runReport.Cases[0].SkipReason, "excluded_by_exclude_label_filter"; got != want {
		t.Fatalf("expected inherited label filter skip reason %q, got %q", want, got)
	}
	if got, want := runReport.Cases[0].Owner, "platform"; got != want {
		t.Fatalf("expected inherited owner %q, got %q", want, got)
	}
	if got, want := strings.Join(runReport.Cases[0].Labels, ","), "release-v2,orders"; got != want {
		t.Fatalf("expected merged labels %q, got %q", want, got)
	}
	if got, want := runReport.Cases[0].Severity, "warn"; got != want {
		t.Fatalf("expected inherited severity %q, got %q", want, got)
	}
	if runReport.Cases[0].ExpectDifferences == nil || *runReport.Cases[0].ExpectDifferences {
		t.Fatalf("expected inherited expectDifferences=false, got %#v", runReport.Cases[0].ExpectDifferences)
	}

	report := identityScenarioSuiteDiffPackRunReport{
		Name:          "release-pack",
		Description:   "reviewed migration bundle",
		PackFile:      packPath,
		Success:       true,
		Status:        "passed",
		CaseCount:     1,
		SelectedCount: 1,
		SkippedCount:  0,
		Passed:        1,
		Failed:        0,
		Warnings:      0,
		OutcomeCounts: map[string]int{
			"passed":  1,
			"warning": 0,
			"failed":  0,
		},
		Cases: []identityScenarioSuiteDiffCaseReport{
			{
				Name:    "orders",
				Success: true,
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       leftSuitePath,
					RightSuite:      rightSuitePath,
					Success:         true,
					DifferenceCount: 2,
				},
			},
		},
	}
	output := captureStdout(t, func() {
		if err := printIdentityScenarioSuiteDiffPackRunReport(report); err != nil {
			t.Fatalf("printIdentityScenarioSuiteDiffPackRunReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity scenario suite diff pack: release-pack",
		"status: passed",
		"OK    orders (",
		"differences=2",
		"Pack summary: 1 cases, 1 selected, 0 skipped, 1 passed, 0 warnings, 0 waived, 0 failed",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestRunIdentityScenarioSuiteDiffPackValidateOnlySkipsSuiteExecution(t *testing.T) {
	root := t.TempDir()
	leftSuitePath := filepath.Join(root, "left-suite.yaml")
	rightSuitePath := filepath.Join(root, "right-suite.yaml")
	for _, suitePath := range []string{leftSuitePath, rightSuitePath} {
		if err := os.WriteFile(suitePath, []byte(strings.TrimSpace(`
name: suite-with-missing-scenario
scenarios:
  - ./missing-scenario.yaml
`)), 0644); err != nil {
			t.Fatalf("WriteFile suite returned error: %v", err)
		}
	}

	packPath := filepath.Join(root, "suite-diff-pack.yaml")
	if err := os.WriteFile(packPath, []byte(strings.TrimSpace(`
name: release-pack
cases:
  - name: metadata-ok
    owner: platform
    labels: [orders]
    leftSuite: ./left-suite.yaml
    rightSuite: ./right-suite.yaml
    waiverUntil: 2026-06-01
    waiverReason: waiting for downstream rollout
  - name: metadata-bad
    severity: typo
    leftSuite: ./left-suite.yaml
    rightSuite: ./missing-right-suite.yaml
  - name: skipped-bad
    labels: [skip-me]
    leftSuite: ""
    rightSuite: ""
`)), 0644); err != nil {
		t.Fatalf("WriteFile pack returned error: %v", err)
	}
	spec, err := loadIdentityScenarioSuiteDiffPackSpec(packPath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteDiffPackSpec returned error: %v", err)
	}
	maxWaivers := 0
	report, err := runIdentityScenarioSuiteDiffPack(spec, packPath, time.Second, identityScenarioSuiteDiffPackRunOptions{
		ValidateOnly:                    true,
		ExcludeLabels:                   []string{"skip-me"},
		RequireOwner:                    true,
		MaxWaivers:                      &maxWaivers,
		FailOnWaiverExpiringWithin:      7 * 24 * time.Hour,
		FailOnWaiverExpiringWithinLabel: "7d",
		Now:                             time.Date(2026, 5, 28, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("runIdentityScenarioSuiteDiffPack validate-only returned error: %v", err)
	}
	if !report.ValidationOnly || !report.Validated {
		t.Fatalf("expected validation-only report, got validation_only=%t validated=%t", report.ValidationOnly, report.Validated)
	}
	if report.Success || report.Status != "failed" {
		t.Fatalf("expected validation metadata and waiver gate to fail report, got success=%t status=%q", report.Success, report.Status)
	}
	if got, want := report.SelectedCount, 2; got != want {
		t.Fatalf("expected %d selected cases, got %d", want, got)
	}
	if got, want := report.SkippedCount, 1; got != want {
		t.Fatalf("expected %d skipped case, got %d", want, got)
	}
	if got, want := report.Passed, 1; got != want {
		t.Fatalf("expected %d metadata-valid case, got %d", want, got)
	}
	if got, want := report.MetadataErrors, 3; got != want {
		t.Fatalf("expected %d metadata errors, got %d", want, got)
	}
	if got, want := strings.Join(report.Cases[1].MetadataErrors, ","), "owner_required,right_suite_not_found,severity_invalid"; got != want {
		t.Fatalf("expected metadata errors %q, got %q", want, got)
	}
	if got, want := report.Cases[0].Message, "metadata validated"; got != want {
		t.Fatalf("expected validate-only message %q, got %q", want, got)
	}
	if report.Cases[0].Diff.LeftSuite != leftSuitePath || report.Cases[0].Diff.RightSuite != rightSuitePath {
		t.Fatalf("expected validate-only diff to carry suite paths, got %#v", report.Cases[0].Diff)
	}
	if report.ActiveWaivers != 1 || report.ExpiringWaivers != 1 || strings.Join(report.GateFailures, ",") != "waiver_expiring,max_waivers" {
		t.Fatalf("expected expiring waiver budget gate, got active=%d expiring=%d failures=%#v", report.ActiveWaivers, report.ExpiringWaivers, report.GateFailures)
	}
}

func TestApplyIdentityScenarioSuiteDiffPackCaseDefaultsSupportsOverrides(t *testing.T) {
	defaultExpectDifferences := false
	caseExpectDifferences := true
	defaults := identityScenarioSuiteDiffPackDefaults{
		Owner:             " platform ",
		Labels:            []string{" release-v2 ", "orders"},
		Severity:          " warn ",
		ExpectDifferences: &defaultExpectDifferences,
	}

	inherited := applyIdentityScenarioSuiteDiffPackCaseDefaults(defaults, identityScenarioSuiteDiffCaseSpec{
		Name:   "orders",
		Labels: []string{"orders", "canary"},
	})
	if got, want := inherited.Owner, "platform"; got != want {
		t.Fatalf("expected inherited owner %q, got %q", want, got)
	}
	if got, want := strings.Join(inherited.Labels, ","), "release-v2,orders,canary"; got != want {
		t.Fatalf("expected inherited labels %q, got %q", want, got)
	}
	if got, want := inherited.Severity, "warn"; got != want {
		t.Fatalf("expected inherited severity %q, got %q", want, got)
	}
	if inherited.ExpectDifferences == nil || *inherited.ExpectDifferences {
		t.Fatalf("expected inherited expectDifferences=false, got %#v", inherited.ExpectDifferences)
	}
	metadataErrors := identityScenarioSuiteDiffPackCaseMetadataErrors(inherited, true)
	if len(metadataErrors) != 0 {
		t.Fatalf("expected inherited owner to satisfy require-owner, got %#v", metadataErrors)
	}
	selected, reason := shouldRunIdentityScenarioSuiteDiffPackCase(inherited, []string{"release-v2"}, nil, []string{"platform"})
	if !selected || reason != "" {
		t.Fatalf("expected inherited label and owner filters to select case, got selected=%t reason=%q", selected, reason)
	}

	overridden := applyIdentityScenarioSuiteDiffPackCaseDefaults(defaults, identityScenarioSuiteDiffCaseSpec{
		Name:              "security",
		Owner:             " security ",
		Labels:            []string{"pci"},
		Severity:          "block",
		ExpectDifferences: &caseExpectDifferences,
	})
	if got, want := overridden.Owner, "security"; got != want {
		t.Fatalf("expected case owner override %q, got %q", want, got)
	}
	if got, want := strings.Join(overridden.Labels, ","), "release-v2,orders,pci"; got != want {
		t.Fatalf("expected default labels plus case labels %q, got %q", want, got)
	}
	if got, want := overridden.Severity, "block"; got != want {
		t.Fatalf("expected case severity override %q, got %q", want, got)
	}
	if overridden.ExpectDifferences == nil || !*overridden.ExpectDifferences {
		t.Fatalf("expected case expectDifferences override true, got %#v", overridden.ExpectDifferences)
	}
}

func TestApplyIdentityScenarioSuiteDiffPackRunGatesSupportsWarningBudgets(t *testing.T) {
	maxWarnings := 1
	report := identityScenarioSuiteDiffPackRunReport{
		Success:       true,
		Status:        "warning",
		SelectedCount: 2,
		MinSelected:   1,
		Warnings:      2,
		FailOnWarning: true,
		MaxWarnings:   &maxWarnings,
	}
	applyIdentityScenarioSuiteDiffPackRunGates(&report)
	if report.Success || report.Status != "failed" {
		t.Fatalf("expected warning gates to fail report, got success=%t status=%q", report.Success, report.Status)
	}
	if got, want := strings.Join(report.GateFailures, ","), "fail_on_warning,max_warnings"; got != want {
		t.Fatalf("expected warning gate failures %q, got %q", want, got)
	}

	allowedWarnings := 2
	allowed := identityScenarioSuiteDiffPackRunReport{
		Success:       true,
		Status:        "warning",
		SelectedCount: 2,
		Warnings:      2,
		MaxWarnings:   &allowedWarnings,
	}
	applyIdentityScenarioSuiteDiffPackRunGates(&allowed)
	if !allowed.Success || allowed.Status != "warning" || len(allowed.GateFailures) != 0 {
		t.Fatalf("expected warning budget match to pass, got success=%t status=%q failures=%#v", allowed.Success, allowed.Status, allowed.GateFailures)
	}

	minSelected := identityScenarioSuiteDiffPackRunReport{
		Success:       true,
		Status:        "passed",
		SelectedCount: 0,
		MinSelected:   1,
	}
	applyIdentityScenarioSuiteDiffPackRunGates(&minSelected)
	if minSelected.Success || strings.Join(minSelected.GateFailures, ",") != "min_selected" {
		t.Fatalf("expected min-selected gate failure, got success=%t failures=%#v", minSelected.Success, minSelected.GateFailures)
	}
}

func TestBuildIdentityScenarioSuiteDiffPackOwnerSummary(t *testing.T) {
	summaries := buildIdentityScenarioSuiteDiffPackOwnerSummary([]identityScenarioSuiteDiffCaseReport{
		{Owner: "platform", Selected: true, Outcome: "passed"},
		{Owner: "platform", Selected: true, Outcome: "warning"},
		{Owner: "security", Selected: false, Outcome: "skipped"},
		{Owner: "", Selected: true, Outcome: "failed", MetadataErrors: []string{"owner_required", "severity_invalid"}},
		{Owner: "platform", Selected: true, Outcome: "waived"},
	})
	if got, want := len(summaries), 3; got != want {
		t.Fatalf("expected %d owner summaries, got %d: %#v", want, got, summaries)
	}
	if got, want := summaries[0].Owner, "platform"; got != want {
		t.Fatalf("expected first owner %q, got %q", want, got)
	}
	if summaries[0].Cases != 3 || summaries[0].Selected != 3 || summaries[0].Passed != 1 || summaries[0].Warnings != 1 || summaries[0].Waived != 1 {
		t.Fatalf("unexpected platform summary: %#v", summaries[0])
	}
	if got, want := summaries[1].Owner, "security"; got != want {
		t.Fatalf("expected second owner %q, got %q", want, got)
	}
	if summaries[1].Cases != 1 || summaries[1].Skipped != 1 {
		t.Fatalf("unexpected security summary: %#v", summaries[1])
	}
	if got, want := summaries[2].Owner, "(unowned)"; got != want {
		t.Fatalf("expected unowned bucket %q, got %q", want, got)
	}
	if summaries[2].Failed != 1 || summaries[2].MetadataErrors != 2 {
		t.Fatalf("unexpected unowned summary: %#v", summaries[2])
	}
}

func TestEvaluateIdentityScenarioSuiteDiffCaseOutcomeSupportsExpectedAndWarningModes(t *testing.T) {
	expectChange := true
	expectStable := false

	passedChange := identityScenarioSuiteDiffCaseReport{
		Severity:          "block",
		ExpectDifferences: &expectChange,
		Diff: identityScenarioSuiteDiffReport{
			Success:         true,
			DifferenceCount: 2,
		},
	}
	outcome, message, success := evaluateIdentityScenarioSuiteDiffCaseOutcome(passedChange)
	if outcome != "passed" || !success || !strings.Contains(message, "expected drift") {
		t.Fatalf("expected change case to pass, got outcome=%q success=%t message=%q", outcome, success, message)
	}

	failedStable := identityScenarioSuiteDiffCaseReport{
		Severity:          "block",
		ExpectDifferences: &expectStable,
		Diff: identityScenarioSuiteDiffReport{
			Success:         true,
			DifferenceCount: 1,
		},
	}
	outcome, message, success = evaluateIdentityScenarioSuiteDiffCaseOutcome(failedStable)
	if outcome != "failed" || success || !strings.Contains(message, "unexpected drift") {
		t.Fatalf("expected stable case to fail on drift, got outcome=%q success=%t message=%q", outcome, success, message)
	}

	warnOnly := identityScenarioSuiteDiffCaseReport{
		Severity:          "warn",
		ExpectDifferences: &expectStable,
		Diff: identityScenarioSuiteDiffReport{
			Success:         true,
			DifferenceCount: 3,
		},
	}
	outcome, message, success = evaluateIdentityScenarioSuiteDiffCaseOutcome(warnOnly)
	if outcome != "warning" || !success || !strings.Contains(message, "unexpected drift") {
		t.Fatalf("expected warn-only case to warn, got outcome=%q success=%t message=%q", outcome, success, message)
	}
}

func TestShouldRunIdentityScenarioSuiteDiffPackCaseSupportsLabelFilters(t *testing.T) {
	caseSpec := identityScenarioSuiteDiffCaseSpec{
		Name:   "orders",
		Owner:  "platform",
		Labels: []string{"orders", "release-v2"},
	}
	selected, reason := shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, []string{"orders"}, nil, nil)
	if !selected || reason != "" {
		t.Fatalf("expected include-label match to select case, got selected=%t reason=%q", selected, reason)
	}
	selected, reason = shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, []string{"billing"}, nil, nil)
	if selected || reason != "excluded_by_include_label_filter" {
		t.Fatalf("expected include-label miss to skip case, got selected=%t reason=%q", selected, reason)
	}
	selected, reason = shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, nil, []string{"release-v2"}, nil)
	if selected || reason != "excluded_by_exclude_label_filter" {
		t.Fatalf("expected exclude-label match to skip case, got selected=%t reason=%q", selected, reason)
	}
	selected, reason = shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, nil, nil, []string{"platform"})
	if !selected || reason != "" {
		t.Fatalf("expected owner match to select case, got selected=%t reason=%q", selected, reason)
	}
	selected, reason = shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, nil, nil, []string{"security"})
	if selected || reason != "excluded_by_owner_filter" {
		t.Fatalf("expected owner miss to skip case, got selected=%t reason=%q", selected, reason)
	}
	metadataErrors := identityScenarioSuiteDiffPackCaseMetadataErrors(identityScenarioSuiteDiffCaseSpec{Name: "missing-owner"}, true)
	if len(metadataErrors) != 1 || metadataErrors[0] != "owner_required" {
		t.Fatalf("expected owner_required metadata error, got %#v", metadataErrors)
	}
}

func TestRenderIdentityScenarioSuiteDiffPackFormats(t *testing.T) {
	maxWarnings := 0
	report := identityScenarioSuiteDiffPackRunReport{
		Name:          "release-pack",
		PackFile:      "/tmp/release-pack.yaml",
		FailOnWarning: true,
		MaxWarnings:   &maxWarnings,
		GateFailures:  []string{"fail_on_warning"},
		Report: identityScenarioSuiteDiffPackReportMetadata{
			ArtifactName: "Release Bundle",
			SuiteLabel:   "federation.release",
			Labels:       []string{"v2", "reviewed"},
		},
		Success:   false,
		Status:    "failed",
		CaseCount: 2,
		Passed:    1,
		Warnings:  0,
		Failed:    1,
		OutcomeCounts: map[string]int{
			"passed":  1,
			"warning": 0,
			"failed":  1,
		},
		Cases: []identityScenarioSuiteDiffCaseReport{
			{
				Name:    "stable-orders",
				Labels:  []string{"orders", "stable"},
				Outcome: "passed",
				Message: "expected stability preserved",
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       "left-orders.yaml",
					RightSuite:      "right-orders.yaml",
					DifferenceCount: 0,
				},
			},
			{
				Name:    "billing-drift",
				Owner:   "security",
				Labels:  []string{"billing", "canary"},
				Outcome: "failed",
				Message: "unexpected drift observed",
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       "left-billing.yaml",
					RightSuite:      "right-billing.yaml",
					DifferenceCount: 1,
					Differences: []identityScenarioDiffEntry{
						{Field: "scenario.reader.route_path", Left: "/billing", Right: "/billing-canary"},
					},
				},
			},
		},
	}

	junitBytes, err := renderIdentityScenarioSuiteDiffPackJUnit(report)
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteDiffPackJUnit returned error: %v", err)
	}
	junit := string(junitBytes)
	for _, expected := range []string{
		`<testsuites tests="2" failures="1">`,
		`<testsuite name="Release Bundle" tests="2" failures="1">`,
		`<testcase name="billing-drift" classname="federation.release.billing.canary">`,
		`owner=security`,
		`<failure message="unexpected drift observed">`,
	} {
		if !strings.Contains(junit, expected) {
			t.Fatalf("expected junit output to contain %q, got:\n%s", expected, junit)
		}
	}

	sarifBytes, err := renderIdentityScenarioSuiteDiffPackSARIF(report)
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteDiffPackSARIF returned error: %v", err)
	}
	sarif := string(sarifBytes)
	for _, expected := range []string{
		`"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`,
		`"name": "iket identity-scenario suite-diff-pack"`,
		`"ruleId": "identity-scenario.suite-diff-pack.gate"`,
		`"ruleId": "identity-scenario.suite-diff-pack.failed"`,
		`"partialFingerprints": {`,
		`"primaryLocationLineHash":`,
		`"case_name": "billing-drift"`,
		`"owner": "security"`,
		`"field": "scenario.reader.route_path"`,
	} {
		if !strings.Contains(sarif, expected) {
			t.Fatalf("expected sarif output to contain %q, got:\n%s", expected, sarif)
		}
	}

	markdown := renderIdentityScenarioSuiteDiffPackMarkdown(report)
	for _, expected := range []string{
		"# Identity Scenario Suite Diff Pack: Release Bundle",
		"- Status: `failed`",
		"- Suite label: `federation.release`",
		"- Labels: `v2`, `reviewed`",
		"- Fail on warning: `true`",
		"- Max warnings: 0",
		"- Gate failures: `fail_on_warning`",
		"| billing-drift (security) | failed | 1 | billing, canary |  | unexpected drift observed |",
	} {
		if !strings.Contains(markdown, expected) {
			t.Fatalf("expected markdown output to contain %q, got:\n%s", expected, markdown)
		}
	}
}

func TestIdentityScenarioSuiteDiffPackSARIFStableFingerprints(t *testing.T) {
	caseReport := identityScenarioSuiteDiffCaseReport{
		Name:     "billing-drift",
		Owner:    "security",
		Labels:   []string{"billing", "canary"},
		Outcome:  "failed",
		Severity: "block",
		Diff: identityScenarioSuiteDiffReport{
			LeftSuite:       "left-billing.yaml",
			RightSuite:      "right-billing.yaml",
			DifferenceCount: 1,
			Differences: []identityScenarioDiffEntry{
				{Field: "scenario.reader.route_path", Left: "/billing", Right: "/billing-canary"},
			},
		},
	}
	first := identityScenarioSuiteDiffPackSARIFCaseFingerprint("identity-scenario.suite-diff-pack.failed", caseReport)
	second := identityScenarioSuiteDiffPackSARIFCaseFingerprint("identity-scenario.suite-diff-pack.failed", caseReport)
	if first != second || len(first) != 64 {
		t.Fatalf("expected stable 64-character case fingerprint, got first=%q second=%q", first, second)
	}
	caseReport.Diff.Differences[0].Right = "/billing-v3"
	changed := identityScenarioSuiteDiffPackSARIFCaseFingerprint("identity-scenario.suite-diff-pack.failed", caseReport)
	if changed == first {
		t.Fatalf("expected fingerprint to change when diff content changes")
	}

	report := identityScenarioSuiteDiffPackRunReport{
		Name:          "release-pack",
		SelectedCount: 1,
		Warnings:      1,
		Failed:        0,
		GateFailures:  []string{"fail_on_warning"},
	}
	gateFirst := identityScenarioSuiteDiffPackSARIFGateFingerprint(report)
	gateSecond := identityScenarioSuiteDiffPackSARIFGateFingerprint(report)
	if gateFirst != gateSecond || len(gateFirst) != 64 {
		t.Fatalf("expected stable 64-character gate fingerprint, got first=%q second=%q", gateFirst, gateSecond)
	}
}

func TestIdentityScenarioSuiteDiffPackReportFormatSupportsSARIF(t *testing.T) {
	format, err := normalizeIdentityScenarioSuiteDiffPackReportFormat("sarif")
	if err != nil {
		t.Fatalf("normalizeIdentityScenarioSuiteDiffPackReportFormat returned error: %v", err)
	}
	if format != "sarif" {
		t.Fatalf("expected sarif format, got %q", format)
	}
	if _, err := normalizeIdentityScenarioSuiteDiffPackReportFormat("cyclonedx"); err == nil || !strings.Contains(err.Error(), "json, junit, sarif, or markdown") {
		t.Fatalf("expected unsupported format error to mention sarif, got %v", err)
	}
}

func TestIdentityScenarioSuiteDiffPackWaiversCoverFailedCases(t *testing.T) {
	now := time.Date(2026, 5, 28, 0, 0, 0, 0, time.UTC)
	caseSpec := identityScenarioSuiteDiffCaseSpec{
		Name:         "orders-drift",
		WaiverUntil:  "2026-06-01",
		WaiverReason: "waiting for downstream rollout",
	}
	waiverReport, expired, expiring, err := identityScenarioSuiteDiffPackCaseWaiverReport(caseSpec, now, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("identityScenarioSuiteDiffPackCaseWaiverReport returned error: %v", err)
	}
	if waiverReport == nil || waiverReport.Until != "2026-06-01" || expired || !expiring {
		t.Fatalf("expected active expiring waiver, got waiver=%#v expired=%t expiring=%t", waiverReport, expired, expiring)
	}
	caseReport := applyIdentityScenarioSuiteDiffPackWaiver(identityScenarioSuiteDiffCaseReport{
		Name:           "orders-drift",
		Success:        false,
		Outcome:        "failed",
		Message:        "unexpected drift observed",
		Waiver:         waiverReport,
		WaiverExpiring: expiring,
	})
	if !caseReport.Success || caseReport.Outcome != "waived" || caseReport.WaivedOutcome != "failed" {
		t.Fatalf("expected active waiver to waive failed case, got success=%t outcome=%q waived_outcome=%q", caseReport.Success, caseReport.Outcome, caseReport.WaivedOutcome)
	}
	if !strings.Contains(caseReport.Message, "waiting for downstream rollout") {
		t.Fatalf("expected waiver reason in message, got %q", caseReport.Message)
	}

	expiredWaiver, expired, expiring, err := identityScenarioSuiteDiffPackCaseWaiverReport(identityScenarioSuiteDiffCaseSpec{
		Name:         "expired",
		WaiverUntil:  "2026-05-01",
		WaiverReason: "old exception",
	}, now, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("expired waiver parse returned error: %v", err)
	}
	expiredCase := applyIdentityScenarioSuiteDiffPackWaiver(identityScenarioSuiteDiffCaseReport{
		Name:           "expired",
		Success:        false,
		Outcome:        "failed",
		Waiver:         expiredWaiver,
		WaiverExpired:  expired,
		WaiverExpiring: expiring,
	})
	if !expired || expiring || expiredCase.Outcome != "failed" {
		t.Fatalf("expected expired waiver to remain failed, got expired=%t expiring=%t outcome=%q", expired, expiring, expiredCase.Outcome)
	}
	if _, _, _, err := identityScenarioSuiteDiffPackCaseWaiverReport(identityScenarioSuiteDiffCaseSpec{WaiverUntil: "2026-06-01"}, now, 0); err == nil || err.Error() != "waiver_reason_required" {
		t.Fatalf("expected waiver_reason_required, got %v", err)
	}
	duration, err := parseIdentityScenarioSuiteDiffPackWaiverExpiringWithin("7d")
	if err != nil || duration != 7*24*time.Hour {
		t.Fatalf("expected 7d to parse as 168h, got duration=%s err=%v", duration, err)
	}
}

func TestApplyIdentityScenarioSuiteDiffPackRunGatesSupportsWaivers(t *testing.T) {
	maxWaivers := 0
	report := identityScenarioSuiteDiffPackRunReport{
		Success:                    true,
		Status:                     "warning",
		Waived:                     1,
		ExpiredWaivers:             1,
		ExpiringWaivers:            1,
		FailOnExpiredWaiver:        true,
		FailOnWaiverExpiringWithin: "7d",
		MaxWaivers:                 &maxWaivers,
	}
	applyIdentityScenarioSuiteDiffPackRunGates(&report)
	if report.Success || report.Status != "failed" {
		t.Fatalf("expected waiver gates to fail report, got success=%t status=%q", report.Success, report.Status)
	}
	if got, want := strings.Join(report.GateFailures, ","), "expired_waiver,waiver_expiring,max_waivers"; got != want {
		t.Fatalf("expected waiver gate failures %q, got %q", want, got)
	}
}

func TestRenderIdentityScenarioSuiteDiffPackJUnitPromotesWarningGateFailures(t *testing.T) {
	report := identityScenarioSuiteDiffPackRunReport{
		Name:          "release-pack",
		PackFile:      "/tmp/release-pack.yaml",
		Success:       true,
		Status:        "warning",
		CaseCount:     1,
		SelectedCount: 1,
		Warnings:      1,
		FailOnWarning: true,
		OutcomeCounts: map[string]int{"warning": 1},
		Cases: []identityScenarioSuiteDiffCaseReport{
			{
				Name:    "orders-warning",
				Outcome: "warning",
				Success: true,
				Message: "unexpected drift observed",
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       "left-orders.yaml",
					RightSuite:      "right-orders.yaml",
					DifferenceCount: 1,
				},
			},
		},
	}
	applyIdentityScenarioSuiteDiffPackRunGates(&report)
	junitBytes, err := renderIdentityScenarioSuiteDiffPackJUnit(report)
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteDiffPackJUnit returned error: %v", err)
	}
	junit := string(junitBytes)
	for _, expected := range []string{
		`<testsuites tests="1" failures="1">`,
		`<testsuite name="release-pack" tests="1" failures="1">`,
		`<failure message="unexpected drift observed">`,
		`gate_failures=fail_on_warning`,
	} {
		if !strings.Contains(junit, expected) {
			t.Fatalf("expected junit output to contain %q, got:\n%s", expected, junit)
		}
	}
	sarifBytes, err := renderIdentityScenarioSuiteDiffPackSARIF(report)
	if err != nil {
		t.Fatalf("renderIdentityScenarioSuiteDiffPackSARIF returned error: %v", err)
	}
	sarif := string(sarifBytes)
	for _, expected := range []string{
		`"ruleId": "identity-scenario.suite-diff-pack.warning"`,
		`"level": "error"`,
		`gate_failures=fail_on_warning`,
	} {
		if !strings.Contains(sarif, expected) {
			t.Fatalf("expected sarif output to contain %q, got:\n%s", expected, sarif)
		}
	}
}

func TestEmitIdentityScenarioSuiteDiffPackReportWritesFile(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioSuiteDiffPackRunReport{
		Name:      "release-pack",
		PackFile:  "/tmp/release-pack.yaml",
		Success:   true,
		Status:    "passed",
		CaseCount: 1,
		Passed:    1,
		Warnings:  0,
		Failed:    0,
		OutcomeCounts: map[string]int{
			"passed":  1,
			"warning": 0,
			"failed":  0,
		},
		Cases: []identityScenarioSuiteDiffCaseReport{
			{
				Name:    "stable-orders",
				Outcome: "passed",
				Message: "expected stability preserved",
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       "left-orders.yaml",
					RightSuite:      "right-orders.yaml",
					DifferenceCount: 0,
				},
			},
		},
	}
	outputPath := filepath.Join(root, "bundle.md")
	if err := printIdentityScenarioSuiteDiffPackReport(report, "markdown", outputPath); err != nil {
		t.Fatalf("printIdentityScenarioSuiteDiffPackReport returned error: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("ReadFile output returned error: %v", err)
	}
	content := string(data)
	for _, expected := range []string{
		"# Identity Scenario Suite Diff Pack: release-pack",
		"- Status: `passed`",
		"| stable-orders | passed | 0 |  |  | expected stability preserved |",
	} {
		if !strings.Contains(content, expected) {
			t.Fatalf("expected written report to contain %q, got:\n%s", expected, content)
		}
	}
}

func TestIdentityScenarioSuiteDiffPackBaselineWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	report := identityScenarioSuiteDiffPackRunReport{
		Name:      "release-pack",
		PackFile:  filepath.Join(root, "pack.yaml"),
		Success:   true,
		Status:    "passed",
		CaseCount: 2,
		Passed:    2,
		Warnings:  0,
		OutcomeCounts: map[string]int{
			"passed":  2,
			"warning": 0,
			"failed":  0,
		},
		Cases: []identityScenarioSuiteDiffCaseReport{
			{
				Name:    "orders",
				Success: true,
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       filepath.Join(root, "left-orders.yaml"),
					RightSuite:      filepath.Join(root, "right-orders.yaml"),
					Differences:     []identityScenarioDiffEntry{{Field: "suite_name", Left: "orders-v1", Right: "orders-v2"}},
					DifferenceCount: 1,
				},
			},
			{
				Name:    "billing",
				Success: true,
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:       filepath.Join(root, "left-billing.yaml"),
					RightSuite:      filepath.Join(root, "right-billing.yaml"),
					Differences:     []identityScenarioDiffEntry{{Field: "scenario.reader.route_path", Left: "/billing", Right: "/billing-canary"}},
					DifferenceCount: 1,
				},
			},
		},
	}
	baselinePath := filepath.Join(root, "suite-diff-pack-baseline.yaml")
	if err := writeIdentityScenarioSuiteDiffPackBaseline(baselinePath, report); err != nil {
		t.Fatalf("writeIdentityScenarioSuiteDiffPackBaseline returned error: %v", err)
	}
	baseline, err := loadIdentityScenarioSuiteDiffPackBaseline(baselinePath)
	if err != nil {
		t.Fatalf("loadIdentityScenarioSuiteDiffPackBaseline returned error: %v", err)
	}
	mismatches := diffIdentityScenarioSuiteDiffPackBaseline(report, baseline)
	if len(mismatches) != 0 {
		t.Fatalf("expected suite diff pack baseline to match, got %#v", mismatches)
	}
	modified := report
	modified.Cases = append([]identityScenarioSuiteDiffCaseReport(nil), report.Cases...)
	modified.Cases[1].Diff.Differences = []identityScenarioDiffEntry{{Field: "scenario.reader.route_path", Left: "/billing", Right: "/billing-v3"}}
	mismatches = diffIdentityScenarioSuiteDiffPackBaseline(modified, baseline)
	if len(mismatches) == 0 {
		t.Fatalf("expected suite diff pack baseline mismatches for modified report")
	}
	output := captureStdout(t, func() {
		err := printIdentityScenarioSuiteDiffPackBaselineVerification(baselinePath, mismatches)
		if err == nil {
			t.Fatalf("expected suite diff pack baseline verification to fail for mismatches")
		}
	})
	for _, expected := range []string{
		"Identity scenario suite diff pack baseline verification",
		"baseline_file: " + baselinePath,
		"case.billing.scenario.reader.route_path:",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}
