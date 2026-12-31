package main

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type identityScenarioRouteInput struct {
	Path      string   `json:"path" yaml:"path"`
	Method    string   `json:"method" yaml:"method"`
	Headers   []string `json:"headers" yaml:"headers"`
	BucketKey string   `json:"bucket_key" yaml:"bucketKey"`
}

type identityScenarioExpectations struct {
	NormalizedSubject            string            `json:"normalized_subject" yaml:"normalizedSubject"`
	ComparedNormalizedSubject    string            `json:"compared_normalized_subject" yaml:"comparedNormalizedSubject"`
	LDAPBindSubject              string            `json:"ldap_bind_subject,omitempty" yaml:"ldapBindSubject,omitempty"`
	LDAPBindGroupsAll            []string          `json:"ldap_bind_groups_all,omitempty" yaml:"ldapBindGroupsAll,omitempty"`
	LDAPBindRolesAll             []string          `json:"ldap_bind_roles_all,omitempty" yaml:"ldapBindRolesAll,omitempty"`
	AuthorizationAllowed         *bool             `json:"authorization_allowed,omitempty" yaml:"authorizationAllowed,omitempty"`
	ComparedAuthorizationAllowed *bool             `json:"compared_authorization_allowed,omitempty" yaml:"comparedAuthorizationAllowed,omitempty"`
	RouteMatched                 *bool             `json:"route_matched,omitempty" yaml:"routeMatched,omitempty"`
	ComparedRouteMatched         *bool             `json:"compared_route_matched,omitempty" yaml:"comparedRouteMatched,omitempty"`
	RouteAccessOutcome           string            `json:"route_access_outcome,omitempty" yaml:"routeAccessOutcome,omitempty"`
	ComparedRouteAccessOutcome   string            `json:"compared_route_access_outcome,omitempty" yaml:"comparedRouteAccessOutcome,omitempty"`
	ProjectedHeaders             map[string]string `json:"projected_headers,omitempty" yaml:"projectedHeaders,omitempty"`
	ComparedProjectedHeaders     map[string]string `json:"compared_projected_headers,omitempty" yaml:"comparedProjectedHeaders,omitempty"`
	SelectedBackendHost          string            `json:"selected_backend_host,omitempty" yaml:"selectedBackendHost,omitempty"`
	ComparedSelectedBackendHost  string            `json:"compared_selected_backend_host,omitempty" yaml:"comparedSelectedBackendHost,omitempty"`
}

type identityScenarioSpec struct {
	Name                          string                       `json:"name" yaml:"name"`
	Description                   string                       `json:"description,omitempty" yaml:"description,omitempty"`
	Owner                         string                       `json:"owner,omitempty" yaml:"owner,omitempty"`
	Labels                        []string                     `json:"labels,omitempty" yaml:"labels,omitempty"`
	Config                        string                       `json:"config,omitempty" yaml:"config,omitempty"`
	Provider                      string                       `json:"provider" yaml:"provider"`
	ClaimMap                      string                       `json:"claim_map,omitempty" yaml:"claimMap,omitempty"`
	SampleClaimsFile              string                       `json:"sample_claims_file,omitempty" yaml:"sampleClaimsFile,omitempty"`
	SampleClaims                  map[string]interface{}       `json:"sample_claims,omitempty" yaml:"sampleClaims,omitempty"`
	BearerToken                   string                       `json:"bearer_token,omitempty" yaml:"bearerToken,omitempty"`
	BearerTokenFile               string                       `json:"bearer_token_file,omitempty" yaml:"bearerTokenFile,omitempty"`
	LiveTokenIntrospection        bool                         `json:"live_token_introspection,omitempty" yaml:"liveTokenIntrospection,omitempty"`
	LDAPUsername                  string                       `json:"ldap_username,omitempty" yaml:"ldapUsername,omitempty"`
	LDAPPasswordRef               string                       `json:"ldap_password_ref,omitempty" yaml:"ldapPasswordRef,omitempty"`
	CompareClaimMap               string                       `json:"compare_claim_map,omitempty" yaml:"compareClaimMap,omitempty"`
	CompareSampleClaimsFile       string                       `json:"compare_sample_claims_file,omitempty" yaml:"compareSampleClaimsFile,omitempty"`
	CompareSampleClaims           map[string]interface{}       `json:"compare_sample_claims,omitempty" yaml:"compareSampleClaims,omitempty"`
	CompareBearerToken            string                       `json:"compare_bearer_token,omitempty" yaml:"compareBearerToken,omitempty"`
	CompareBearerTokenFile        string                       `json:"compare_bearer_token_file,omitempty" yaml:"compareBearerTokenFile,omitempty"`
	CompareLiveTokenIntrospection bool                         `json:"compare_live_token_introspection,omitempty" yaml:"compareLiveTokenIntrospection,omitempty"`
	AuthorizationPolicy           string                       `json:"authorization_policy,omitempty" yaml:"authorizationPolicy,omitempty"`
	Route                         identityScenarioRouteInput   `json:"route" yaml:"route"`
	CompareRoute                  identityScenarioRouteInput   `json:"compare_route" yaml:"compareRoute"`
	Expect                        identityScenarioExpectations `json:"expect,omitempty" yaml:"expect,omitempty"`
}

type identityScenarioInitOptions struct {
	Provider            string
	Config              string
	Output              string
	RoutePath           string
	RouteMethod         string
	AuthorizationPolicy string
	ClaimMap            string
	LDAPUsername        string
	LDAPPasswordRef     string
	BearerTokenFile     string
}

type identityScenarioSuiteInitOptions struct {
	Name        string
	Description string
	Owner       string
	Labels      []string
	Scenarios   []string
	Output      string
}

type identityScenarioMatrixInitOptions struct {
	Name                string
	Description         string
	Provider            string
	Config              string
	Output              string
	RoutePath           string
	RouteMethod         string
	AuthorizationPolicy string
	ClaimMap            string
	Owner               string
	Labels              []string
	Tenant              string
	AllowedCaseName     string
	DeniedCaseName      string
	AllowedSubject      string
	DeniedSubject       string
	AllowedScopes       []string
	DeniedScopes        []string
}

type identityScenarioMatrixRunOptions struct {
	CaseSelectors []string
	Governance    identityScenarioSuiteValidationGovernanceOptions
}

type identityScenarioMatrixSuiteWriteOptions struct {
	Output         string
	ScenarioDir    string
	Format         string
	ScenarioFormat string
	CaseSelectors  []string
	Governance     identityScenarioSuiteValidationGovernanceOptions
}

type identityScenarioMatrixSelectionOptions struct {
	CaseSelectors []string
	Governance    identityScenarioSuiteValidationGovernanceOptions
}

type identityScenarioMatrixSelectionCaseReport struct {
	Index                int      `json:"index"`
	Selector             string   `json:"selector"`
	Name                 string   `json:"name"`
	Description          string   `json:"description,omitempty"`
	Owner                string   `json:"owner,omitempty"`
	Labels               []string `json:"labels,omitempty"`
	Selected             bool     `json:"selected"`
	SkipReason           string   `json:"skip_reason,omitempty"`
	MetadataErrors       []string `json:"metadata_errors,omitempty"`
	Subject              string   `json:"subject,omitempty"`
	UserID               string   `json:"user_id,omitempty"`
	Username             string   `json:"username,omitempty"`
	Email                string   `json:"email,omitempty"`
	ClientID             string   `json:"client_id,omitempty"`
	Tenant               string   `json:"tenant,omitempty"`
	Roles                []string `json:"roles,omitempty"`
	Groups               []string `json:"groups,omitempty"`
	Scopes               []string `json:"scopes,omitempty"`
	Audience             []string `json:"audience,omitempty"`
	RouteAccessOutcome   string   `json:"route_access_outcome,omitempty"`
	AuthorizationAllowed *bool    `json:"authorization_allowed,omitempty"`
}

type identityScenarioMatrixSelectionReport struct {
	Name                string                                      `json:"name"`
	Description         string                                      `json:"description,omitempty"`
	MatrixFile          string                                      `json:"matrix_file"`
	Config              string                                      `json:"config,omitempty"`
	Provider            string                                      `json:"provider,omitempty"`
	ClaimMap            string                                      `json:"claim_map,omitempty"`
	AuthorizationPolicy string                                      `json:"authorization_policy,omitempty"`
	Route               identityScenarioRouteInput                  `json:"route"`
	Valid               bool                                        `json:"valid"`
	TotalCases          int                                         `json:"total_cases"`
	SelectedCount       int                                         `json:"selected_count"`
	SkippedCount        int                                         `json:"skipped_count"`
	MetadataErrorCount  int                                         `json:"metadata_error_count,omitempty"`
	CaseSelectors       []string                                    `json:"case_selectors,omitempty"`
	MinSelected         int                                         `json:"min_selected,omitempty"`
	StrictCI            bool                                        `json:"strict_ci,omitempty"`
	AdoptionCI          bool                                        `json:"adoption_ci,omitempty"`
	FailOnSkipped       bool                                        `json:"fail_on_skipped,omitempty"`
	MaxSkipped          *int                                        `json:"max_skipped,omitempty"`
	SkippedGateFailed   bool                                        `json:"skipped_gate_failed,omitempty"`
	SkippedBudgetFailed bool                                        `json:"skipped_budget_failed,omitempty"`
	RequireOwner        bool                                        `json:"require_owner,omitempty"`
	OwnerFilters        []string                                    `json:"owner_filters,omitempty"`
	IncludeLabels       []string                                    `json:"include_labels,omitempty"`
	ExcludeLabels       []string                                    `json:"exclude_labels,omitempty"`
	GateFailures        []string                                    `json:"gate_failures,omitempty"`
	Cases               []identityScenarioMatrixSelectionCaseReport `json:"cases"`
}

type identityScenarioMatrixCaseExplainReport struct {
	Name                string                         `json:"name"`
	Description         string                         `json:"description,omitempty"`
	MatrixFile          string                         `json:"matrix_file"`
	Selector            string                         `json:"selector"`
	CaseIndex           int                            `json:"case_index"`
	CaseSelector        string                         `json:"case_selector"`
	CaseName            string                         `json:"case_name"`
	CaseLocation        string                         `json:"case_location"`
	Config              string                         `json:"config,omitempty"`
	Provider            string                         `json:"provider,omitempty"`
	ClaimMap            string                         `json:"claim_map,omitempty"`
	AuthorizationPolicy string                         `json:"authorization_policy,omitempty"`
	Route               identityScenarioRouteInput     `json:"route"`
	Defaults            identityScenarioMatrixCaseSpec `json:"defaults"`
	MatrixCase          identityScenarioMatrixCaseSpec `json:"matrix_case"`
	EffectiveCase       identityScenarioMatrixCaseSpec `json:"effective_case"`
	Scenario            identityScenarioSpec           `json:"scenario"`
	NextCommands        []string                       `json:"next_commands,omitempty"`
}

type identityScenarioConformancePackOptions struct {
	Output              string
	Provider            string
	Config              string
	Owner               string
	Labels              []string
	RoutePath           string
	RouteMethod         string
	AuthorizationPolicy string
	ClaimMap            string
	LDAPUsername        string
	LDAPPasswordRef     string
}

type identityScenarioConformancePackFile struct {
	Path    string
	Content string
}

type identityScenarioConformanceProfile struct {
	Name        string
	Slug        string
	Kind        string
	Provider    string
	Description string
	Labels      []string
}

type identityScenarioMatrixSpec struct {
	Name                string                           `json:"name" yaml:"name"`
	Description         string                           `json:"description,omitempty" yaml:"description,omitempty"`
	Config              string                           `json:"config,omitempty" yaml:"config,omitempty"`
	Provider            string                           `json:"provider" yaml:"provider"`
	ClaimMap            string                           `json:"claim_map,omitempty" yaml:"claimMap,omitempty"`
	AuthorizationPolicy string                           `json:"authorization_policy,omitempty" yaml:"authorizationPolicy,omitempty"`
	Route               identityScenarioRouteInput       `json:"route" yaml:"route"`
	Defaults            identityScenarioMatrixCaseSpec   `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Cases               []identityScenarioMatrixCaseSpec `json:"cases" yaml:"cases"`
}

type identityScenarioMatrixCaseSpec struct {
	Name        string                       `json:"name" yaml:"name"`
	Description string                       `json:"description,omitempty" yaml:"description,omitempty"`
	Owner       string                       `json:"owner,omitempty" yaml:"owner,omitempty"`
	Labels      []string                     `json:"labels,omitempty" yaml:"labels,omitempty"`
	Subject     string                       `json:"subject,omitempty" yaml:"subject,omitempty"`
	UserID      string                       `json:"user_id,omitempty" yaml:"userId,omitempty"`
	Username    string                       `json:"username,omitempty" yaml:"username,omitempty"`
	Email       string                       `json:"email,omitempty" yaml:"email,omitempty"`
	ClientID    string                       `json:"client_id,omitempty" yaml:"clientId,omitempty"`
	Issuer      string                       `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	Tenant      string                       `json:"tenant,omitempty" yaml:"tenant,omitempty"`
	Audience    []string                     `json:"audience,omitempty" yaml:"audience,omitempty"`
	Roles       []string                     `json:"roles,omitempty" yaml:"roles,omitempty"`
	Groups      []string                     `json:"groups,omitempty" yaml:"groups,omitempty"`
	Scopes      []string                     `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	Claims      map[string]interface{}       `json:"claims,omitempty" yaml:"claims,omitempty"`
	Expect      identityScenarioExpectations `json:"expect,omitempty" yaml:"expect,omitempty"`
}

type identityScenarioCIWorkflowOptions struct {
	SuitePath                 string
	MatrixPath                string
	Preset                    string
	Output                    string
	WorkflowName              string
	RunName                   string
	JobName                   string
	ArtifactName              string
	SelectedSuiteOutput       string
	ScenarioDir               string
	ArtifactPrefix            string
	Runner                    string
	Environment               string
	TimeoutMinutes            int
	ArtifactRetentionDays     int
	ArtifactIfNoFilesFound    string
	Env                       []string
	SecretEnv                 []string
	Permissions               []string
	BaselinePath              string
	SelectedSuiteBaselinePath string
	InstallCommand            string
	WithLiveSuite             bool
	LiveSuiteIf               string
	WithLiveMatrix            bool
	LiveMatrixIf              string
	WithLiveSelectedSuite     bool
	FailureSummaryOnly        bool
	FailureAnnotations        bool
	FailureSARIF              bool
	FailureSARIFUpload        bool
	FailureSARIFCategory      string
	FailureSARIFUploadIf      string
	FailureAnnotationLimit    int
	DisableWorkflowDispatch   bool
	EnableConcurrency         bool
	ConcurrencyGroup          string
	Branches                  []string
	TriggerPaths              []string
	Schedules                 []string
	CaseSelectors             []string
	Owners                    []string
	IncludeLabels             []string
	ExcludeLabels             []string
}

type identityScenarioCIWorkflowEnvVar struct {
	Name       string
	Value      string
	SecretName string
}

type identityScenarioCIWorkflowPermission struct {
	Scope string
	Level string
}

type identityScenarioSuitePlanOptions struct {
	SelectedSuiteOutput string
	BaselinePath        string
	ArtifactPrefix      string
	WithLiveSuite       bool
}

type identityScenarioMatrixPlanOptions struct {
	SelectedSuiteOutput       string
	BaselinePath              string
	SelectedSuiteBaselinePath string
	ScenarioDir               string
	ArtifactPrefix            string
	WithLiveMatrix            bool
	WithLiveSelectedSuite     bool
}

type identityScenarioValidationCheck struct {
	Level   string `json:"level"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

type identityScenarioValidationReport struct {
	ScenarioFile        string                            `json:"scenario_file"`
	Name                string                            `json:"name,omitempty"`
	Config              string                            `json:"config,omitempty"`
	Provider            string                            `json:"provider,omitempty"`
	Owner               string                            `json:"owner,omitempty"`
	Labels              []string                          `json:"labels,omitempty"`
	Selected            bool                              `json:"selected,omitempty"`
	SkipReason          string                            `json:"skip_reason,omitempty"`
	Valid               bool                              `json:"valid"`
	FailOnWarning       bool                              `json:"fail_on_warning,omitempty"`
	MaxWarnings         *int                              `json:"max_warnings,omitempty"`
	WarningGateFailed   bool                              `json:"warning_gate_failed,omitempty"`
	WarningBudgetFailed bool                              `json:"warning_budget_failed,omitempty"`
	Errors              int                               `json:"errors"`
	Warnings            int                               `json:"warnings"`
	Checks              []identityScenarioValidationCheck `json:"checks"`
}

type identityScenarioSuiteValidationReport struct {
	Kind                string                             `json:"kind,omitempty"`
	SuiteFile           string                             `json:"suite_file"`
	Name                string                             `json:"name,omitempty"`
	Description         string                             `json:"description,omitempty"`
	Owner               string                             `json:"owner,omitempty"`
	Labels              []string                           `json:"labels,omitempty"`
	Valid               bool                               `json:"valid"`
	FailOnWarning       bool                               `json:"fail_on_warning,omitempty"`
	MaxWarnings         *int                               `json:"max_warnings,omitempty"`
	WarningGateFailed   bool                               `json:"warning_gate_failed,omitempty"`
	WarningBudgetFailed bool                               `json:"warning_budget_failed,omitempty"`
	Errors              int                                `json:"errors"`
	Warnings            int                                `json:"warnings"`
	TotalScenarios      int                                `json:"total_scenarios,omitempty"`
	ScenarioCount       int                                `json:"scenario_count"`
	SelectedCount       int                                `json:"selected_count,omitempty"`
	SkippedCount        int                                `json:"skipped_count,omitempty"`
	MetadataErrorCount  int                                `json:"metadata_error_count,omitempty"`
	MinSelected         int                                `json:"min_selected,omitempty"`
	StrictCI            bool                               `json:"strict_ci,omitempty"`
	AdoptionCI          bool                               `json:"adoption_ci,omitempty"`
	FailOnSkipped       bool                               `json:"fail_on_skipped,omitempty"`
	MaxSkipped          *int                               `json:"max_skipped,omitempty"`
	SkippedGateFailed   bool                               `json:"skipped_gate_failed,omitempty"`
	SkippedBudgetFailed bool                               `json:"skipped_budget_failed,omitempty"`
	RequireOwner        bool                               `json:"require_owner,omitempty"`
	OwnerFilters        []string                           `json:"owner_filters,omitempty"`
	IncludeLabels       []string                           `json:"include_labels,omitempty"`
	ExcludeLabels       []string                           `json:"exclude_labels,omitempty"`
	Checks              []identityScenarioValidationCheck  `json:"checks,omitempty"`
	Scenarios           []identityScenarioValidationReport `json:"scenarios,omitempty"`
}

type identityScenarioExpectationResult struct {
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Success  bool   `json:"success"`
}

type identityScenarioRunReport struct {
	Name               string                              `json:"name"`
	Description        string                              `json:"description,omitempty"`
	ScenarioFile       string                              `json:"scenario_file"`
	Config             string                              `json:"config,omitempty"`
	Owner              string                              `json:"owner,omitempty"`
	Labels             []string                            `json:"labels,omitempty"`
	Selected           bool                                `json:"selected,omitempty"`
	SkipReason         string                              `json:"skip_reason,omitempty"`
	MetadataErrors     []string                            `json:"metadata_errors,omitempty"`
	Source             string                              `json:"source"`
	Provider           string                              `json:"provider"`
	Success            bool                                `json:"success"`
	Passed             int                                 `json:"passed"`
	Failed             int                                 `json:"failed"`
	ExpectationResults []identityScenarioExpectationResult `json:"expectation_results,omitempty"`
	Report             identityProviderTestReport          `json:"report"`
}

type identityScenarioSuiteSpec struct {
	Name        string                              `json:"name" yaml:"name"`
	Description string                              `json:"description,omitempty" yaml:"description,omitempty"`
	Owner       string                              `json:"owner,omitempty" yaml:"owner,omitempty"`
	Labels      []string                            `json:"labels,omitempty" yaml:"labels,omitempty"`
	Scenarios   []identityScenarioSuiteScenarioSpec `json:"scenarios" yaml:"scenarios"`
}

type identityScenarioSuiteScenarioSpec struct {
	Path   string   `json:"path" yaml:"path"`
	Name   string   `json:"name,omitempty" yaml:"name,omitempty"`
	Owner  string   `json:"owner,omitempty" yaml:"owner,omitempty"`
	Labels []string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

func (spec *identityScenarioSuiteScenarioSpec) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		spec.Path = strings.TrimSpace(value.Value)
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(value.Content); i += 2 {
			key := strings.TrimSpace(value.Content[i].Value)
			item := value.Content[i+1]
			switch key {
			case "path", "scenario", "file":
				if item.Kind != yaml.ScalarNode {
					return fmt.Errorf("scenario %s must be a string", key)
				}
				spec.Path = strings.TrimSpace(item.Value)
			case "name":
				if item.Kind != yaml.ScalarNode {
					return fmt.Errorf("scenario name must be a string")
				}
				spec.Name = strings.TrimSpace(item.Value)
			case "owner":
				if item.Kind != yaml.ScalarNode {
					return fmt.Errorf("scenario owner must be a string")
				}
				spec.Owner = strings.TrimSpace(item.Value)
			case "labels", "label", "tags", "tag":
				labels, err := identityScenarioSuiteScenarioLabelsFromYAML(item)
				if err != nil {
					return err
				}
				spec.Labels = append(spec.Labels, labels...)
			}
		}
		return nil
	default:
		return fmt.Errorf("suite scenario entry must be a path string or metadata object")
	}
}

func (spec *identityScenarioSuiteScenarioSpec) UnmarshalJSON(data []byte) error {
	var path string
	if err := json.Unmarshal(data, &path); err == nil {
		spec.Path = strings.TrimSpace(path)
		return nil
	}
	var raw struct {
		Path     string   `json:"path"`
		Scenario string   `json:"scenario"`
		File     string   `json:"file"`
		Name     string   `json:"name"`
		Owner    string   `json:"owner"`
		Labels   []string `json:"labels"`
		Tags     []string `json:"tags"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	spec.Path = strings.TrimSpace(firstNonEmpty(raw.Path, raw.Scenario, raw.File))
	spec.Name = strings.TrimSpace(raw.Name)
	spec.Owner = strings.TrimSpace(raw.Owner)
	spec.Labels = append(spec.Labels, raw.Labels...)
	spec.Labels = append(spec.Labels, raw.Tags...)
	return nil
}

func identityScenarioSuiteScenarioLabelsFromYAML(value *yaml.Node) ([]string, error) {
	switch value.Kind {
	case yaml.ScalarNode:
		trimmed := strings.TrimSpace(value.Value)
		if trimmed == "" {
			return nil, nil
		}
		return []string{trimmed}, nil
	case yaml.SequenceNode:
		labels := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("scenario labels must contain strings")
			}
			trimmed := strings.TrimSpace(item.Value)
			if trimmed != "" {
				labels = append(labels, trimmed)
			}
		}
		return labels, nil
	default:
		return nil, fmt.Errorf("scenario labels must be a string or string list")
	}
}

type identityScenarioSuiteDiffCaseSpec struct {
	Name              string                              `json:"name" yaml:"name"`
	Description       string                              `json:"description,omitempty" yaml:"description,omitempty"`
	Owner             string                              `json:"owner,omitempty" yaml:"owner,omitempty"`
	LeftSuite         string                              `json:"left_suite" yaml:"leftSuite"`
	RightSuite        string                              `json:"right_suite" yaml:"rightSuite"`
	Labels            []string                            `json:"labels,omitempty" yaml:"labels,omitempty"`
	Severity          string                              `json:"severity,omitempty" yaml:"severity,omitempty"`
	ExpectDifferences *bool                               `json:"expect_differences,omitempty" yaml:"expectDifferences,omitempty"`
	Waiver            identityScenarioSuiteDiffPackWaiver `json:"waiver,omitempty" yaml:"waiver,omitempty"`
	WaiverUntil       string                              `json:"waiver_until,omitempty" yaml:"waiverUntil,omitempty"`
	WaiverReason      string                              `json:"waiver_reason,omitempty" yaml:"waiverReason,omitempty"`
}

type identityScenarioSuiteDiffPackDefaults struct {
	Owner             string                              `json:"owner,omitempty" yaml:"owner,omitempty"`
	Labels            []string                            `json:"labels,omitempty" yaml:"labels,omitempty"`
	Severity          string                              `json:"severity,omitempty" yaml:"severity,omitempty"`
	ExpectDifferences *bool                               `json:"expect_differences,omitempty" yaml:"expectDifferences,omitempty"`
	Waiver            identityScenarioSuiteDiffPackWaiver `json:"waiver,omitempty" yaml:"waiver,omitempty"`
	WaiverUntil       string                              `json:"waiver_until,omitempty" yaml:"waiverUntil,omitempty"`
	WaiverReason      string                              `json:"waiver_reason,omitempty" yaml:"waiverReason,omitempty"`
}

type identityScenarioSuiteDiffPackWaiver struct {
	Until  string `json:"until,omitempty" yaml:"until,omitempty"`
	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

type identityScenarioSuiteDiffPackReportMetadata struct {
	ArtifactName string   `json:"artifact_name,omitempty" yaml:"artifactName,omitempty"`
	SuiteLabel   string   `json:"suite_label,omitempty" yaml:"suiteLabel,omitempty"`
	Labels       []string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

type identityScenarioSuiteDiffPackSpec struct {
	Name        string                                      `json:"name" yaml:"name"`
	Description string                                      `json:"description,omitempty" yaml:"description,omitempty"`
	Defaults    identityScenarioSuiteDiffPackDefaults       `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Report      identityScenarioSuiteDiffPackReportMetadata `json:"report,omitempty" yaml:"report,omitempty"`
	Cases       []identityScenarioSuiteDiffCaseSpec         `json:"cases" yaml:"cases"`
}

type identityScenarioSuiteRunReport struct {
	Name                string                      `json:"name"`
	Description         string                      `json:"description,omitempty"`
	SuiteFile           string                      `json:"suite_file"`
	Owner               string                      `json:"owner,omitempty"`
	Labels              []string                    `json:"labels,omitempty"`
	Success             bool                        `json:"success"`
	TotalScenarios      int                         `json:"total_scenarios,omitempty"`
	ScenarioCount       int                         `json:"scenario_count"`
	SelectedCount       int                         `json:"selected_count,omitempty"`
	SkippedCount        int                         `json:"skipped_count,omitempty"`
	MinSelected         int                         `json:"min_selected,omitempty"`
	StrictCI            bool                        `json:"strict_ci,omitempty"`
	AdoptionCI          bool                        `json:"adoption_ci,omitempty"`
	FailOnSkipped       bool                        `json:"fail_on_skipped,omitempty"`
	MaxSkipped          *int                        `json:"max_skipped,omitempty"`
	SkippedGateFailed   bool                        `json:"skipped_gate_failed,omitempty"`
	SkippedBudgetFailed bool                        `json:"skipped_budget_failed,omitempty"`
	RequireOwner        bool                        `json:"require_owner,omitempty"`
	OwnerFilters        []string                    `json:"owner_filters,omitempty"`
	IncludeLabels       []string                    `json:"include_labels,omitempty"`
	ExcludeLabels       []string                    `json:"exclude_labels,omitempty"`
	GateFailures        []string                    `json:"gate_failures,omitempty"`
	Passed              int                         `json:"passed"`
	Failed              int                         `json:"failed"`
	Scenarios           []identityScenarioRunReport `json:"scenarios"`
}

type identityScenarioSuiteBaseline struct {
	Name      string                      `json:"name" yaml:"name"`
	SuiteFile string                      `json:"suite_file" yaml:"suiteFile"`
	Scenarios []identityScenarioRunReport `json:"scenarios" yaml:"scenarios"`
}

type identityScenarioSuiteDiffCaseReport struct {
	Name              string                                     `json:"name"`
	Description       string                                     `json:"description,omitempty"`
	Owner             string                                     `json:"owner,omitempty"`
	Labels            []string                                   `json:"labels,omitempty"`
	Selected          bool                                       `json:"selected,omitempty"`
	SkipReason        string                                     `json:"skip_reason,omitempty"`
	MetadataErrors    []string                                   `json:"metadata_errors,omitempty"`
	Success           bool                                       `json:"success"`
	Severity          string                                     `json:"severity,omitempty"`
	ExpectDifferences *bool                                      `json:"expect_differences,omitempty"`
	Waiver            *identityScenarioSuiteDiffPackWaiverReport `json:"waiver,omitempty"`
	WaiverExpired     bool                                       `json:"waiver_expired,omitempty"`
	WaiverExpiring    bool                                       `json:"waiver_expiring,omitempty"`
	WaivedOutcome     string                                     `json:"waived_outcome,omitempty"`
	Outcome           string                                     `json:"outcome,omitempty"`
	Message           string                                     `json:"message,omitempty"`
	Diff              identityScenarioSuiteDiffReport            `json:"diff"`
}

type identityScenarioSuiteDiffPackWaiverReport struct {
	Until     string `json:"until"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Reason    string `json:"reason"`
}

type identityScenarioSuiteDiffPackOwnerSummary struct {
	Owner          string `json:"owner"`
	Cases          int    `json:"cases"`
	Selected       int    `json:"selected"`
	Skipped        int    `json:"skipped"`
	Passed         int    `json:"passed"`
	Warnings       int    `json:"warnings"`
	Waived         int    `json:"waived"`
	Failed         int    `json:"failed"`
	MetadataErrors int    `json:"metadata_errors,omitempty"`
}

type identityScenarioDiffEntry struct {
	Field string `json:"field"`
	Left  string `json:"left"`
	Right string `json:"right"`
}

type identityScenarioDiffReport struct {
	LeftScenario    string                      `json:"left_scenario"`
	RightScenario   string                      `json:"right_scenario"`
	Success         bool                        `json:"success"`
	DifferenceCount int                         `json:"difference_count"`
	Differences     []identityScenarioDiffEntry `json:"differences"`
	Left            identityScenarioRunReport   `json:"left"`
	Right           identityScenarioRunReport   `json:"right"`
}

type identityScenarioSuiteDiffReport struct {
	LeftSuite       string                         `json:"left_suite"`
	RightSuite      string                         `json:"right_suite"`
	Success         bool                           `json:"success"`
	DifferenceCount int                            `json:"difference_count"`
	Differences     []identityScenarioDiffEntry    `json:"differences"`
	Left            identityScenarioSuiteRunReport `json:"left"`
	Right           identityScenarioSuiteRunReport `json:"right"`
}

type identityScenarioBaselineVerificationReport struct {
	Kind          string                      `json:"kind"`
	Title         string                      `json:"title"`
	BaselineFile  string                      `json:"baseline_file"`
	Matches       bool                        `json:"matches"`
	MismatchCount int                         `json:"mismatch_count"`
	Mismatches    []identityScenarioDiffEntry `json:"mismatches"`
	Report        any                         `json:"report,omitempty"`
}

type identityScenarioDiffBaseline struct {
	LeftScenario  string                      `json:"left_scenario" yaml:"leftScenario"`
	RightScenario string                      `json:"right_scenario" yaml:"rightScenario"`
	Differences   []identityScenarioDiffEntry `json:"differences" yaml:"differences"`
}

type identityScenarioSuiteDiffBaseline struct {
	LeftSuite   string                      `json:"left_suite" yaml:"leftSuite"`
	RightSuite  string                      `json:"right_suite" yaml:"rightSuite"`
	Differences []identityScenarioDiffEntry `json:"differences" yaml:"differences"`
}

type identityScenarioSuiteDiffPackRunReport struct {
	Name                       string                                      `json:"name"`
	Description                string                                      `json:"description,omitempty"`
	PackFile                   string                                      `json:"pack_file"`
	Report                     identityScenarioSuiteDiffPackReportMetadata `json:"report,omitempty"`
	ValidationOnly             bool                                        `json:"validation_only,omitempty"`
	Validated                  bool                                        `json:"validated,omitempty"`
	Success                    bool                                        `json:"success"`
	Status                     string                                      `json:"status,omitempty"`
	CaseCount                  int                                         `json:"case_count"`
	SelectedCount              int                                         `json:"selected_count,omitempty"`
	SkippedCount               int                                         `json:"skipped_count,omitempty"`
	MinSelected                int                                         `json:"min_selected,omitempty"`
	FailOnWarning              bool                                        `json:"fail_on_warning,omitempty"`
	MaxWarnings                *int                                        `json:"max_warnings,omitempty"`
	FailOnExpiredWaiver        bool                                        `json:"fail_on_expired_waiver,omitempty"`
	MaxWaivers                 *int                                        `json:"max_waivers,omitempty"`
	FailOnWaiverExpiringWithin string                                      `json:"fail_on_waiver_expiring_within,omitempty"`
	GateFailures               []string                                    `json:"gate_failures,omitempty"`
	MetadataErrors             int                                         `json:"metadata_errors,omitempty"`
	Passed                     int                                         `json:"passed"`
	Failed                     int                                         `json:"failed"`
	Warnings                   int                                         `json:"warnings"`
	Waived                     int                                         `json:"waived"`
	ActiveWaivers              int                                         `json:"active_waivers,omitempty"`
	ExpiredWaivers             int                                         `json:"expired_waivers"`
	ExpiringWaivers            int                                         `json:"expiring_waivers"`
	OutcomeCounts              map[string]int                              `json:"outcome_counts,omitempty"`
	OwnerSummary               []identityScenarioSuiteDiffPackOwnerSummary `json:"owner_summary,omitempty"`
	Cases                      []identityScenarioSuiteDiffCaseReport       `json:"cases"`
}

type identityScenarioSuiteDiffPackBaselineCase struct {
	Name        string                      `json:"name" yaml:"name"`
	LeftSuite   string                      `json:"left_suite" yaml:"leftSuite"`
	RightSuite  string                      `json:"right_suite" yaml:"rightSuite"`
	Differences []identityScenarioDiffEntry `json:"differences" yaml:"differences"`
}

type identityScenarioSuiteDiffPackBaseline struct {
	Name     string                                      `json:"name" yaml:"name"`
	PackFile string                                      `json:"pack_file" yaml:"packFile"`
	Cases    []identityScenarioSuiteDiffPackBaselineCase `json:"cases" yaml:"cases"`
}

type identityScenarioSuiteDiffPackJUnitSuites struct {
	XMLName    xml.Name                                  `xml:"testsuites"`
	Tests      int                                       `xml:"tests,attr"`
	Failures   int                                       `xml:"failures,attr"`
	TestSuites []identityScenarioSuiteDiffPackJUnitSuite `xml:"testsuite"`
}

type identityScenarioSuiteDiffPackJUnitSuite struct {
	Name      string                                   `xml:"name,attr"`
	Tests     int                                      `xml:"tests,attr"`
	Failures  int                                      `xml:"failures,attr"`
	TestCases []identityScenarioSuiteDiffPackJUnitCase `xml:"testcase"`
}

type identityScenarioSuiteDiffPackJUnitCase struct {
	Name      string                                     `xml:"name,attr"`
	ClassName string                                     `xml:"classname,attr,omitempty"`
	Failure   *identityScenarioSuiteDiffPackJUnitFailure `xml:"failure,omitempty"`
	SystemOut string                                     `xml:"system-out,omitempty"`
}

type identityScenarioSuiteDiffPackJUnitFailure struct {
	Message string `xml:"message,attr,omitempty"`
	Body    string `xml:",chardata"`
}

type identityScenarioCIFailureOptions struct {
	IgnoreMissing bool
	Fingerprints  []string
	Targets       []string
	Severities    []string
	Audits        []string
	SARIFRunID    string
}

type identityScenarioCIFailureTargetFilter struct {
	Kind   string
	Target string
}

type identityScenarioCIFailureFinding struct {
	Artifact         string   `json:"artifact"`
	Source           string   `json:"source"`
	Severity         string   `json:"severity"`
	Fingerprint      string   `json:"fingerprint,omitempty"`
	Name             string   `json:"name,omitempty"`
	ClassName        string   `json:"class_name,omitempty"`
	Message          string   `json:"message,omitempty"`
	Detail           string   `json:"detail,omitempty"`
	AuditSummary     string   `json:"audit_summary,omitempty"`
	SuiteFile        string   `json:"suite_file,omitempty"`
	MatrixFile       string   `json:"matrix_file,omitempty"`
	ScenarioFile     string   `json:"scenario_file,omitempty"`
	BaselineFile     string   `json:"baseline_file,omitempty"`
	GateFailures     []string `json:"gate_failures,omitempty"`
	ReproduceCommand string   `json:"reproduce_command,omitempty"`
}

type identityScenarioCIFailureSelectionBucket struct {
	Name               string `json:"name"`
	Selected           int    `json:"selected,omitempty"`
	Skipped            int    `json:"skipped,omitempty"`
	MetadataErrorCount int    `json:"metadata_error_count,omitempty"`
}

type identityScenarioCIFailureSelectionSummary struct {
	Artifact           string                                     `json:"artifact,omitempty"`
	Kind               string                                     `json:"kind,omitempty"`
	File               string                                     `json:"file,omitempty"`
	Total              int                                        `json:"total"`
	Selected           int                                        `json:"selected"`
	Skipped            int                                        `json:"skipped"`
	MetadataErrorCount int                                        `json:"metadata_error_count,omitempty"`
	GateFailures       []string                                   `json:"gate_failures,omitempty"`
	OwnerSummary       []identityScenarioCIFailureSelectionBucket `json:"owner_summary,omitempty"`
	LabelSummary       []identityScenarioCIFailureSelectionBucket `json:"label_summary,omitempty"`
}

type identityScenarioCIFailureArtifactSummary struct {
	Artifact                    string `json:"artifact"`
	Source                      string `json:"source,omitempty"`
	Status                      string `json:"status"`
	Fingerprint                 string `json:"fingerprint,omitempty"`
	FindingCount                int    `json:"finding_count,omitempty"`
	SelectionSummary            bool   `json:"selection_summary,omitempty"`
	PlanCommandCount            int    `json:"plan_command_count,omitempty"`
	BaselineRefreshCommandCount int    `json:"baseline_refresh_command_count,omitempty"`
	Warning                     string `json:"warning,omitempty"`
}

type identityScenarioCIFailureArtifactStatusSummary struct {
	Source    string   `json:"source,omitempty"`
	Status    string   `json:"status"`
	Count     int      `json:"count"`
	Artifacts []string `json:"artifacts,omitempty"`
}

type identityScenarioCIFailureSeveritySummary struct {
	Severity        string   `json:"severity"`
	AnnotationLevel string   `json:"annotation_level"`
	Count           int      `json:"count"`
	Findings        []string `json:"findings,omitempty"`
	Artifacts       []string `json:"artifacts,omitempty"`
}

type identityScenarioCIFailureFindingSummary struct {
	Source           string   `json:"source"`
	Severity         string   `json:"severity"`
	Finding          string   `json:"finding"`
	Message          string   `json:"message,omitempty"`
	Count            int      `json:"count"`
	Artifacts        []string `json:"artifacts,omitempty"`
	GateFailures     []string `json:"gate_failures,omitempty"`
	AuditSummaries   []string `json:"audit_summaries,omitempty"`
	Fingerprints     []string `json:"fingerprints,omitempty"`
	ReproduceCommand string   `json:"reproduce_command,omitempty"`
}

type identityScenarioCIFailureGateSummary struct {
	Gate             string   `json:"gate"`
	Mentions         int      `json:"mentions"`
	Artifacts        []string `json:"artifacts,omitempty"`
	Targets          []string `json:"targets,omitempty"`
	ReproduceCommand string   `json:"reproduce_command,omitempty"`
}

type identityScenarioCIFailureCommandSummary struct {
	Category     string `json:"category"`
	Count        int    `json:"count"`
	FirstCommand string `json:"first_command,omitempty"`
}

type identityScenarioCIFailureTargetSummary struct {
	Kind             string   `json:"kind"`
	Target           string   `json:"target"`
	FindingCount     int      `json:"finding_count,omitempty"`
	GateFailures     []string `json:"gate_failures,omitempty"`
	Fingerprints     []string `json:"fingerprints,omitempty"`
	Artifacts        []string `json:"artifacts,omitempty"`
	ReproduceCommand string   `json:"reproduce_command,omitempty"`
}

type identityScenarioCIFailureReport struct {
	Success                 bool                                             `json:"success"`
	Status                  string                                           `json:"status"`
	SummaryOnly             bool                                             `json:"summary_only,omitempty"`
	AnnotationLimit         int                                              `json:"annotation_limit,omitempty"`
	SARIFRunID              string                                           `json:"sarif_run_id,omitempty"`
	FingerprintFilters      []string                                         `json:"fingerprint_filters,omitempty"`
	TargetFilters           []string                                         `json:"target_filters,omitempty"`
	SeverityFilters         []string                                         `json:"severity_filters,omitempty"`
	AuditFilters            []string                                         `json:"audit_filters,omitempty"`
	ArtifactCount           int                                              `json:"artifact_count"`
	ParsedArtifacts         int                                              `json:"parsed_artifacts"`
	MissingArtifacts        []string                                         `json:"missing_artifacts,omitempty"`
	ParseWarnings           []string                                         `json:"parse_warnings,omitempty"`
	FailureCount            int                                              `json:"failure_count"`
	ArtifactSummaries       []identityScenarioCIFailureArtifactSummary       `json:"artifact_summaries,omitempty"`
	ArtifactStatusSummaries []identityScenarioCIFailureArtifactStatusSummary `json:"artifact_status_summaries,omitempty"`
	SeveritySummaries       []identityScenarioCIFailureSeveritySummary       `json:"severity_summaries,omitempty"`
	FindingSummaries        []identityScenarioCIFailureFindingSummary        `json:"finding_summaries,omitempty"`
	GateSummaries           []identityScenarioCIFailureGateSummary           `json:"gate_summaries,omitempty"`
	CommandSummaries        []identityScenarioCIFailureCommandSummary        `json:"command_summaries,omitempty"`
	TargetSummaries         []identityScenarioCIFailureTargetSummary         `json:"target_summaries,omitempty"`
	SelectionSummaries      []identityScenarioCIFailureSelectionSummary      `json:"selection_summaries,omitempty"`
	Findings                []identityScenarioCIFailureFinding               `json:"findings,omitempty"`
	NextCommands            []string                                         `json:"next_commands,omitempty"`
	PlanCommands            []string                                         `json:"plan_commands,omitempty"`
	BaselineRefreshCommands []string                                         `json:"baseline_refresh_commands,omitempty"`
}

func loadIdentityScenarioSpec(path string) (identityScenarioSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSpec{}, fmt.Errorf("failed to read scenario file: %w", err)
	}
	var spec identityScenarioSpec
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &spec); err != nil {
			return identityScenarioSpec{}, fmt.Errorf("failed to parse scenario json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return identityScenarioSpec{}, fmt.Errorf("failed to parse scenario file: %w", err)
		}
	}
	resolve := func(value string) string {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || filepath.IsAbs(trimmed) {
			return trimmed
		}
		return filepath.Join(filepath.Dir(path), trimmed)
	}
	spec.Config = resolve(spec.Config)
	spec.SampleClaimsFile = resolve(spec.SampleClaimsFile)
	spec.CompareSampleClaimsFile = resolve(spec.CompareSampleClaimsFile)
	spec.BearerTokenFile = resolve(spec.BearerTokenFile)
	spec.CompareBearerTokenFile = resolve(spec.CompareBearerTokenFile)
	spec.LDAPPasswordRef = resolveIdentityScenarioSecretFileRef(filepath.Dir(path), spec.LDAPPasswordRef)
	return spec, nil
}

func loadIdentityScenarioMatrixSpec(path string) (identityScenarioMatrixSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioMatrixSpec{}, fmt.Errorf("failed to read identity scenario matrix file: %w", err)
	}
	var spec identityScenarioMatrixSpec
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &spec); err != nil {
			return identityScenarioMatrixSpec{}, fmt.Errorf("failed to parse identity scenario matrix json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return identityScenarioMatrixSpec{}, fmt.Errorf("failed to parse identity scenario matrix file: %w", err)
		}
	}
	if configPath := strings.TrimSpace(spec.Config); configPath != "" && !filepath.IsAbs(configPath) {
		spec.Config = filepath.Join(filepath.Dir(path), configPath)
	}
	return spec, nil
}

func resolveIdentityScenarioSecretFileRef(baseDir, ref string) string {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || !strings.HasPrefix(trimmed, "file:") {
		return trimmed
	}
	path := strings.TrimSpace(strings.TrimPrefix(trimmed, "file:"))
	if path == "" || filepath.IsAbs(path) {
		return "file:" + path
	}
	return "file:" + filepath.Join(baseDir, path)
}

func normalizeIdentityScenarioInitKind(kind string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(kind))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	switch normalized {
	case "ldap", "ad", "active_directory":
		return "ldap", nil
	case "oidc", "jwt", "oidc_jwt":
		return "oidc", nil
	case "oauth2", "oauth2_introspection", "introspection":
		return "oauth2", nil
	case "api_key", "apikey":
		return "api_key", nil
	case "mtls", "m_tls", "client_cert", "client_certificate":
		return "mtls", nil
	default:
		return "", fmt.Errorf("unsupported identity scenario template %q; use one of: ldap, oidc, oauth2, api_key, mtls", kind)
	}
}

func defaultIdentityScenarioInitProvider(kind string) string {
	switch kind {
	case "ldap":
		return "directory"
	case "oauth2":
		return "introspection"
	case "api_key":
		return "api-key"
	case "mtls":
		return "client-cert"
	default:
		return "main"
	}
}

func defaultIdentityScenarioInitName(kind, provider string) string {
	switch kind {
	case "ldap":
		return provider + "-ldap-bind"
	case "oauth2":
		return provider + "-opaque-token"
	case "api_key":
		return provider + "-api-key-route"
	case "mtls":
		return provider + "-mtls-route"
	default:
		return provider + "-oidc-route"
	}
}

func identityScenarioTemplateScalar(value string) string {
	data, err := yaml.Marshal(strings.TrimSpace(value))
	if err != nil {
		return `""`
	}
	rendered := strings.TrimSpace(string(data))
	rendered = strings.TrimSuffix(rendered, "\n...")
	return strings.TrimSpace(rendered)
}

func renderIdentityScenarioInitTemplate(kind string, options identityScenarioInitOptions) (string, error) {
	kind, err := normalizeIdentityScenarioInitKind(kind)
	if err != nil {
		return "", err
	}
	provider := strings.TrimSpace(options.Provider)
	if provider == "" {
		provider = defaultIdentityScenarioInitProvider(kind)
	}
	configPath := strings.TrimSpace(options.Config)
	if configPath == "" {
		configPath = "./config/config.yaml"
	}
	routePath := strings.TrimSpace(options.RoutePath)
	if routePath == "" {
		routePath = "/example"
	}
	routeMethod := strings.ToUpper(strings.TrimSpace(options.RouteMethod))
	if routeMethod == "" {
		routeMethod = "GET"
	}
	claimMap := strings.TrimSpace(options.ClaimMap)
	if claimMap == "" {
		claimMap = "default"
	}
	bearerTokenFile := strings.TrimSpace(options.BearerTokenFile)
	if bearerTokenFile == "" {
		bearerTokenFile = "./fixtures/" + provider + "-token.txt"
	}

	var builder strings.Builder
	fmt.Fprintf(&builder, "name: %s\n", identityScenarioTemplateScalar(defaultIdentityScenarioInitName(kind, provider)))
	fmt.Fprintf(&builder, "description: %s\n", identityScenarioTemplateScalar("Generated "+kind+" identity scenario template"))
	fmt.Fprintf(&builder, "config: %s\n", identityScenarioTemplateScalar(configPath))
	fmt.Fprintf(&builder, "provider: %s\n", identityScenarioTemplateScalar(provider))
	switch kind {
	case "ldap":
		ldapUsername := strings.TrimSpace(options.LDAPUsername)
		if ldapUsername == "" {
			ldapUsername = "alice"
		}
		ldapPasswordRef := strings.TrimSpace(options.LDAPPasswordRef)
		if ldapPasswordRef == "" {
			ldapPasswordRef = "file:./secrets/" + ldapUsername + "-password.txt"
		}
		fmt.Fprintf(&builder, "ldapUsername: %s\n", identityScenarioTemplateScalar(ldapUsername))
		fmt.Fprintf(&builder, "ldapPasswordRef: %s\n", identityScenarioTemplateScalar(ldapPasswordRef))
	case "oidc":
		fmt.Fprintf(&builder, "claimMap: %s\n", identityScenarioTemplateScalar(claimMap))
		fmt.Fprintf(&builder, "bearerTokenFile: %s\n", identityScenarioTemplateScalar(bearerTokenFile))
	case "oauth2":
		fmt.Fprintf(&builder, "claimMap: %s\n", identityScenarioTemplateScalar(claimMap))
		fmt.Fprintf(&builder, "bearerTokenFile: %s\n", identityScenarioTemplateScalar(bearerTokenFile))
		builder.WriteString("liveTokenIntrospection: true\n")
	case "api_key":
		builder.WriteString("route:\n")
		fmt.Fprintf(&builder, "  path: %s\n", identityScenarioTemplateScalar(routePath))
		fmt.Fprintf(&builder, "  method: %s\n", identityScenarioTemplateScalar(routeMethod))
		builder.WriteString("  headers:\n")
		builder.WriteString("    - X-API-Key: replace-with-test-api-key\n")
		builder.WriteString("expect:\n")
		builder.WriteString("  routeMatched: true\n")
		return builder.String(), nil
	}
	if strings.TrimSpace(options.AuthorizationPolicy) != "" {
		fmt.Fprintf(&builder, "authorizationPolicy: %s\n", identityScenarioTemplateScalar(options.AuthorizationPolicy))
	}
	builder.WriteString("route:\n")
	fmt.Fprintf(&builder, "  path: %s\n", identityScenarioTemplateScalar(routePath))
	fmt.Fprintf(&builder, "  method: %s\n", identityScenarioTemplateScalar(routeMethod))
	builder.WriteString("expect:\n")
	switch kind {
	case "ldap":
		ldapUsername := strings.TrimSpace(options.LDAPUsername)
		if ldapUsername == "" {
			ldapUsername = "alice"
		}
		fmt.Fprintf(&builder, "  ldapBindSubject: %s\n", identityScenarioTemplateScalar(ldapUsername))
		builder.WriteString("  ldapBindGroupsAll:\n")
		builder.WriteString("    - ops\n")
		builder.WriteString("  routeAccessOutcome: allowed\n")
	case "mtls":
		builder.WriteString("  routeMatched: true\n")
	default:
		builder.WriteString("  normalizedSubject: user-123\n")
		builder.WriteString("  routeMatched: true\n")
		builder.WriteString("  routeAccessOutcome: allowed\n")
	}
	return builder.String(), nil
}

func writeIdentityScenarioInitTemplate(outputPath, template string, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" || outputPath == "-" {
		fmt.Print(template)
		return nil
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, []byte(template), 0644); err != nil {
		return err
	}
	fmt.Printf("Generated identity scenario template: %s\n", outputPath)
	return nil
}

func renderIdentityScenarioMatrixInitTemplate(options identityScenarioMatrixInitOptions) (string, error) {
	name := strings.TrimSpace(options.Name)
	if name == "" {
		name = "orders-authz-matrix"
	}
	description := strings.TrimSpace(options.Description)
	if description == "" {
		description = "Starter route authorization matrix."
	}
	provider := strings.TrimSpace(options.Provider)
	if provider == "" {
		provider = "main"
	}
	configPath := strings.TrimSpace(options.Config)
	if configPath == "" {
		configPath = "./config/config.yaml"
	}
	claimMap := strings.TrimSpace(options.ClaimMap)
	if claimMap == "" {
		claimMap = "default"
	}
	policy := strings.TrimSpace(options.AuthorizationPolicy)
	if policy == "" {
		policy = "orders_read"
	}
	owner := strings.TrimSpace(options.Owner)
	if owner == "" {
		owner = "platform"
	}
	labels := identityScenarioSuiteNormalizeLabels(options.Labels)
	if len(labels) == 0 {
		labels = []string{"authz", "matrix"}
	}
	routePath := strings.TrimSpace(options.RoutePath)
	if routePath == "" {
		routePath = "/orders"
	}
	routeMethod := strings.ToUpper(strings.TrimSpace(options.RouteMethod))
	if routeMethod == "" {
		routeMethod = "GET"
	}
	tenant := strings.TrimSpace(options.Tenant)
	if tenant == "" {
		tenant = "acme"
	}
	allowedCaseName := strings.TrimSpace(options.AllowedCaseName)
	if allowedCaseName == "" {
		allowedCaseName = "reader-allowed"
	}
	deniedCaseName := strings.TrimSpace(options.DeniedCaseName)
	if deniedCaseName == "" {
		deniedCaseName = "writer-denied"
	}
	allowedSubject := strings.TrimSpace(options.AllowedSubject)
	if allowedSubject == "" {
		allowedSubject = "alice"
	}
	deniedSubject := strings.TrimSpace(options.DeniedSubject)
	if deniedSubject == "" {
		deniedSubject = "bob"
	}
	allowedScopes := trimStringSlice(options.AllowedScopes)
	if len(allowedScopes) == 0 {
		allowedScopes = []string{"orders:read"}
	}
	deniedScopes := trimStringSlice(options.DeniedScopes)
	if len(deniedScopes) == 0 {
		deniedScopes = []string{"orders:write"}
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "name: %s\n", identityScenarioTemplateScalar(name))
	fmt.Fprintf(&builder, "description: %s\n", identityScenarioTemplateScalar(description))
	fmt.Fprintf(&builder, "config: %s\n", identityScenarioTemplateScalar(configPath))
	fmt.Fprintf(&builder, "provider: %s\n", identityScenarioTemplateScalar(provider))
	fmt.Fprintf(&builder, "claimMap: %s\n", identityScenarioTemplateScalar(claimMap))
	fmt.Fprintf(&builder, "authorizationPolicy: %s\n", identityScenarioTemplateScalar(policy))
	builder.WriteString("route:\n")
	fmt.Fprintf(&builder, "  path: %s\n", identityScenarioTemplateScalar(routePath))
	fmt.Fprintf(&builder, "  method: %s\n", identityScenarioTemplateScalar(routeMethod))
	builder.WriteString("defaults:\n")
	fmt.Fprintf(&builder, "  owner: %s\n", identityScenarioTemplateScalar(owner))
	writeIdentityScenarioTemplateStringList(&builder, "  ", "labels", labels)
	builder.WriteString("  clientId: iket-test\n")
	fmt.Fprintf(&builder, "  tenant: %s\n", identityScenarioTemplateScalar(tenant))
	builder.WriteString("cases:\n")
	renderIdentityScenarioMatrixInitTemplateCase(&builder, allowedCaseName, allowedSubject, []string{"reader"}, allowedScopes, "allowed")
	renderIdentityScenarioMatrixInitTemplateCase(&builder, deniedCaseName, deniedSubject, []string{"writer"}, deniedScopes, "denied")
	return builder.String(), nil
}

func renderIdentityScenarioMatrixInitTemplateCase(builder *strings.Builder, name, subject string, roles, scopes []string, outcome string) {
	fmt.Fprintf(builder, "  - name: %s\n", identityScenarioTemplateScalar(name))
	fmt.Fprintf(builder, "    subject: %s\n", identityScenarioTemplateScalar(subject))
	writeIdentityScenarioTemplateStringList(builder, "    ", "scopes", scopes)
	writeIdentityScenarioTemplateStringList(builder, "    ", "roles", roles)
	builder.WriteString("    expect:\n")
	fmt.Fprintf(builder, "      normalizedSubject: %s\n", identityScenarioTemplateScalar(subject))
	fmt.Fprintf(builder, "      routeAccessOutcome: %s\n", identityScenarioTemplateScalar(outcome))
}

func writeIdentityScenarioTemplateStringList(builder *strings.Builder, indent, field string, values []string) {
	values = trimStringSlice(values)
	if len(values) == 0 {
		return
	}
	fmt.Fprintf(builder, "%s%s:\n", indent, field)
	for _, value := range values {
		fmt.Fprintf(builder, "%s  - %s\n", indent, identityScenarioTemplateScalar(value))
	}
}

func renderIdentityScenarioSuiteInitTemplate(options identityScenarioSuiteInitOptions) (string, error) {
	name := strings.TrimSpace(options.Name)
	if name == "" {
		name = "identity-federation-suite"
	}
	description := strings.TrimSpace(options.Description)
	if description == "" {
		description = "Starter identity federation regression suite."
	}
	owner := strings.TrimSpace(options.Owner)
	if owner == "" {
		owner = "platform"
	}
	labels := identityScenarioSuiteNormalizeLabels(options.Labels)
	if len(labels) == 0 {
		labels = []string{"adoption"}
	}
	manifest := identityScenarioSuiteSpec{
		Name:        name,
		Description: description,
		Owner:       owner,
		Labels:      labels,
		Scenarios:   identityScenarioSuiteInitScenarios(options.Scenarios, owner),
	}
	if len(manifest.Scenarios) == 0 {
		return "", fmt.Errorf("at least one --scenario path is required")
	}
	data, err := yaml.Marshal(manifest)
	if err != nil {
		return "", err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return string(data), nil
}

func identityScenarioSuiteInitScenarios(paths []string, owner string) []identityScenarioSuiteScenarioSpec {
	if len(paths) == 0 {
		return []identityScenarioSuiteScenarioSpec{
			{
				Path:   "./orders-reader.yaml",
				Name:   "orders-reader",
				Owner:  "orders",
				Labels: []string{"prod", "oidc"},
			},
			{
				Path:   "./directory-bind.yaml",
				Name:   "directory-bind",
				Owner:  owner,
				Labels: []string{"ldap", "directory"},
			},
		}
	}
	scenarios := make([]identityScenarioSuiteScenarioSpec, 0, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		scenarios = append(scenarios, identityScenarioSuiteScenarioSpec{
			Path:  filepath.ToSlash(path),
			Name:  strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)),
			Owner: owner,
		})
	}
	return scenarios
}

func writeIdentityScenarioSuiteInitTemplate(outputPath, template string, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" || outputPath == "-" {
		fmt.Print(template)
		return nil
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, []byte(template), 0644); err != nil {
		return err
	}
	fmt.Printf("Generated identity scenario suite template: %s\n", outputPath)
	return nil
}

func renderIdentityScenarioConformancePack(kind string, options identityScenarioConformancePackOptions) ([]identityScenarioConformancePackFile, error) {
	outputDir := strings.TrimSpace(options.Output)
	if outputDir == "" {
		outputDir = "./scenarios/identity-conformance"
	}
	configPath := strings.TrimSpace(options.Config)
	if configPath == "" {
		configPath = "../../config/config.yaml"
	}
	owner := strings.TrimSpace(options.Owner)
	if owner == "" {
		owner = "platform"
	}
	labels := identityScenarioSuiteNormalizeLabels(options.Labels)
	if len(labels) == 0 {
		labels = []string{"conformance"}
	}
	routePath := strings.TrimSpace(options.RoutePath)
	if routePath == "" {
		routePath = "/example"
	}
	routeMethod := strings.ToUpper(strings.TrimSpace(options.RouteMethod))
	if routeMethod == "" {
		routeMethod = "GET"
	}
	claimMap := strings.TrimSpace(options.ClaimMap)
	if claimMap == "" {
		claimMap = "default"
	}
	profiles, err := identityScenarioConformanceProfiles(kind, strings.TrimSpace(options.Provider))
	if err != nil {
		return nil, err
	}
	files := make([]identityScenarioConformancePackFile, 0, len(profiles)+4)
	scenarios := make([]identityScenarioSuiteScenarioSpec, 0, len(profiles))
	for _, profile := range profiles {
		initOptions := identityScenarioInitOptions{
			Provider:            profile.Provider,
			Config:              configPath,
			RoutePath:           routePath,
			RouteMethod:         routeMethod,
			AuthorizationPolicy: options.AuthorizationPolicy,
			ClaimMap:            claimMap,
			LDAPUsername:        options.LDAPUsername,
			LDAPPasswordRef:     options.LDAPPasswordRef,
		}
		if profile.Kind == "oidc" || profile.Kind == "oauth2" {
			initOptions.BearerTokenFile = "../fixtures/" + profile.Slug + "-token.txt"
			files = append(files, identityScenarioConformancePackFile{
				Path:    filepath.Join(outputDir, "fixtures", profile.Slug+"-token.txt"),
				Content: "replace-with-" + profile.Provider + "-bearer-token\n",
			})
		}
		if profile.Kind == "ldap" && strings.TrimSpace(initOptions.LDAPPasswordRef) == "" {
			initOptions.LDAPPasswordRef = "env:IKET_LDAP_TEST_PASSWORD"
		}
		scenario, err := renderIdentityScenarioInitTemplate(profile.Kind, initOptions)
		if err != nil {
			return nil, err
		}
		files = append(files, identityScenarioConformancePackFile{
			Path:    filepath.Join(outputDir, "scenarios", profile.Slug+".yaml"),
			Content: scenario,
		})
		scenarioLabels := identityScenarioSuiteNormalizeLabels(append(append([]string{}, labels...), profile.Labels...))
		scenarios = append(scenarios, identityScenarioSuiteScenarioSpec{
			Path:   "./" + filepath.ToSlash(filepath.Join("scenarios", profile.Slug+".yaml")),
			Name:   profile.Name,
			Owner:  owner,
			Labels: scenarioLabels,
		})
	}
	packSlug := identityScenarioConformancePackSlug(kind)
	suite := identityScenarioSuiteSpec{
		Name:        "identity-" + packSlug + "-conformance",
		Description: "Generated identity federation conformance pack for " + packSlug + ".",
		Owner:       owner,
		Labels:      labels,
		Scenarios:   scenarios,
	}
	suiteData, err := yaml.Marshal(suite)
	if err != nil {
		return nil, err
	}
	files = append(files, identityScenarioConformancePackFile{
		Path:    filepath.Join(outputDir, "suite.yaml"),
		Content: string(suiteData),
	})
	files = append(files, identityScenarioConformancePackFile{
		Path:    filepath.Join(outputDir, "README.md"),
		Content: renderIdentityScenarioConformancePackREADME(kind, outputDir, profiles),
	})
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})
	return files, nil
}

func identityScenarioConformanceProfiles(kind, providerOverride string) ([]identityScenarioConformanceProfile, error) {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(kind, "-", "_"))) {
	case "", "all":
		return []identityScenarioConformanceProfile{
			identityScenarioConformanceProfile{Name: "keycloak-oidc", Slug: "keycloak-oidc", Kind: "oidc", Provider: "keycloak", Description: "Keycloak OIDC route conformance", Labels: []string{"keycloak", "oidc"}},
			identityScenarioConformanceProfile{Name: "generic-oidc", Slug: "generic-oidc", Kind: "oidc", Provider: "oidc", Description: "Generic OIDC route conformance", Labels: []string{"oidc"}},
			identityScenarioConformanceProfile{Name: "oauth2-introspection", Slug: "oauth2-introspection", Kind: "oauth2", Provider: "introspection", Description: "OAuth2 opaque token introspection conformance", Labels: []string{"oauth2", "introspection"}},
			identityScenarioConformanceProfile{Name: "ldap-bind", Slug: "ldap-bind", Kind: "ldap", Provider: "directory", Description: "LDAP bind and route conformance", Labels: []string{"ldap", "directory"}},
			identityScenarioConformanceProfile{Name: "api-key-route", Slug: "api-key-route", Kind: "api_key", Provider: "api-key", Description: "API key route conformance", Labels: []string{"api-key"}},
			identityScenarioConformanceProfile{Name: "mtls-route", Slug: "mtls-route", Kind: "mtls", Provider: "client-cert", Description: "mTLS client certificate route conformance", Labels: []string{"mtls"}},
		}, nil
	case "keycloak":
		return []identityScenarioConformanceProfile{{Name: "keycloak-oidc", Slug: "keycloak-oidc", Kind: "oidc", Provider: identityScenarioConformanceProvider(providerOverride, "keycloak"), Description: "Keycloak OIDC route conformance", Labels: []string{"keycloak", "oidc"}}}, nil
	case "generic_oidc", "oidc":
		return []identityScenarioConformanceProfile{{Name: "generic-oidc", Slug: "generic-oidc", Kind: "oidc", Provider: identityScenarioConformanceProvider(providerOverride, "oidc"), Description: "Generic OIDC route conformance", Labels: []string{"oidc"}}}, nil
	case "oauth2", "introspection", "oauth2_introspection":
		return []identityScenarioConformanceProfile{{Name: "oauth2-introspection", Slug: "oauth2-introspection", Kind: "oauth2", Provider: identityScenarioConformanceProvider(providerOverride, "introspection"), Description: "OAuth2 opaque token introspection conformance", Labels: []string{"oauth2", "introspection"}}}, nil
	case "ldap", "directory":
		return []identityScenarioConformanceProfile{{Name: "ldap-bind", Slug: "ldap-bind", Kind: "ldap", Provider: identityScenarioConformanceProvider(providerOverride, "directory"), Description: "LDAP bind and route conformance", Labels: []string{"ldap", "directory"}}}, nil
	case "api_key", "apikey", "api-key":
		return []identityScenarioConformanceProfile{{Name: "api-key-route", Slug: "api-key-route", Kind: "api_key", Provider: identityScenarioConformanceProvider(providerOverride, "api-key"), Description: "API key route conformance", Labels: []string{"api-key"}}}, nil
	case "mtls", "client_cert", "client-cert":
		return []identityScenarioConformanceProfile{{Name: "mtls-route", Slug: "mtls-route", Kind: "mtls", Provider: identityScenarioConformanceProvider(providerOverride, "client-cert"), Description: "mTLS client certificate route conformance", Labels: []string{"mtls"}}}, nil
	default:
		return nil, fmt.Errorf("unsupported identity scenario conformance pack %q; choose all, keycloak, generic-oidc, oauth2, ldap, api_key, or mtls", kind)
	}
}

func identityScenarioConformanceProvider(override, fallback string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	return fallback
}

func identityScenarioConformancePackSlug(kind string) string {
	normalized := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(kind, "_", "-")))
	if normalized == "" {
		return "all"
	}
	return normalized
}

func renderIdentityScenarioConformancePackREADME(kind, outputDir string, profiles []identityScenarioConformanceProfile) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Conformance Pack\n\n")
	fmt.Fprintf(&builder, "Generated pack: `%s`\n\n", identityScenarioConformancePackSlug(kind))
	fmt.Fprintf(&builder, "This scaffold gives you a suite plus provider-specific scenario starters. Replace placeholder token fixtures and route expectations before promoting it to blocking CI.\n\n")
	fmt.Fprintf(&builder, "## Profiles\n\n")
	for _, profile := range profiles {
		fmt.Fprintf(&builder, "- `%s`: %s using provider `%s`\n", profile.Name, profile.Description, profile.Provider)
	}
	fmt.Fprintf(&builder, "\n## Try It\n\n")
	fmt.Fprintf(&builder, "```bash\n")
	fmt.Fprintf(&builder, "iket gateway identity-scenario validate-suite %s\n", identityScenarioCIWorkflowShellQuote(filepath.ToSlash(filepath.Join(outputDir, "suite.yaml"))))
	fmt.Fprintf(&builder, "iket gateway identity-scenario plan-suite %s --adoption-ci --format markdown\n", identityScenarioCIWorkflowShellQuote(filepath.ToSlash(filepath.Join(outputDir, "suite.yaml"))))
	fmt.Fprintf(&builder, "```\n\n")
	fmt.Fprintf(&builder, "For LDAP live bind checks, set `IKET_LDAP_TEST_PASSWORD` or change `ldapPasswordRef` in the generated scenario.\n")
	return builder.String()
}

func writeIdentityScenarioConformancePack(files []identityScenarioConformancePackFile, overwrite bool) error {
	for _, file := range files {
		if _, err := os.Stat(file.Path); err == nil && !overwrite {
			return fmt.Errorf("%s already exists; re-run with --force to overwrite", file.Path)
		} else if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file.Path), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(file.Path, []byte(file.Content), 0644); err != nil {
			return err
		}
		fmt.Printf("Generated identity scenario conformance file: %s\n", file.Path)
	}
	return nil
}

func normalizeIdentityScenarioCIWorkflowPreset(preset string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", "adoption", "adoption-ci":
		return "adoption", nil
	case "strict", "strict-ci":
		return "strict", nil
	default:
		return "", fmt.Errorf("unsupported --preset %q; choose adoption or strict", strings.TrimSpace(preset))
	}
}

func formatIdentityScenarioCIWorkflowTemplate(options identityScenarioCIWorkflowOptions) ([]byte, error) {
	preset, err := normalizeIdentityScenarioCIWorkflowPreset(options.Preset)
	if err != nil {
		return nil, err
	}
	suitePath := strings.TrimSpace(options.SuitePath)
	if suitePath == "" {
		suitePath = "./scenarios/identity-suite.yaml"
	}
	selectedSuiteOutput := strings.TrimSpace(options.SelectedSuiteOutput)
	if selectedSuiteOutput == "" {
		selectedSuiteOutput = "iket-identity-suite.selected.yaml"
	}
	artifactPrefix := strings.TrimSpace(options.ArtifactPrefix)
	if artifactPrefix == "" {
		artifactPrefix = "iket-identity-suite"
	}
	workflowName := strings.TrimSpace(options.WorkflowName)
	if workflowName == "" {
		workflowName = "Iket Identity Scenario Suite"
	}
	jobName := strings.TrimSpace(options.JobName)
	if jobName == "" {
		jobName = fmt.Sprintf("Identity scenario suite (%s)", preset)
	}
	artifactName := strings.TrimSpace(options.ArtifactName)
	if artifactName == "" {
		artifactName = "iket-identity-scenario-suite"
	}
	runner := strings.TrimSpace(options.Runner)
	if runner == "" {
		runner = "ubuntu-latest"
	}
	environment := strings.TrimSpace(options.Environment)
	if options.TimeoutMinutes < 0 {
		return nil, fmt.Errorf("--timeout-minutes must be zero or greater")
	}
	if options.ArtifactRetentionDays < 0 {
		return nil, fmt.Errorf("--artifact-retention-days must be zero or greater")
	}
	if options.FailureAnnotationLimit < 0 {
		return nil, fmt.Errorf("--failure-annotation-limit must be zero or greater")
	}
	artifactIfNoFilesFound, err := identityScenarioCIWorkflowNormalizeArtifactIfNoFilesFound(options.ArtifactIfNoFilesFound)
	if err != nil {
		return nil, err
	}
	envVars, err := identityScenarioCIWorkflowParseEnvVars(options.Env, options.SecretEnv)
	if err != nil {
		return nil, err
	}
	permissions, err := identityScenarioCIWorkflowParsePermissions(options.Permissions)
	if err != nil {
		return nil, err
	}
	failureSARIFUpload := identityScenarioCIWorkflowWantsFailureSARIFUpload(options)
	failureSARIFCategory, err := identityScenarioCIWorkflowNormalizeSingleLineValue(options.FailureSARIFCategory, "--failure-sarif-category")
	if err != nil {
		return nil, err
	}
	if failureSARIFUpload && failureSARIFCategory == "" {
		failureSARIFCategory = artifactPrefix
	}
	failureSARIFUploadIf, err := identityScenarioCIWorkflowNormalizeLiveCondition(options.FailureSARIFUploadIf, "--failure-sarif-upload-if")
	if err != nil {
		return nil, err
	}
	if failureSARIFUpload {
		permissions = identityScenarioCIWorkflowEnsurePermission(permissions, "security-events", "write")
	}
	liveSuiteIf, err := identityScenarioCIWorkflowNormalizeLiveSuiteIf(options.LiveSuiteIf)
	if err != nil {
		return nil, err
	}
	baselinePath := strings.TrimSpace(options.BaselinePath)
	withLiveSuite := options.WithLiveSuite || liveSuiteIf != "" || baselinePath != ""
	concurrencyGroup := strings.TrimSpace(options.ConcurrencyGroup)
	concurrencyEnabled := options.EnableConcurrency || concurrencyGroup != ""
	if concurrencyEnabled && concurrencyGroup == "" {
		concurrencyGroup = "iket-identity-scenario-${{ github.workflow }}-${{ github.ref }}"
	}
	branches := identityScenarioCIWorkflowNormalizeValues(options.Branches, []string{"main"})
	triggerPaths := identityScenarioCIWorkflowNormalizeValues(options.TriggerPaths, nil)
	schedules := identityScenarioCIWorkflowNormalizeValues(options.Schedules, nil)
	ciPresetArtifact := artifactPrefix + "-ci-preset.md"
	planArtifact := artifactPrefix + "-plan.md"
	selectionArtifact := artifactPrefix + "-selection.md"
	gateFailuresArtifact := artifactPrefix + "-gate-failures.md"
	validationJUnitArtifact := artifactPrefix + "-validation.junit.xml"
	validationMarkdownArtifact := artifactPrefix + "-validation.md"
	liveJUnitArtifact := artifactPrefix + "-live.junit.xml"
	liveMarkdownArtifact := artifactPrefix + "-live.md"
	failureExplanationArtifact := artifactPrefix + "-failure-explanation.md"
	failureSARIFArtifact := artifactPrefix + "-failure-explanation.sarif"
	failureSARIFEnabled := options.FailureSARIF || failureSARIFUpload
	failureSARIFRunID := failureSARIFCategory
	if failureSARIFRunID == "" {
		failureSARIFRunID = artifactPrefix
	}
	failureArtifacts := []string{planArtifact, selectionArtifact, gateFailuresArtifact, validationJUnitArtifact, validationMarkdownArtifact}
	presetFlag := "--adoption-ci"
	if preset == "strict" {
		presetFlag = "--strict-ci"
	}
	quotedSuitePath := identityScenarioCIWorkflowShellQuote(suitePath)
	quotedSelectedSuiteOutput := identityScenarioCIWorkflowShellQuote(selectedSuiteOutput)
	quotedBaselinePath := identityScenarioCIWorkflowShellQuote(baselinePath)
	filterLines := identityScenarioCIWorkflowFilterFlagLines(options)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Generated by: iket gateway identity-scenario write-ci-workflow\n")
	fmt.Fprintf(&builder, "name: %s\n\n", identityScenarioTemplateScalar(workflowName))
	runName := strings.TrimSpace(options.RunName)
	if runName != "" {
		fmt.Fprintf(&builder, "run-name: %s\n\n", identityScenarioTemplateScalar(runName))
	}
	fmt.Fprintf(&builder, "on:\n")
	if !options.DisableWorkflowDispatch {
		fmt.Fprintf(&builder, "  workflow_dispatch:\n")
	}
	fmt.Fprintf(&builder, "  pull_request:\n")
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "paths", triggerPaths)
	fmt.Fprintf(&builder, "  push:\n")
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "branches", branches)
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "paths", triggerPaths)
	identityScenarioCIWorkflowRenderSchedule(&builder, schedules)
	builder.WriteString("\n")
	identityScenarioCIWorkflowRenderConcurrency(&builder, concurrencyEnabled, concurrencyGroup)
	identityScenarioCIWorkflowRenderPermissions(&builder, permissions)
	fmt.Fprintf(&builder, "jobs:\n")
	fmt.Fprintf(&builder, "  identity-scenario-suite:\n")
	fmt.Fprintf(&builder, "    name: %s\n", identityScenarioTemplateScalar(jobName))
	fmt.Fprintf(&builder, "    runs-on: %s\n", identityScenarioTemplateScalar(runner))
	if options.TimeoutMinutes > 0 {
		fmt.Fprintf(&builder, "    timeout-minutes: %d\n", options.TimeoutMinutes)
	}
	if environment != "" {
		fmt.Fprintf(&builder, "    environment: %s\n", identityScenarioTemplateScalar(environment))
	}
	identityScenarioCIWorkflowRenderEnv(&builder, "    ", envVars)
	fmt.Fprintf(&builder, "    steps:\n")
	fmt.Fprintf(&builder, "      - name: Checkout\n")
	fmt.Fprintf(&builder, "        uses: actions/checkout@v4\n\n")
	fmt.Fprintf(&builder, "      - name: Install iket command\n")
	fmt.Fprintf(&builder, "        run: |\n")
	if strings.TrimSpace(options.InstallCommand) != "" {
		builder.WriteString(identityScenarioCIWorkflowIndentRunBlock(options.InstallCommand))
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"iket command was not found after --install-command.\"\n")
	} else {
		fmt.Fprintf(&builder, "          # Replace this step with your team's Iket install command if iket is not preinstalled.\n")
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"Install the iket command before enabling this workflow.\"\n")
	}
	fmt.Fprintf(&builder, "            exit 1\n")
	fmt.Fprintf(&builder, "          fi\n\n")
	fmt.Fprintf(&builder, "      - name: Explain CI preset\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-ci-preset %s \\\n", preset)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(ciPresetArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, ciPresetArtifact, "CI preset")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Plan suite run\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario plan-suite %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --selected-suite-output %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            --artifact-prefix %s \\\n", identityScenarioCIWorkflowShellQuote(artifactPrefix))
	if baselinePath != "" {
		fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
	}
	if withLiveSuite {
		fmt.Fprintf(&builder, "            --with-live-suite \\\n")
	}
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(planArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, planArtifact, "Suite run plan")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: List suite selection\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario list-suite %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(selectionArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, selectionArtifact, "Suite selection")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Explain gate failures\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-gate-failures %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(gateFailuresArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, gateFailuresArtifact, "Gate failure explanation")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Write selected suite\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway identity-scenario write-selected-suite %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --output %s\n\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "      - name: Validate selected suite (JUnit)\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-suite %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format junit \\\n")
	fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(validationJUnitArtifact))
	fmt.Fprintf(&builder, "      - name: Validate selected suite (Markdown)\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-suite %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(validationMarkdownArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, validationMarkdownArtifact, "Suite validation")
	builder.WriteString("\n")
	if withLiveSuite {
		fmt.Fprintf(&builder, "      - name: Run live selected suite (JUnit)\n")
		if liveSuiteIf != "" {
			fmt.Fprintf(&builder, "        if: %s\n", liveSuiteIf)
		}
		fmt.Fprintf(&builder, "        run: |\n")
		fmt.Fprintf(&builder, "          iket gateway identity-scenario suite %s \\\n", quotedSelectedSuiteOutput)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		if baselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format junit \\\n")
		fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(liveJUnitArtifact))
		fmt.Fprintf(&builder, "      - name: Run live selected suite (Markdown)\n")
		if liveSuiteIf != "" {
			fmt.Fprintf(&builder, "        if: always() && (%s)\n", liveSuiteIf)
		} else {
			fmt.Fprintf(&builder, "        if: always()\n")
		}
		fmt.Fprintf(&builder, "        run: |\n")
		identityScenarioCIWorkflowInitStepStatus(&builder)
		fmt.Fprintf(&builder, "          iket gateway identity-scenario suite %s \\\n", quotedSelectedSuiteOutput)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		if baselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format markdown \\\n")
		fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(liveMarkdownArtifact))
		identityScenarioCIWorkflowAppendStepSummary(&builder, liveMarkdownArtifact, "Live suite run")
		builder.WriteString("\n")
	}
	if withLiveSuite {
		failureArtifacts = append(failureArtifacts, liveJUnitArtifact, liveMarkdownArtifact)
	}
	if options.FailureAnnotations || options.FailureAnnotationLimit > 0 {
		identityScenarioCIWorkflowRenderFailureAnnotationsStep(&builder, failureArtifacts, options.FailureSummaryOnly, options.FailureAnnotationLimit)
		builder.WriteString("\n")
	}
	if failureSARIFEnabled {
		identityScenarioCIWorkflowRenderFailureSARIFStep(&builder, failureArtifacts, options.FailureSummaryOnly, failureSARIFArtifact, failureSARIFRunID)
		builder.WriteString("\n")
	}
	if failureSARIFUpload {
		identityScenarioCIWorkflowRenderUploadSARIFStep(&builder, failureSARIFArtifact, failureSARIFCategory, failureSARIFUploadIf)
		builder.WriteString("\n")
	}
	fmt.Fprintf(&builder, "      - name: Explain CI failure artifacts\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-ci-failure \\\n")
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(planArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(selectionArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(gateFailuresArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(validationJUnitArtifact))
	fmt.Fprintf(&builder, "            %s", identityScenarioCIWorkflowShellQuote(validationMarkdownArtifact))
	if withLiveSuite {
		fmt.Fprintf(&builder, " \\\n")
		fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(liveJUnitArtifact))
		fmt.Fprintf(&builder, "            %s", identityScenarioCIWorkflowShellQuote(liveMarkdownArtifact))
	}
	fmt.Fprintf(&builder, " \\\n")
	if options.FailureSummaryOnly {
		fmt.Fprintf(&builder, "            --summary-only \\\n")
	}
	fmt.Fprintf(&builder, "            --ignore-missing \\\n")
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(failureExplanationArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, failureExplanationArtifact, "CI failure explanation")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Upload reports\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
	fmt.Fprintf(&builder, "        with:\n")
	fmt.Fprintf(&builder, "          name: %s\n", identityScenarioTemplateScalar(artifactName))
	if options.ArtifactRetentionDays > 0 {
		fmt.Fprintf(&builder, "          retention-days: %d\n", options.ArtifactRetentionDays)
	}
	if artifactIfNoFilesFound != "" {
		fmt.Fprintf(&builder, "          if-no-files-found: %s\n", artifactIfNoFilesFound)
	}
	fmt.Fprintf(&builder, "          path: |\n")
	fmt.Fprintf(&builder, "            %s\n", ciPresetArtifact)
	fmt.Fprintf(&builder, "            %s\n", planArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectionArtifact)
	fmt.Fprintf(&builder, "            %s\n", gateFailuresArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s\n", validationJUnitArtifact)
	fmt.Fprintf(&builder, "            %s\n", validationMarkdownArtifact)
	if failureSARIFEnabled {
		fmt.Fprintf(&builder, "            %s\n", failureSARIFArtifact)
	}
	fmt.Fprintf(&builder, "            %s\n", failureExplanationArtifact)
	if withLiveSuite && liveSuiteIf == "" {
		fmt.Fprintf(&builder, "            %s\n", liveJUnitArtifact)
		fmt.Fprintf(&builder, "            %s\n", liveMarkdownArtifact)
	}
	if withLiveSuite && liveSuiteIf != "" {
		builder.WriteString("\n")
		fmt.Fprintf(&builder, "      - name: Upload live reports\n")
		fmt.Fprintf(&builder, "        if: always() && (%s)\n", liveSuiteIf)
		fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
		fmt.Fprintf(&builder, "        with:\n")
		fmt.Fprintf(&builder, "          name: %s\n", identityScenarioTemplateScalar(artifactName+"-live"))
		if options.ArtifactRetentionDays > 0 {
			fmt.Fprintf(&builder, "          retention-days: %d\n", options.ArtifactRetentionDays)
		}
		if artifactIfNoFilesFound != "" {
			fmt.Fprintf(&builder, "          if-no-files-found: %s\n", artifactIfNoFilesFound)
		}
		fmt.Fprintf(&builder, "          path: |\n")
		fmt.Fprintf(&builder, "            %s\n", liveJUnitArtifact)
		fmt.Fprintf(&builder, "            %s\n", liveMarkdownArtifact)
	}
	return []byte(builder.String()), nil
}

func formatIdentityScenarioMatrixCIWorkflowTemplate(options identityScenarioCIWorkflowOptions) ([]byte, error) {
	preset, err := normalizeIdentityScenarioCIWorkflowPreset(options.Preset)
	if err != nil {
		return nil, err
	}
	matrixPath := strings.TrimSpace(options.MatrixPath)
	if matrixPath == "" {
		matrixPath = "./scenarios/identity-matrix.yaml"
	}
	selectedSuiteOutput := strings.TrimSpace(options.SelectedSuiteOutput)
	if selectedSuiteOutput == "" {
		selectedSuiteOutput = "iket-identity-matrix.selected-suite.yaml"
	}
	scenarioDir := strings.TrimSpace(options.ScenarioDir)
	if scenarioDir == "" {
		scenarioDir = "iket-identity-matrix-cases"
	}
	artifactPrefix := strings.TrimSpace(options.ArtifactPrefix)
	if artifactPrefix == "" {
		artifactPrefix = "iket-identity-matrix"
	}
	workflowName := strings.TrimSpace(options.WorkflowName)
	if workflowName == "" {
		workflowName = "Iket Identity Scenario Matrix"
	}
	jobName := strings.TrimSpace(options.JobName)
	if jobName == "" {
		jobName = fmt.Sprintf("Identity scenario matrix (%s)", preset)
	}
	artifactName := strings.TrimSpace(options.ArtifactName)
	if artifactName == "" {
		artifactName = "iket-identity-scenario-matrix"
	}
	runner := strings.TrimSpace(options.Runner)
	if runner == "" {
		runner = "ubuntu-latest"
	}
	environment := strings.TrimSpace(options.Environment)
	if options.TimeoutMinutes < 0 {
		return nil, fmt.Errorf("--timeout-minutes must be zero or greater")
	}
	if options.ArtifactRetentionDays < 0 {
		return nil, fmt.Errorf("--artifact-retention-days must be zero or greater")
	}
	if options.FailureAnnotationLimit < 0 {
		return nil, fmt.Errorf("--failure-annotation-limit must be zero or greater")
	}
	artifactIfNoFilesFound, err := identityScenarioCIWorkflowNormalizeArtifactIfNoFilesFound(options.ArtifactIfNoFilesFound)
	if err != nil {
		return nil, err
	}
	envVars, err := identityScenarioCIWorkflowParseEnvVars(options.Env, options.SecretEnv)
	if err != nil {
		return nil, err
	}
	permissions, err := identityScenarioCIWorkflowParsePermissions(options.Permissions)
	if err != nil {
		return nil, err
	}
	failureSARIFUpload := identityScenarioCIWorkflowWantsFailureSARIFUpload(options)
	failureSARIFCategory, err := identityScenarioCIWorkflowNormalizeSingleLineValue(options.FailureSARIFCategory, "--failure-sarif-category")
	if err != nil {
		return nil, err
	}
	if failureSARIFUpload && failureSARIFCategory == "" {
		failureSARIFCategory = artifactPrefix
	}
	failureSARIFUploadIf, err := identityScenarioCIWorkflowNormalizeLiveCondition(options.FailureSARIFUploadIf, "--failure-sarif-upload-if")
	if err != nil {
		return nil, err
	}
	if failureSARIFUpload {
		permissions = identityScenarioCIWorkflowEnsurePermission(permissions, "security-events", "write")
	}
	liveMatrixIf, err := identityScenarioCIWorkflowNormalizeLiveCondition(options.LiveMatrixIf, "--live-matrix-if")
	if err != nil {
		return nil, err
	}
	baselinePath := strings.TrimSpace(options.BaselinePath)
	selectedSuiteBaselinePath := strings.TrimSpace(options.SelectedSuiteBaselinePath)
	withLiveMatrix := options.WithLiveMatrix || liveMatrixIf != "" || baselinePath != ""
	withLiveSelectedSuite := options.WithLiveSelectedSuite || selectedSuiteBaselinePath != ""
	concurrencyGroup := strings.TrimSpace(options.ConcurrencyGroup)
	concurrencyEnabled := options.EnableConcurrency || concurrencyGroup != ""
	if concurrencyEnabled && concurrencyGroup == "" {
		concurrencyGroup = "iket-identity-matrix-${{ github.workflow }}-${{ github.ref }}"
	}
	branches := identityScenarioCIWorkflowNormalizeValues(options.Branches, []string{"main"})
	triggerPaths := identityScenarioCIWorkflowNormalizeValues(options.TriggerPaths, nil)
	schedules := identityScenarioCIWorkflowNormalizeValues(options.Schedules, nil)
	ciPresetArtifact := artifactPrefix + "-ci-preset.md"
	planArtifact := artifactPrefix + "-plan.md"
	selectionArtifact := artifactPrefix + "-selection.md"
	gateFailuresArtifact := artifactPrefix + "-gate-failures.md"
	validationJUnitArtifact := artifactPrefix + "-validation.junit.xml"
	validationMarkdownArtifact := artifactPrefix + "-validation.md"
	liveJUnitArtifact := artifactPrefix + "-live.junit.xml"
	liveMarkdownArtifact := artifactPrefix + "-live.md"
	failureExplanationArtifact := artifactPrefix + "-failure-explanation.md"
	failureSARIFArtifact := artifactPrefix + "-failure-explanation.sarif"
	failureSARIFEnabled := options.FailureSARIF || failureSARIFUpload
	failureSARIFRunID := failureSARIFCategory
	if failureSARIFRunID == "" {
		failureSARIFRunID = artifactPrefix
	}
	failureArtifacts := []string{planArtifact, selectionArtifact, gateFailuresArtifact, validationJUnitArtifact, validationMarkdownArtifact}
	presetFlag := "--adoption-ci"
	if preset == "strict" {
		presetFlag = "--strict-ci"
	}
	quotedMatrixPath := identityScenarioCIWorkflowShellQuote(matrixPath)
	quotedSelectedSuiteOutput := identityScenarioCIWorkflowShellQuote(selectedSuiteOutput)
	quotedScenarioDir := identityScenarioCIWorkflowShellQuote(scenarioDir)
	quotedBaselinePath := identityScenarioCIWorkflowShellQuote(baselinePath)
	quotedSelectedSuiteBaselinePath := identityScenarioCIWorkflowShellQuote(selectedSuiteBaselinePath)
	filterLines := identityScenarioCIWorkflowMatrixFilterFlagLines(options)
	suiteFilterLines := identityScenarioCIWorkflowFilterFlagLines(options)
	selectedSuiteValidationJUnitArtifact := artifactPrefix + "-selected-suite-validation.junit.xml"
	selectedSuiteValidationMarkdownArtifact := artifactPrefix + "-selected-suite-validation.md"
	selectedSuiteLiveJUnitArtifact := artifactPrefix + "-selected-suite-live.junit.xml"
	selectedSuiteLiveMarkdownArtifact := artifactPrefix + "-selected-suite-live.md"
	failureArtifacts = append(failureArtifacts, selectedSuiteValidationJUnitArtifact, selectedSuiteValidationMarkdownArtifact)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Generated by: iket gateway identity-scenario write-matrix-ci-workflow\n")
	fmt.Fprintf(&builder, "name: %s\n\n", identityScenarioTemplateScalar(workflowName))
	runName := strings.TrimSpace(options.RunName)
	if runName != "" {
		fmt.Fprintf(&builder, "run-name: %s\n\n", identityScenarioTemplateScalar(runName))
	}
	fmt.Fprintf(&builder, "on:\n")
	if !options.DisableWorkflowDispatch {
		fmt.Fprintf(&builder, "  workflow_dispatch:\n")
	}
	fmt.Fprintf(&builder, "  pull_request:\n")
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "paths", triggerPaths)
	fmt.Fprintf(&builder, "  push:\n")
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "branches", branches)
	identityScenarioCIWorkflowRenderYAMLList(&builder, "    ", "paths", triggerPaths)
	identityScenarioCIWorkflowRenderSchedule(&builder, schedules)
	builder.WriteString("\n")
	identityScenarioCIWorkflowRenderConcurrency(&builder, concurrencyEnabled, concurrencyGroup)
	identityScenarioCIWorkflowRenderPermissions(&builder, permissions)
	fmt.Fprintf(&builder, "jobs:\n")
	fmt.Fprintf(&builder, "  identity-scenario-matrix:\n")
	fmt.Fprintf(&builder, "    name: %s\n", identityScenarioTemplateScalar(jobName))
	fmt.Fprintf(&builder, "    runs-on: %s\n", identityScenarioTemplateScalar(runner))
	if options.TimeoutMinutes > 0 {
		fmt.Fprintf(&builder, "    timeout-minutes: %d\n", options.TimeoutMinutes)
	}
	if environment != "" {
		fmt.Fprintf(&builder, "    environment: %s\n", identityScenarioTemplateScalar(environment))
	}
	identityScenarioCIWorkflowRenderEnv(&builder, "    ", envVars)
	fmt.Fprintf(&builder, "    steps:\n")
	fmt.Fprintf(&builder, "      - name: Checkout\n")
	fmt.Fprintf(&builder, "        uses: actions/checkout@v4\n\n")
	fmt.Fprintf(&builder, "      - name: Install iket command\n")
	fmt.Fprintf(&builder, "        run: |\n")
	if strings.TrimSpace(options.InstallCommand) != "" {
		builder.WriteString(identityScenarioCIWorkflowIndentRunBlock(options.InstallCommand))
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"iket command was not found after --install-command.\"\n")
	} else {
		fmt.Fprintf(&builder, "          # Replace this step with your team's Iket install command if iket is not preinstalled.\n")
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"Install the iket command before enabling this workflow.\"\n")
	}
	fmt.Fprintf(&builder, "            exit 1\n")
	fmt.Fprintf(&builder, "          fi\n\n")
	fmt.Fprintf(&builder, "      - name: Explain CI preset\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-ci-preset %s \\\n", preset)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(ciPresetArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, ciPresetArtifact, "CI preset")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Plan matrix run\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario plan-matrix %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --selected-suite-output %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            --scenario-dir %s \\\n", quotedScenarioDir)
	fmt.Fprintf(&builder, "            --artifact-prefix %s \\\n", identityScenarioCIWorkflowShellQuote(artifactPrefix))
	if baselinePath != "" {
		fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
	}
	if withLiveMatrix {
		fmt.Fprintf(&builder, "            --with-live-matrix \\\n")
	}
	if withLiveSelectedSuite {
		fmt.Fprintf(&builder, "            --with-live-selected-suite \\\n")
	}
	if selectedSuiteBaselinePath != "" {
		fmt.Fprintf(&builder, "            --selected-suite-baseline %s \\\n", quotedSelectedSuiteBaselinePath)
	}
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(planArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, planArtifact, "Matrix run plan")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: List matrix selection\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario list-matrix %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(selectionArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, selectionArtifact, "Matrix selection")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Explain matrix gate failures\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-matrix-gate-failures %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(gateFailuresArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, gateFailuresArtifact, "Matrix gate failure explanation")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Write selected matrix suite\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway identity-scenario write-matrix-suite %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --output %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            --scenario-dir %s\n\n", quotedScenarioDir)
	fmt.Fprintf(&builder, "      - name: Validate matrix (JUnit)\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-matrix %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format junit \\\n")
	fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(validationJUnitArtifact))
	fmt.Fprintf(&builder, "      - name: Validate matrix (Markdown)\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-matrix %s \\\n", quotedMatrixPath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(filterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(validationMarkdownArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, validationMarkdownArtifact, "Matrix validation")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Validate selected matrix suite (JUnit)\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-suite %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(suiteFilterLines)
	fmt.Fprintf(&builder, "            --format junit \\\n")
	fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(selectedSuiteValidationJUnitArtifact))
	fmt.Fprintf(&builder, "      - name: Validate selected matrix suite (Markdown)\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario validate-suite %s \\\n", quotedSelectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	builder.WriteString(suiteFilterLines)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(selectedSuiteValidationMarkdownArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, selectedSuiteValidationMarkdownArtifact, "Selected matrix suite validation")
	builder.WriteString("\n")
	if withLiveMatrix {
		fmt.Fprintf(&builder, "      - name: Run live matrix (JUnit)\n")
		if liveMatrixIf != "" {
			fmt.Fprintf(&builder, "        if: %s\n", liveMatrixIf)
		}
		fmt.Fprintf(&builder, "        run: |\n")
		fmt.Fprintf(&builder, "          iket gateway identity-scenario matrix %s \\\n", quotedMatrixPath)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		builder.WriteString(filterLines)
		if baselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format junit \\\n")
		fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(liveJUnitArtifact))
		fmt.Fprintf(&builder, "      - name: Run live matrix (Markdown)\n")
		if liveMatrixIf != "" {
			fmt.Fprintf(&builder, "        if: always() && (%s)\n", liveMatrixIf)
		} else {
			fmt.Fprintf(&builder, "        if: always()\n")
		}
		fmt.Fprintf(&builder, "        run: |\n")
		identityScenarioCIWorkflowInitStepStatus(&builder)
		fmt.Fprintf(&builder, "          iket gateway identity-scenario matrix %s \\\n", quotedMatrixPath)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		builder.WriteString(filterLines)
		if baselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format markdown \\\n")
		fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(liveMarkdownArtifact))
		identityScenarioCIWorkflowAppendStepSummary(&builder, liveMarkdownArtifact, "Live matrix run")
		builder.WriteString("\n")
	}
	if withLiveMatrix {
		failureArtifacts = append(failureArtifacts, liveJUnitArtifact, liveMarkdownArtifact)
	}
	if withLiveSelectedSuite {
		fmt.Fprintf(&builder, "      - name: Run live selected matrix suite (JUnit)\n")
		if liveMatrixIf != "" {
			fmt.Fprintf(&builder, "        if: %s\n", liveMatrixIf)
		}
		fmt.Fprintf(&builder, "        run: |\n")
		fmt.Fprintf(&builder, "          iket gateway identity-scenario suite %s \\\n", quotedSelectedSuiteOutput)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		builder.WriteString(suiteFilterLines)
		if selectedSuiteBaselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedSelectedSuiteBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format junit \\\n")
		fmt.Fprintf(&builder, "            --output %s\n\n", identityScenarioCIWorkflowShellQuote(selectedSuiteLiveJUnitArtifact))
		fmt.Fprintf(&builder, "      - name: Run live selected matrix suite (Markdown)\n")
		if liveMatrixIf != "" {
			fmt.Fprintf(&builder, "        if: always() && (%s)\n", liveMatrixIf)
		} else {
			fmt.Fprintf(&builder, "        if: always()\n")
		}
		fmt.Fprintf(&builder, "        run: |\n")
		identityScenarioCIWorkflowInitStepStatus(&builder)
		fmt.Fprintf(&builder, "          iket gateway identity-scenario suite %s \\\n", quotedSelectedSuiteOutput)
		fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
		builder.WriteString(suiteFilterLines)
		if selectedSuiteBaselinePath != "" {
			fmt.Fprintf(&builder, "            --baseline %s \\\n", quotedSelectedSuiteBaselinePath)
		}
		fmt.Fprintf(&builder, "            --format markdown \\\n")
		fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(selectedSuiteLiveMarkdownArtifact))
		identityScenarioCIWorkflowAppendStepSummary(&builder, selectedSuiteLiveMarkdownArtifact, "Live selected matrix suite run")
		builder.WriteString("\n")
	}
	if withLiveSelectedSuite {
		failureArtifacts = append(failureArtifacts, selectedSuiteLiveJUnitArtifact, selectedSuiteLiveMarkdownArtifact)
	}
	if options.FailureAnnotations || options.FailureAnnotationLimit > 0 {
		identityScenarioCIWorkflowRenderFailureAnnotationsStep(&builder, failureArtifacts, options.FailureSummaryOnly, options.FailureAnnotationLimit)
		builder.WriteString("\n")
	}
	if failureSARIFEnabled {
		identityScenarioCIWorkflowRenderFailureSARIFStep(&builder, failureArtifacts, options.FailureSummaryOnly, failureSARIFArtifact, failureSARIFRunID)
		builder.WriteString("\n")
	}
	if failureSARIFUpload {
		identityScenarioCIWorkflowRenderUploadSARIFStep(&builder, failureSARIFArtifact, failureSARIFCategory, failureSARIFUploadIf)
		builder.WriteString("\n")
	}
	fmt.Fprintf(&builder, "      - name: Explain CI failure artifacts\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(&builder)
	fmt.Fprintf(&builder, "          iket gateway identity-scenario explain-ci-failure \\\n")
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(planArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(selectionArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(gateFailuresArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(validationJUnitArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(validationMarkdownArtifact))
	fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(selectedSuiteValidationJUnitArtifact))
	fmt.Fprintf(&builder, "            %s", identityScenarioCIWorkflowShellQuote(selectedSuiteValidationMarkdownArtifact))
	if withLiveMatrix {
		fmt.Fprintf(&builder, " \\\n")
		fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(liveJUnitArtifact))
		fmt.Fprintf(&builder, "            %s", identityScenarioCIWorkflowShellQuote(liveMarkdownArtifact))
	}
	if withLiveSelectedSuite {
		fmt.Fprintf(&builder, " \\\n")
		fmt.Fprintf(&builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(selectedSuiteLiveJUnitArtifact))
		fmt.Fprintf(&builder, "            %s", identityScenarioCIWorkflowShellQuote(selectedSuiteLiveMarkdownArtifact))
	}
	fmt.Fprintf(&builder, " \\\n")
	if options.FailureSummaryOnly {
		fmt.Fprintf(&builder, "            --summary-only \\\n")
	}
	fmt.Fprintf(&builder, "            --ignore-missing \\\n")
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(failureExplanationArtifact))
	identityScenarioCIWorkflowAppendStepSummary(&builder, failureExplanationArtifact, "CI failure explanation")
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "      - name: Upload reports\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
	fmt.Fprintf(&builder, "        with:\n")
	fmt.Fprintf(&builder, "          name: %s\n", identityScenarioTemplateScalar(artifactName))
	if options.ArtifactRetentionDays > 0 {
		fmt.Fprintf(&builder, "          retention-days: %d\n", options.ArtifactRetentionDays)
	}
	if artifactIfNoFilesFound != "" {
		fmt.Fprintf(&builder, "          if-no-files-found: %s\n", artifactIfNoFilesFound)
	}
	fmt.Fprintf(&builder, "          path: |\n")
	fmt.Fprintf(&builder, "            %s\n", ciPresetArtifact)
	fmt.Fprintf(&builder, "            %s\n", planArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectionArtifact)
	fmt.Fprintf(&builder, "            %s\n", gateFailuresArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectedSuiteOutput)
	fmt.Fprintf(&builder, "            %s\n", scenarioDir)
	fmt.Fprintf(&builder, "            %s\n", validationJUnitArtifact)
	fmt.Fprintf(&builder, "            %s\n", validationMarkdownArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectedSuiteValidationJUnitArtifact)
	fmt.Fprintf(&builder, "            %s\n", selectedSuiteValidationMarkdownArtifact)
	if failureSARIFEnabled {
		fmt.Fprintf(&builder, "            %s\n", failureSARIFArtifact)
	}
	fmt.Fprintf(&builder, "            %s\n", failureExplanationArtifact)
	if withLiveMatrix && liveMatrixIf == "" {
		fmt.Fprintf(&builder, "            %s\n", liveJUnitArtifact)
		fmt.Fprintf(&builder, "            %s\n", liveMarkdownArtifact)
	}
	if withLiveSelectedSuite && liveMatrixIf == "" {
		fmt.Fprintf(&builder, "            %s\n", selectedSuiteLiveJUnitArtifact)
		fmt.Fprintf(&builder, "            %s\n", selectedSuiteLiveMarkdownArtifact)
	}
	if (withLiveMatrix || withLiveSelectedSuite) && liveMatrixIf != "" {
		builder.WriteString("\n")
		fmt.Fprintf(&builder, "      - name: Upload live reports\n")
		fmt.Fprintf(&builder, "        if: always() && (%s)\n", liveMatrixIf)
		fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
		fmt.Fprintf(&builder, "        with:\n")
		fmt.Fprintf(&builder, "          name: %s\n", identityScenarioTemplateScalar(artifactName+"-live"))
		if options.ArtifactRetentionDays > 0 {
			fmt.Fprintf(&builder, "          retention-days: %d\n", options.ArtifactRetentionDays)
		}
		if artifactIfNoFilesFound != "" {
			fmt.Fprintf(&builder, "          if-no-files-found: %s\n", artifactIfNoFilesFound)
		}
		fmt.Fprintf(&builder, "          path: |\n")
		if withLiveMatrix {
			fmt.Fprintf(&builder, "            %s\n", liveJUnitArtifact)
			fmt.Fprintf(&builder, "            %s\n", liveMarkdownArtifact)
		}
		if withLiveSelectedSuite {
			fmt.Fprintf(&builder, "            %s\n", selectedSuiteLiveJUnitArtifact)
			fmt.Fprintf(&builder, "            %s\n", selectedSuiteLiveMarkdownArtifact)
		}
	}
	return []byte(builder.String()), nil
}

func identityScenarioCIWorkflowInitStepStatus(builder *strings.Builder) {
	fmt.Fprintf(builder, "          status=0\n")
}

func identityScenarioCIWorkflowRenderFailureAnnotationsStep(builder *strings.Builder, artifacts []string, summaryOnly bool, annotationLimit int) {
	fmt.Fprintf(builder, "      - name: Annotate CI failure artifacts\n")
	fmt.Fprintf(builder, "        if: always()\n")
	fmt.Fprintf(builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(builder)
	fmt.Fprintf(builder, "          iket gateway identity-scenario explain-ci-failure \\\n")
	for _, artifact := range artifacts {
		fmt.Fprintf(builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(artifact))
	}
	if summaryOnly {
		fmt.Fprintf(builder, "            --summary-only \\\n")
	}
	if annotationLimit > 0 {
		fmt.Fprintf(builder, "            --annotation-limit %d \\\n", annotationLimit)
	}
	fmt.Fprintf(builder, "            --ignore-missing \\\n")
	fmt.Fprintf(builder, "            --format github-annotations || status=$?\n")
	fmt.Fprintf(builder, "          exit \"$status\"\n")
}

func identityScenarioCIWorkflowRenderFailureSARIFStep(builder *strings.Builder, artifacts []string, summaryOnly bool, output, runID string) {
	fmt.Fprintf(builder, "      - name: Generate CI failure SARIF\n")
	fmt.Fprintf(builder, "        if: always()\n")
	fmt.Fprintf(builder, "        run: |\n")
	identityScenarioCIWorkflowInitStepStatus(builder)
	fmt.Fprintf(builder, "          iket gateway identity-scenario explain-ci-failure \\\n")
	for _, artifact := range artifacts {
		fmt.Fprintf(builder, "            %s \\\n", identityScenarioCIWorkflowShellQuote(artifact))
	}
	if summaryOnly {
		fmt.Fprintf(builder, "            --summary-only \\\n")
	}
	if strings.TrimSpace(runID) != "" {
		fmt.Fprintf(builder, "            --sarif-run-id %s \\\n", identityScenarioCIWorkflowShellQuote(runID))
	}
	fmt.Fprintf(builder, "            --ignore-missing \\\n")
	fmt.Fprintf(builder, "            --format sarif \\\n")
	fmt.Fprintf(builder, "            --output %s || status=$?\n", identityScenarioCIWorkflowShellQuote(output))
	fmt.Fprintf(builder, "          exit \"$status\"\n")
}

func identityScenarioCIWorkflowRenderUploadSARIFStep(builder *strings.Builder, sarifFile, category, uploadIf string) {
	category = strings.TrimSpace(category)
	fileCondition := fmt.Sprintf("hashFiles(%s) != ''", identityScenarioCIWorkflowActionsString(sarifFile))
	condition := fmt.Sprintf("always() && (%s)", fileCondition)
	if uploadIf = strings.TrimSpace(uploadIf); uploadIf != "" {
		condition = fmt.Sprintf("%s && (%s)", condition, uploadIf)
	}
	fmt.Fprintf(builder, "      - name: Upload CI failure SARIF\n")
	fmt.Fprintf(builder, "        if: %s\n", condition)
	fmt.Fprintf(builder, "        uses: github/codeql-action/upload-sarif@v3\n")
	fmt.Fprintf(builder, "        with:\n")
	fmt.Fprintf(builder, "          sarif_file: %s\n", identityScenarioTemplateScalar(sarifFile))
	if category != "" {
		fmt.Fprintf(builder, "          category: %s\n", identityScenarioTemplateScalar(category))
	}
}

func identityScenarioCIWorkflowActionsString(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func identityScenarioCIWorkflowAppendStepSummary(builder *strings.Builder, artifactPath, title string) {
	fmt.Fprintf(builder, "          if [ -n \"${GITHUB_STEP_SUMMARY:-}\" ] && [ -f %s ]; then\n", identityScenarioCIWorkflowShellQuote(artifactPath))
	fmt.Fprintf(builder, "            printf '\\n\\n---\\n\\n## %%s\\n\\n' %s >> \"$GITHUB_STEP_SUMMARY\"\n", identityScenarioCIWorkflowShellQuote(title))
	fmt.Fprintf(builder, "            cat %s >> \"$GITHUB_STEP_SUMMARY\"\n", identityScenarioCIWorkflowShellQuote(artifactPath))
	fmt.Fprintf(builder, "          fi\n")
	fmt.Fprintf(builder, "          exit \"$status\"\n")
}

func identityScenarioCIWorkflowNormalizeValues(values []string, defaults []string) []string {
	normalized := make([]string, 0, len(values)+len(defaults))
	seen := make(map[string]struct{}, len(values)+len(defaults))
	appendValue := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		normalized = append(normalized, value)
	}
	for _, value := range values {
		appendValue(value)
	}
	if len(normalized) == 0 {
		for _, value := range defaults {
			appendValue(value)
		}
	}
	return normalized
}

func identityScenarioCIWorkflowRenderYAMLList(builder *strings.Builder, indent, key string, values []string) {
	if len(values) == 0 {
		return
	}
	fmt.Fprintf(builder, "%s%s:\n", indent, key)
	for _, value := range values {
		fmt.Fprintf(builder, "%s  - %s\n", indent, identityScenarioTemplateScalar(value))
	}
}

func identityScenarioCIWorkflowRenderSchedule(builder *strings.Builder, schedules []string) {
	if len(schedules) == 0 {
		return
	}
	fmt.Fprintf(builder, "  schedule:\n")
	for _, schedule := range schedules {
		fmt.Fprintf(builder, "    - cron: %s\n", identityScenarioCIWorkflowYAMLSingleQuote(schedule))
	}
}

func identityScenarioCIWorkflowRenderConcurrency(builder *strings.Builder, enabled bool, group string) {
	if !enabled {
		return
	}
	fmt.Fprintf(builder, "concurrency:\n")
	fmt.Fprintf(builder, "  group: %s\n", identityScenarioTemplateScalar(group))
	fmt.Fprintf(builder, "  cancel-in-progress: true\n\n")
}

func identityScenarioCIWorkflowParsePermissions(values []string) ([]identityScenarioCIWorkflowPermission, error) {
	permissions := []identityScenarioCIWorkflowPermission{{Scope: "contents", Level: "read"}}
	scopeIndex := map[string]int{"contents": 0}
	userSeen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		scope, level, ok := strings.Cut(raw, "=")
		scope = strings.ToLower(strings.TrimSpace(scope))
		level = strings.ToLower(strings.TrimSpace(level))
		if !ok || scope == "" || level == "" {
			return nil, fmt.Errorf("invalid --permission %q; expected scope=read|write|none", raw)
		}
		if !identityScenarioCIWorkflowValidPermissionScope(scope) {
			return nil, fmt.Errorf("invalid --permission scope %q; use lowercase letters, digits, and hyphens", scope)
		}
		if !identityScenarioCIWorkflowValidPermissionLevel(level) {
			return nil, fmt.Errorf("invalid --permission level %q; expected read, write, or none", level)
		}
		if _, ok := userSeen[scope]; ok {
			return nil, fmt.Errorf("duplicate workflow permission scope %q", scope)
		}
		userSeen[scope] = struct{}{}
		if index, ok := scopeIndex[scope]; ok {
			permissions[index].Level = level
			continue
		}
		scopeIndex[scope] = len(permissions)
		permissions = append(permissions, identityScenarioCIWorkflowPermission{Scope: scope, Level: level})
	}
	return permissions, nil
}

func identityScenarioCIWorkflowEnsurePermission(permissions []identityScenarioCIWorkflowPermission, scope, level string) []identityScenarioCIWorkflowPermission {
	for index, permission := range permissions {
		if permission.Scope == scope {
			permissions[index].Level = level
			return permissions
		}
	}
	return append(permissions, identityScenarioCIWorkflowPermission{Scope: scope, Level: level})
}

func identityScenarioCIWorkflowRenderPermissions(builder *strings.Builder, permissions []identityScenarioCIWorkflowPermission) {
	fmt.Fprintf(builder, "permissions:\n")
	for _, permission := range permissions {
		fmt.Fprintf(builder, "  %s: %s\n", permission.Scope, permission.Level)
	}
	builder.WriteString("\n")
}

func identityScenarioCIWorkflowValidPermissionScope(value string) bool {
	if value == "" || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") {
		return false
	}
	for _, char := range value {
		if char == '-' || ('a' <= char && char <= 'z') || ('0' <= char && char <= '9') {
			continue
		}
		return false
	}
	return true
}

func identityScenarioCIWorkflowValidPermissionLevel(value string) bool {
	switch value {
	case "read", "write", "none":
		return true
	default:
		return false
	}
}

func identityScenarioCIWorkflowNormalizeArtifactIfNoFilesFound(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	switch value {
	case "warn", "error", "ignore":
		return value, nil
	default:
		return "", fmt.Errorf("--artifact-if-no-files-found must be one of warn, error, or ignore")
	}
}

func identityScenarioCIWorkflowNormalizeLiveSuiteIf(value string) (string, error) {
	return identityScenarioCIWorkflowNormalizeLiveCondition(value, "--live-suite-if")
}

func identityScenarioCIWorkflowNormalizeLiveCondition(value, flagName string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s must be a single-line GitHub Actions expression", flagName)
	}
	if strings.Contains(value, "${{") || strings.Contains(value, "}}") {
		return "", fmt.Errorf("%s expects the raw GitHub Actions expression without ${{ }} wrappers", flagName)
	}
	return value, nil
}

func identityScenarioCIWorkflowNormalizeSingleLineValue(value, flagName string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s must be a single-line value", flagName)
	}
	return value, nil
}

func identityScenarioCIWorkflowWantsFailureSARIFUpload(options identityScenarioCIWorkflowOptions) bool {
	return options.FailureSARIFUpload ||
		strings.TrimSpace(options.FailureSARIFCategory) != "" ||
		strings.TrimSpace(options.FailureSARIFUploadIf) != ""
}

func identityScenarioCIWorkflowParseEnvVars(envValues, secretEnvValues []string) ([]identityScenarioCIWorkflowEnvVar, error) {
	envVars := make([]identityScenarioCIWorkflowEnvVar, 0, len(envValues)+len(secretEnvValues))
	seen := make(map[string]struct{}, len(envValues)+len(secretEnvValues))
	appendPlain := func(raw string) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		name, value, ok := strings.Cut(raw, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return fmt.Errorf("invalid --env %q; expected KEY=value", raw)
		}
		if !identityScenarioCIWorkflowValidEnvName(name) {
			return fmt.Errorf("invalid --env key %q; use letters, digits, and underscores, and do not start with a digit", name)
		}
		key := strings.ToUpper(name)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate workflow env key %q", name)
		}
		seen[key] = struct{}{}
		envVars = append(envVars, identityScenarioCIWorkflowEnvVar{Name: name, Value: value})
		return nil
	}
	appendSecret := func(raw string) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		name, secretName, ok := strings.Cut(raw, "=")
		name = strings.TrimSpace(name)
		secretName = strings.TrimSpace(secretName)
		if !ok || name == "" || secretName == "" {
			return fmt.Errorf("invalid --secret-env %q; expected KEY=GITHUB_SECRET_NAME", raw)
		}
		if !identityScenarioCIWorkflowValidEnvName(name) {
			return fmt.Errorf("invalid --secret-env key %q; use letters, digits, and underscores, and do not start with a digit", name)
		}
		if !identityScenarioCIWorkflowValidGitHubSecretName(secretName) {
			return fmt.Errorf("invalid --secret-env secret name %q; use letters, digits, and underscores, do not start with a digit, and avoid the GITHUB_ prefix", secretName)
		}
		key := strings.ToUpper(name)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate workflow env key %q", name)
		}
		seen[key] = struct{}{}
		envVars = append(envVars, identityScenarioCIWorkflowEnvVar{Name: name, SecretName: secretName})
		return nil
	}
	for _, raw := range envValues {
		if err := appendPlain(raw); err != nil {
			return nil, err
		}
	}
	for _, raw := range secretEnvValues {
		if err := appendSecret(raw); err != nil {
			return nil, err
		}
	}
	return envVars, nil
}

func identityScenarioCIWorkflowRenderEnv(builder *strings.Builder, indent string, envVars []identityScenarioCIWorkflowEnvVar) {
	if len(envVars) == 0 {
		return
	}
	fmt.Fprintf(builder, "%senv:\n", indent)
	for _, envVar := range envVars {
		if envVar.SecretName != "" {
			fmt.Fprintf(builder, "%s  %s: ${{ secrets.%s }}\n", indent, envVar.Name, envVar.SecretName)
			continue
		}
		fmt.Fprintf(builder, "%s  %s: %s\n", indent, envVar.Name, identityScenarioTemplateScalar(envVar.Value))
	}
}

func identityScenarioCIWorkflowValidEnvName(value string) bool {
	if value == "" {
		return false
	}
	for index, char := range value {
		valid := char == '_' || ('A' <= char && char <= 'Z') || ('a' <= char && char <= 'z') || (index > 0 && '0' <= char && char <= '9')
		if !valid {
			return false
		}
		if index == 0 && '0' <= char && char <= '9' {
			return false
		}
	}
	return true
}

func identityScenarioCIWorkflowValidGitHubSecretName(value string) bool {
	if !identityScenarioCIWorkflowValidEnvName(value) {
		return false
	}
	return !strings.HasPrefix(strings.ToUpper(value), "GITHUB_")
}

func identityScenarioCIWorkflowYAMLSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(strings.TrimSpace(value), "'", "''") + "'"
}

func identityScenarioCIWorkflowFilterFlagLines(options identityScenarioCIWorkflowOptions) string {
	var builder strings.Builder
	for _, owner := range identityScenarioSuiteNormalizeLabels(options.Owners) {
		fmt.Fprintf(&builder, "            --owner %s \\\n", identityScenarioCIWorkflowShellQuote(owner))
	}
	for _, label := range identityScenarioSuiteNormalizeLabels(options.IncludeLabels) {
		fmt.Fprintf(&builder, "            --include-label %s \\\n", identityScenarioCIWorkflowShellQuote(label))
	}
	for _, label := range identityScenarioSuiteNormalizeLabels(options.ExcludeLabels) {
		fmt.Fprintf(&builder, "            --exclude-label %s \\\n", identityScenarioCIWorkflowShellQuote(label))
	}
	return builder.String()
}

func identityScenarioCIWorkflowMatrixFilterFlagLines(options identityScenarioCIWorkflowOptions) string {
	var builder strings.Builder
	for _, selector := range identityScenarioSuiteNormalizeLabels(options.CaseSelectors) {
		fmt.Fprintf(&builder, "            --case %s \\\n", identityScenarioCIWorkflowShellQuote(selector))
	}
	builder.WriteString(identityScenarioCIWorkflowFilterFlagLines(options))
	return builder.String()
}

func writeIdentityScenarioCIWorkflowTemplate(outputPath string, options identityScenarioCIWorkflowOptions, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return fmt.Errorf("--output requires a path or -")
	}
	data, err := formatIdentityScenarioCIWorkflowTemplate(options)
	if err != nil {
		return err
	}
	if outputPath == "-" {
		fmt.Print(string(data))
		return nil
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write identity-scenario CI workflow: %w", err)
	}
	fmt.Printf("Generated identity scenario CI workflow: %s\n", outputPath)
	return nil
}

func writeIdentityScenarioMatrixCIWorkflowTemplate(outputPath string, options identityScenarioCIWorkflowOptions, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return fmt.Errorf("--output requires a path or -")
	}
	data, err := formatIdentityScenarioMatrixCIWorkflowTemplate(options)
	if err != nil {
		return err
	}
	if outputPath == "-" {
		fmt.Print(string(data))
		return nil
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write identity-scenario matrix CI workflow: %w", err)
	}
	fmt.Printf("Generated identity scenario matrix CI workflow: %s\n", outputPath)
	return nil
}

func identityScenarioCIWorkflowShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func identityScenarioCIWorkflowIndentRunBlock(value string) string {
	normalized := strings.ReplaceAll(value, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	var builder strings.Builder
	for _, line := range lines {
		fmt.Fprintf(&builder, "          %s\n", line)
	}
	return builder.String()
}

func (report *identityScenarioValidationReport) addCheck(level, field, format string, args ...interface{}) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "info"
	}
	message := fmt.Sprintf(format, args...)
	report.Checks = append(report.Checks, identityScenarioValidationCheck{
		Level:   level,
		Field:   strings.TrimSpace(field),
		Message: message,
	})
	switch level {
	case "error":
		report.Errors++
	case "warning", "warn":
		report.Warnings++
	}
}

func (report *identityScenarioSuiteValidationReport) addCheck(level, field, format string, args ...interface{}) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "info"
	}
	message := fmt.Sprintf(format, args...)
	report.Checks = append(report.Checks, identityScenarioValidationCheck{
		Level:   level,
		Field:   strings.TrimSpace(field),
		Message: message,
	})
	switch level {
	case "error":
		report.Errors++
	case "warning", "warn":
		report.Warnings++
	}
}

func validateIdentityScenarioFile(path string) identityScenarioValidationReport {
	report := identityScenarioValidationReport{
		ScenarioFile: path,
		Valid:        true,
	}
	spec, err := loadIdentityScenarioSpec(path)
	if err != nil {
		report.addCheck("error", "scenario_file", "%v", err)
		report.Valid = false
		return report
	}
	report.Name = strings.TrimSpace(spec.Name)
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		report.addCheck("warning", "name", "scenario name is empty; using %q as the display name", report.Name)
	} else {
		report.addCheck("ok", "name", "scenario name configured")
	}
	report.Config = strings.TrimSpace(spec.Config)
	report.Provider = strings.TrimSpace(spec.Provider)
	validateIdentityScenarioSpec(&report, spec)
	report.Valid = report.Errors == 0
	return report
}

type identityScenarioSuiteValidationGovernanceOptions struct {
	Owners        []string
	IncludeLabels []string
	ExcludeLabels []string
	RequireOwner  bool
	MinSelected   int
	StrictCI      bool
	AdoptionCI    bool
	FailOnSkipped bool
	MaxSkipped    *int
}

type identityScenarioSuiteCIPresetExplain struct {
	Name                    string                                 `json:"name"`
	Description             string                                 `json:"description"`
	HonorsExplicitOverrides bool                                   `json:"honors_explicit_overrides"`
	MutuallyExclusive       []string                               `json:"mutually_exclusive,omitempty"`
	Defaults                []identityScenarioSuiteCIPresetSetting `json:"defaults"`
	UnsetByDefault          []string                               `json:"unset_by_default,omitempty"`
}

type identityScenarioSuiteCIPresetSetting struct {
	Flag        string      `json:"flag"`
	Value       interface{} `json:"value"`
	Description string      `json:"description,omitempty"`
}

type identityScenarioSuiteSelectionScenarioReport struct {
	Name           string   `json:"name"`
	ScenarioFile   string   `json:"scenario_file"`
	Owner          string   `json:"owner,omitempty"`
	Labels         []string `json:"labels,omitempty"`
	Selected       bool     `json:"selected"`
	SkipReason     string   `json:"skip_reason,omitempty"`
	MetadataErrors []string `json:"metadata_errors,omitempty"`
}

type identityScenarioSuiteSelectionReport struct {
	Name                string                                         `json:"name"`
	Description         string                                         `json:"description,omitempty"`
	SuiteFile           string                                         `json:"suite_file"`
	Owner               string                                         `json:"owner,omitempty"`
	Labels              []string                                       `json:"labels,omitempty"`
	Valid               bool                                           `json:"valid"`
	TotalScenarios      int                                            `json:"total_scenarios"`
	SelectedCount       int                                            `json:"selected_count"`
	SkippedCount        int                                            `json:"skipped_count"`
	MetadataErrorCount  int                                            `json:"metadata_error_count,omitempty"`
	MinSelected         int                                            `json:"min_selected,omitempty"`
	StrictCI            bool                                           `json:"strict_ci,omitempty"`
	AdoptionCI          bool                                           `json:"adoption_ci,omitempty"`
	FailOnSkipped       bool                                           `json:"fail_on_skipped,omitempty"`
	MaxSkipped          *int                                           `json:"max_skipped,omitempty"`
	SkippedGateFailed   bool                                           `json:"skipped_gate_failed,omitempty"`
	SkippedBudgetFailed bool                                           `json:"skipped_budget_failed,omitempty"`
	RequireOwner        bool                                           `json:"require_owner,omitempty"`
	OwnerFilters        []string                                       `json:"owner_filters,omitempty"`
	IncludeLabels       []string                                       `json:"include_labels,omitempty"`
	ExcludeLabels       []string                                       `json:"exclude_labels,omitempty"`
	GateFailures        []string                                       `json:"gate_failures,omitempty"`
	Scenarios           []identityScenarioSuiteSelectionScenarioReport `json:"scenarios"`
}

type identityScenarioSuiteSelectionExplainFilterReport struct {
	Name       string   `json:"name"`
	Configured bool     `json:"configured"`
	Matched    bool     `json:"matched"`
	Values     []string `json:"values,omitempty"`
	Detail     string   `json:"detail,omitempty"`
}

type identityScenarioSuiteSelectionExplainReport struct {
	Name                string                                              `json:"name"`
	Description         string                                              `json:"description,omitempty"`
	SuiteFile           string                                              `json:"suite_file"`
	Selector            string                                              `json:"selector"`
	ScenarioIndex       int                                                 `json:"scenario_index"`
	ScenarioName        string                                              `json:"scenario_name"`
	ScenarioFile        string                                              `json:"scenario_file"`
	Owner               string                                              `json:"owner,omitempty"`
	Labels              []string                                            `json:"labels,omitempty"`
	Selected            bool                                                `json:"selected"`
	SkipReason          string                                              `json:"skip_reason,omitempty"`
	MetadataErrors      []string                                            `json:"metadata_errors,omitempty"`
	Valid               bool                                                `json:"valid"`
	TotalScenarios      int                                                 `json:"total_scenarios"`
	SelectedCount       int                                                 `json:"selected_count"`
	SkippedCount        int                                                 `json:"skipped_count"`
	MinSelected         int                                                 `json:"min_selected,omitempty"`
	StrictCI            bool                                                `json:"strict_ci,omitempty"`
	AdoptionCI          bool                                                `json:"adoption_ci,omitempty"`
	FailOnSkipped       bool                                                `json:"fail_on_skipped,omitempty"`
	MaxSkipped          *int                                                `json:"max_skipped,omitempty"`
	SkippedGateFailed   bool                                                `json:"skipped_gate_failed,omitempty"`
	SkippedBudgetFailed bool                                                `json:"skipped_budget_failed,omitempty"`
	RequireOwner        bool                                                `json:"require_owner,omitempty"`
	OwnerFilters        []string                                            `json:"owner_filters,omitempty"`
	IncludeLabels       []string                                            `json:"include_labels,omitempty"`
	ExcludeLabels       []string                                            `json:"exclude_labels,omitempty"`
	GateFailures        []string                                            `json:"gate_failures,omitempty"`
	FilterExplanations  []identityScenarioSuiteSelectionExplainFilterReport `json:"filter_explanations,omitempty"`
}

type identityScenarioSuiteGateFailureScenarioReport struct {
	Name           string   `json:"name"`
	ScenarioFile   string   `json:"scenario_file"`
	Owner          string   `json:"owner,omitempty"`
	Labels         []string `json:"labels,omitempty"`
	Selected       bool     `json:"selected"`
	SkipReason     string   `json:"skip_reason,omitempty"`
	MetadataErrors []string `json:"metadata_errors,omitempty"`
}

type identityScenarioSuiteGateFailureExplainItem struct {
	Gate              string                                           `json:"gate"`
	Summary           string                                           `json:"summary"`
	Detail            string                                           `json:"detail,omitempty"`
	Remediation       string                                           `json:"remediation"`
	AffectedScenarios []identityScenarioSuiteGateFailureScenarioReport `json:"affected_scenarios,omitempty"`
}

type identityScenarioSuiteGateFailureExplainReport struct {
	Name               string                                        `json:"name"`
	Description        string                                        `json:"description,omitempty"`
	SuiteFile          string                                        `json:"suite_file"`
	Valid              bool                                          `json:"valid"`
	TotalScenarios     int                                           `json:"total_scenarios"`
	SelectedCount      int                                           `json:"selected_count"`
	SkippedCount       int                                           `json:"skipped_count"`
	MetadataErrorCount int                                           `json:"metadata_error_count,omitempty"`
	MinSelected        int                                           `json:"min_selected,omitempty"`
	StrictCI           bool                                          `json:"strict_ci,omitempty"`
	AdoptionCI         bool                                          `json:"adoption_ci,omitempty"`
	FailOnSkipped      bool                                          `json:"fail_on_skipped,omitempty"`
	MaxSkipped         *int                                          `json:"max_skipped,omitempty"`
	RequireOwner       bool                                          `json:"require_owner,omitempty"`
	OwnerFilters       []string                                      `json:"owner_filters,omitempty"`
	IncludeLabels      []string                                      `json:"include_labels,omitempty"`
	ExcludeLabels      []string                                      `json:"exclude_labels,omitempty"`
	GateFailures       []string                                      `json:"gate_failures,omitempty"`
	Failures           []identityScenarioSuiteGateFailureExplainItem `json:"failures,omitempty"`
}

type identityScenarioSuiteRunPlanReport struct {
	Name                    string                                        `json:"name"`
	Description             string                                        `json:"description,omitempty"`
	SuiteFile               string                                        `json:"suite_file"`
	PlanStatus              string                                        `json:"plan_status"`
	DryRun                  bool                                          `json:"dry_run"`
	SelectedSuiteOutput     string                                        `json:"selected_suite_output,omitempty"`
	BaselinePath            string                                        `json:"baseline_path,omitempty"`
	ArtifactPrefix          string                                        `json:"artifact_prefix,omitempty"`
	WithLiveSuite           bool                                          `json:"with_live_suite,omitempty"`
	Valid                   bool                                          `json:"valid"`
	TotalScenarios          int                                           `json:"total_scenarios"`
	SelectedCount           int                                           `json:"selected_count"`
	SkippedCount            int                                           `json:"skipped_count"`
	MetadataErrorCount      int                                           `json:"metadata_error_count,omitempty"`
	MinSelected             int                                           `json:"min_selected,omitempty"`
	StrictCI                bool                                          `json:"strict_ci,omitempty"`
	AdoptionCI              bool                                          `json:"adoption_ci,omitempty"`
	FailOnSkipped           bool                                          `json:"fail_on_skipped,omitempty"`
	MaxSkipped              *int                                          `json:"max_skipped,omitempty"`
	RequireOwner            bool                                          `json:"require_owner,omitempty"`
	OwnerFilters            []string                                      `json:"owner_filters,omitempty"`
	IncludeLabels           []string                                      `json:"include_labels,omitempty"`
	ExcludeLabels           []string                                      `json:"exclude_labels,omitempty"`
	GateFailures            []string                                      `json:"gate_failures,omitempty"`
	Notes                   []string                                      `json:"notes,omitempty"`
	NextCommands            []string                                      `json:"next_commands,omitempty"`
	BaselineRefreshCommands []string                                      `json:"baseline_refresh_commands,omitempty"`
	Selection               identityScenarioSuiteSelectionReport          `json:"selection"`
	GateExplanation         identityScenarioSuiteGateFailureExplainReport `json:"gate_explanation"`
}

type identityScenarioMatrixGateFailureExplainReport struct {
	Name               string                                        `json:"name"`
	Description        string                                        `json:"description,omitempty"`
	MatrixFile         string                                        `json:"matrix_file"`
	Valid              bool                                          `json:"valid"`
	TotalCases         int                                           `json:"total_cases"`
	SelectedCount      int                                           `json:"selected_count"`
	SkippedCount       int                                           `json:"skipped_count"`
	MetadataErrorCount int                                           `json:"metadata_error_count,omitempty"`
	MinSelected        int                                           `json:"min_selected,omitempty"`
	StrictCI           bool                                          `json:"strict_ci,omitempty"`
	AdoptionCI         bool                                          `json:"adoption_ci,omitempty"`
	FailOnSkipped      bool                                          `json:"fail_on_skipped,omitempty"`
	MaxSkipped         *int                                          `json:"max_skipped,omitempty"`
	RequireOwner       bool                                          `json:"require_owner,omitempty"`
	OwnerFilters       []string                                      `json:"owner_filters,omitempty"`
	IncludeLabels      []string                                      `json:"include_labels,omitempty"`
	ExcludeLabels      []string                                      `json:"exclude_labels,omitempty"`
	GateFailures       []string                                      `json:"gate_failures,omitempty"`
	Failures           []identityScenarioSuiteGateFailureExplainItem `json:"failures,omitempty"`
}

type identityScenarioMatrixRunPlanReport struct {
	Name                      string                                         `json:"name"`
	Description               string                                         `json:"description,omitempty"`
	MatrixFile                string                                         `json:"matrix_file"`
	PlanStatus                string                                         `json:"plan_status"`
	DryRun                    bool                                           `json:"dry_run"`
	SelectedSuiteOutput       string                                         `json:"selected_suite_output,omitempty"`
	BaselinePath              string                                         `json:"baseline_path,omitempty"`
	SelectedSuiteBaselinePath string                                         `json:"selected_suite_baseline_path,omitempty"`
	ScenarioDir               string                                         `json:"scenario_dir,omitempty"`
	ArtifactPrefix            string                                         `json:"artifact_prefix,omitempty"`
	WithLiveMatrix            bool                                           `json:"with_live_matrix,omitempty"`
	WithLiveSelectedSuite     bool                                           `json:"with_live_selected_suite,omitempty"`
	Valid                     bool                                           `json:"valid"`
	TotalCases                int                                            `json:"total_cases"`
	SelectedCount             int                                            `json:"selected_count"`
	SkippedCount              int                                            `json:"skipped_count"`
	MetadataErrorCount        int                                            `json:"metadata_error_count,omitempty"`
	MinSelected               int                                            `json:"min_selected,omitempty"`
	StrictCI                  bool                                           `json:"strict_ci,omitempty"`
	AdoptionCI                bool                                           `json:"adoption_ci,omitempty"`
	FailOnSkipped             bool                                           `json:"fail_on_skipped,omitempty"`
	MaxSkipped                *int                                           `json:"max_skipped,omitempty"`
	RequireOwner              bool                                           `json:"require_owner,omitempty"`
	OwnerFilters              []string                                       `json:"owner_filters,omitempty"`
	IncludeLabels             []string                                       `json:"include_labels,omitempty"`
	ExcludeLabels             []string                                       `json:"exclude_labels,omitempty"`
	GateFailures              []string                                       `json:"gate_failures,omitempty"`
	Notes                     []string                                       `json:"notes,omitempty"`
	NextCommands              []string                                       `json:"next_commands,omitempty"`
	BaselineRefreshCommands   []string                                       `json:"baseline_refresh_commands,omitempty"`
	Selection                 identityScenarioMatrixSelectionReport          `json:"selection"`
	GateExplanation           identityScenarioMatrixGateFailureExplainReport `json:"gate_explanation"`
}

func validateIdentityScenarioSuiteFile(path string) identityScenarioSuiteValidationReport {
	return validateIdentityScenarioSuiteFileWithOptions(path, identityScenarioSuiteValidationGovernanceOptions{})
}

func validateIdentityScenarioMatrixFile(path string) identityScenarioSuiteValidationReport {
	return validateIdentityScenarioMatrixFileWithOptions(path, identityScenarioMatrixSelectionOptions{})
}

func validateIdentityScenarioMatrixFileWithOptions(path string, options identityScenarioMatrixSelectionOptions) identityScenarioSuiteValidationReport {
	options = normalizeIdentityScenarioMatrixSelectionOptions(options)
	report := identityScenarioSuiteValidationReport{
		Kind:          "matrix",
		SuiteFile:     path,
		Valid:         true,
		RequireOwner:  options.Governance.RequireOwner,
		StrictCI:      options.Governance.StrictCI,
		AdoptionCI:    options.Governance.AdoptionCI,
		FailOnSkipped: options.Governance.FailOnSkipped,
		OwnerFilters:  options.Governance.Owners,
		IncludeLabels: options.Governance.IncludeLabels,
		ExcludeLabels: options.Governance.ExcludeLabels,
	}
	if options.Governance.MinSelected > 0 {
		report.MinSelected = options.Governance.MinSelected
	}
	if options.Governance.MaxSkipped != nil {
		maxSkipped := *options.Governance.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	spec, err := loadIdentityScenarioMatrixSpec(path)
	if err != nil {
		report.addCheck("error", "matrix_file", "%v", err)
		report.Valid = false
		return report
	}
	report.Name = strings.TrimSpace(spec.Name)
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		report.addCheck("warning", "name", "matrix name is empty; using %q as the display name", report.Name)
	} else {
		report.addCheck("ok", "name", "matrix name configured")
	}
	report.Description = strings.TrimSpace(spec.Description)
	report.TotalScenarios = len(spec.Cases)
	if strings.TrimSpace(spec.Defaults.Name) != "" {
		report.addCheck("warning", "defaults.name", "matrix defaults.name is ignored; set names on individual cases")
	}
	if strings.TrimSpace(spec.Route.Path) == "" {
		report.addCheck("error", "route.path", "matrix route.path is required")
	}
	if len(spec.Cases) == 0 {
		report.addCheck("error", "cases", "matrix cases are required")
		report.Valid = false
		return report
	}
	report.addCheck("ok", "cases", "matrix declares %d case(s)", len(spec.Cases))
	selection, err := identityScenarioMatrixSelectionFromSpec(spec, path, options)
	if err != nil {
		report.addCheck("error", "case_selectors", "%v", err)
		report.Valid = false
		return report
	}
	report.SelectedCount = selection.SelectedCount
	report.SkippedCount = selection.SkippedCount
	report.MetadataErrorCount = selection.MetadataErrorCount
	report.SkippedGateFailed = selection.SkippedGateFailed
	report.SkippedBudgetFailed = selection.SkippedBudgetFailed
	seenNames := make(map[string]int, len(spec.Cases))
	for i, matrixCase := range spec.Cases {
		effective := identityScenarioMatrixMergeCase(spec.Defaults, matrixCase)
		caseName := identityScenarioMatrixCaseDisplayName(effective, i)
		field := fmt.Sprintf("cases[%d]", i)
		selectionCase := selection.Cases[i]
		if strings.TrimSpace(matrixCase.Name) == "" {
			report.addCheck("warning", field+".name", "case name is empty; using %q as the display name", caseName)
		}
		nameKey := strings.ToLower(caseName)
		if previous, ok := seenNames[nameKey]; ok {
			report.addCheck("warning", field+".name", "case name duplicates cases[%d]: %s", previous, caseName)
		} else {
			seenNames[nameKey] = i
		}
		if !selectionCase.Selected {
			report.Scenarios = append(report.Scenarios, identityScenarioSkippedValidationReport(identityScenarioSuiteScenarioSpec{
				Name:   selectionCase.Name,
				Owner:  selectionCase.Owner,
				Labels: selectionCase.Labels,
			}, identityScenarioMatrixCaseLocation(path, i), selectionCase.Owner, selectionCase.Labels, selectionCase.SkipReason))
			continue
		}
		if options.Governance.RequireOwner && strings.TrimSpace(selectionCase.Owner) == "" {
			report.addCheck("error", field+".owner", "selected matrix case owner is required")
		}
		scenario := identityScenarioScenarioFromMatrixCase(spec, matrixCase, i)
		scenarioReport := validateIdentityScenarioMatrixCase(path, i, scenario)
		scenarioReport.Owner = strings.TrimSpace(effective.Owner)
		scenarioReport.Labels = identityScenarioSuiteNormalizeLabels(effective.Labels)
		scenarioReport.Selected = true
		report.Scenarios = append(report.Scenarios, scenarioReport)
		report.ScenarioCount++
		report.Errors += scenarioReport.Errors
		report.Warnings += scenarioReport.Warnings
	}
	if options.Governance.MinSelected > 0 && report.SelectedCount < options.Governance.MinSelected {
		report.addCheck("error", "min_selected", "selected matrix case count %d is below required minimum %d", report.SelectedCount, options.Governance.MinSelected)
	}
	applyIdentityScenarioSuiteValidationSkippedPolicy(&report, options.Governance)
	report.Valid = report.Errors == 0
	return report
}

func validateIdentityScenarioMatrixCase(matrixFile string, index int, scenario identityScenarioSpec) identityScenarioValidationReport {
	report := identityScenarioValidationReport{
		ScenarioFile: identityScenarioMatrixCaseLocation(matrixFile, index),
		Name:         strings.TrimSpace(scenario.Name),
		Config:       strings.TrimSpace(scenario.Config),
		Provider:     strings.TrimSpace(scenario.Provider),
		Selected:     true,
		Valid:        true,
	}
	validateIdentityScenarioSpec(&report, scenario)
	report.Valid = report.Errors == 0
	return report
}

func listIdentityScenarioMatrixSelection(path string, selectors []string) (identityScenarioMatrixSelectionReport, error) {
	return listIdentityScenarioMatrixSelectionWithOptions(path, identityScenarioMatrixSelectionOptions{CaseSelectors: selectors})
}

func listIdentityScenarioMatrixSelectionWithOptions(path string, options identityScenarioMatrixSelectionOptions) (identityScenarioMatrixSelectionReport, error) {
	spec, err := loadIdentityScenarioMatrixSpec(path)
	if err != nil {
		return identityScenarioMatrixSelectionReport{}, err
	}
	return identityScenarioMatrixSelectionFromSpec(spec, path, options)
}

func identityScenarioMatrixSelectionFromSpec(spec identityScenarioMatrixSpec, path string, options identityScenarioMatrixSelectionOptions) (identityScenarioMatrixSelectionReport, error) {
	options = normalizeIdentityScenarioMatrixSelectionOptions(options)
	selectedIndices, err := selectIdentityScenarioMatrixCases(spec, options.CaseSelectors)
	if err != nil {
		return identityScenarioMatrixSelectionReport{}, err
	}
	report := identityScenarioMatrixSelectionReport{
		Name:                strings.TrimSpace(spec.Name),
		Description:         strings.TrimSpace(spec.Description),
		MatrixFile:          path,
		Config:              strings.TrimSpace(spec.Config),
		Provider:            strings.TrimSpace(spec.Provider),
		ClaimMap:            strings.TrimSpace(spec.ClaimMap),
		AuthorizationPolicy: strings.TrimSpace(spec.AuthorizationPolicy),
		Route:               spec.Route,
		Valid:               true,
		TotalCases:          len(spec.Cases),
		CaseSelectors:       options.CaseSelectors,
		RequireOwner:        options.Governance.RequireOwner,
		StrictCI:            options.Governance.StrictCI,
		AdoptionCI:          options.Governance.AdoptionCI,
		FailOnSkipped:       options.Governance.FailOnSkipped,
		OwnerFilters:        options.Governance.Owners,
		IncludeLabels:       options.Governance.IncludeLabels,
		ExcludeLabels:       options.Governance.ExcludeLabels,
		Cases:               make([]identityScenarioMatrixSelectionCaseReport, 0, len(spec.Cases)),
	}
	if options.Governance.MinSelected > 0 {
		report.MinSelected = options.Governance.MinSelected
	}
	if options.Governance.MaxSkipped != nil {
		maxSkipped := *options.Governance.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	for index, matrixCase := range spec.Cases {
		effective := identityScenarioMatrixMergeCase(spec.Defaults, matrixCase)
		_, selectedByCase := selectedIndices[index]
		entry := identityScenarioMatrixSelectionCaseReport{
			Index:                index,
			Selector:             fmt.Sprintf("cases[%d]", index),
			Name:                 identityScenarioMatrixCaseDisplayName(effective, index),
			Description:          strings.TrimSpace(effective.Description),
			Owner:                strings.TrimSpace(effective.Owner),
			Labels:               identityScenarioSuiteNormalizeLabels(effective.Labels),
			Selected:             selectedByCase,
			Subject:              strings.TrimSpace(effective.Subject),
			UserID:               strings.TrimSpace(effective.UserID),
			Username:             strings.TrimSpace(effective.Username),
			Email:                strings.TrimSpace(effective.Email),
			ClientID:             strings.TrimSpace(effective.ClientID),
			Tenant:               strings.TrimSpace(effective.Tenant),
			Roles:                trimStringSlice(effective.Roles),
			Groups:               trimStringSlice(effective.Groups),
			Scopes:               trimStringSlice(effective.Scopes),
			Audience:             trimStringSlice(effective.Audience),
			RouteAccessOutcome:   strings.TrimSpace(effective.Expect.RouteAccessOutcome),
			AuthorizationAllowed: cloneBoolPtr(effective.Expect.AuthorizationAllowed),
		}
		if !selectedByCase {
			entry.SkipReason = "excluded_by_case_selector"
			report.SkippedCount++
			report.Cases = append(report.Cases, entry)
			continue
		}
		selected, skipReason := shouldValidateIdentityScenarioSuiteScenario(entry.Owner, entry.Labels, options.Governance)
		entry.Selected = selected
		entry.SkipReason = skipReason
		if selected {
			report.SelectedCount++
			if options.Governance.RequireOwner && strings.TrimSpace(entry.Owner) == "" {
				entry.MetadataErrors = append(entry.MetadataErrors, "owner_required")
				report.MetadataErrorCount++
				report.Valid = false
				report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "metadata")
			}
		} else {
			report.SkippedCount++
		}
		report.Cases = append(report.Cases, entry)
	}
	applyIdentityScenarioMatrixSelectionGates(&report, options.Governance)
	return report, nil
}

func normalizeIdentityScenarioMatrixSelectionOptions(options identityScenarioMatrixSelectionOptions) identityScenarioMatrixSelectionOptions {
	options.CaseSelectors = trimStringSlice(options.CaseSelectors)
	options.Governance.Owners = identityScenarioSuiteNormalizeLabels(options.Governance.Owners)
	options.Governance.IncludeLabels = identityScenarioSuiteNormalizeLabels(options.Governance.IncludeLabels)
	options.Governance.ExcludeLabels = identityScenarioSuiteNormalizeLabels(options.Governance.ExcludeLabels)
	if options.Governance.MaxSkipped != nil {
		maxSkipped := *options.Governance.MaxSkipped
		options.Governance.MaxSkipped = &maxSkipped
	}
	return options
}

func applyIdentityScenarioMatrixSelectionGates(report *identityScenarioMatrixSelectionReport, options identityScenarioSuiteValidationGovernanceOptions) {
	if options.MinSelected > 0 && report.SelectedCount < options.MinSelected {
		report.Valid = false
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "min_selected")
	}
	if options.FailOnSkipped && report.SkippedCount > 0 {
		report.Valid = false
		report.SkippedGateFailed = true
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "fail_on_skipped")
	}
	if options.MaxSkipped != nil && report.SkippedCount > *options.MaxSkipped {
		report.Valid = false
		report.SkippedBudgetFailed = true
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "max_skipped")
	}
}

func explainIdentityScenarioMatrixCase(path, selector string) (identityScenarioMatrixCaseExplainReport, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return identityScenarioMatrixCaseExplainReport{}, fmt.Errorf("matrix case selector is required")
	}
	spec, err := loadIdentityScenarioMatrixSpec(path)
	if err != nil {
		return identityScenarioMatrixCaseExplainReport{}, err
	}
	selectedIndices, err := selectIdentityScenarioMatrixCases(spec, []string{selector})
	if err != nil {
		return identityScenarioMatrixCaseExplainReport{}, err
	}
	caseIndex := -1
	for index := range selectedIndices {
		caseIndex = index
		break
	}
	if caseIndex < 0 {
		return identityScenarioMatrixCaseExplainReport{}, fmt.Errorf("matrix case selector %q did not match any case", selector)
	}
	matrixCase := spec.Cases[caseIndex]
	effective := identityScenarioMatrixMergeCase(spec.Defaults, matrixCase)
	scenario := identityScenarioScenarioFromMatrixCase(spec, matrixCase, caseIndex)
	caseSelector := fmt.Sprintf("cases[%d]", caseIndex)
	report := identityScenarioMatrixCaseExplainReport{
		Name:                strings.TrimSpace(spec.Name),
		Description:         strings.TrimSpace(spec.Description),
		MatrixFile:          path,
		Selector:            selector,
		CaseIndex:           caseIndex,
		CaseSelector:        caseSelector,
		CaseName:            identityScenarioMatrixCaseDisplayName(effective, caseIndex),
		CaseLocation:        identityScenarioMatrixCaseLocation(path, caseIndex),
		Config:              strings.TrimSpace(spec.Config),
		Provider:            strings.TrimSpace(spec.Provider),
		ClaimMap:            strings.TrimSpace(spec.ClaimMap),
		AuthorizationPolicy: strings.TrimSpace(spec.AuthorizationPolicy),
		Route:               spec.Route,
		Defaults:            spec.Defaults,
		MatrixCase:          matrixCase,
		EffectiveCase:       effective,
		Scenario:            scenario,
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	quotedMatrix := identityScenarioCIWorkflowShellQuote(path)
	quotedCase := identityScenarioCIWorkflowShellQuote(caseSelector)
	report.NextCommands = []string{
		fmt.Sprintf("iket gateway identity-scenario list-matrix %s --case %s", quotedMatrix, quotedCase),
		fmt.Sprintf("iket gateway identity-scenario matrix %s --case %s --format markdown", quotedMatrix, quotedCase),
	}
	return report, nil
}

func identityScenarioMatrixCaseScenarioForOutput(scenario identityScenarioSpec, outputPath string) (identityScenarioSpec, error) {
	baseDir, err := identityScenarioSuiteSelectedManifestBaseDir(outputPath)
	if err != nil {
		return identityScenarioSpec{}, err
	}
	scenario.Config = identityScenarioSuiteSelectedManifestPath(scenario.Config, baseDir)
	scenario.Labels = identityScenarioSuiteNormalizeLabels(scenario.Labels)
	scenario.SampleClaimsFile = identityScenarioSuiteSelectedManifestPath(scenario.SampleClaimsFile, baseDir)
	scenario.CompareSampleClaimsFile = identityScenarioSuiteSelectedManifestPath(scenario.CompareSampleClaimsFile, baseDir)
	scenario.BearerTokenFile = identityScenarioSuiteSelectedManifestPath(scenario.BearerTokenFile, baseDir)
	scenario.CompareBearerTokenFile = identityScenarioSuiteSelectedManifestPath(scenario.CompareBearerTokenFile, baseDir)
	return scenario, nil
}

func formatIdentityScenarioMatrixCaseScenario(scenario identityScenarioSpec, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "yaml", "yml":
		data, err := yaml.Marshal(scenario)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		return data, nil
	case "json":
		data, err := json.MarshalIndent(scenario, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	default:
		return nil, fmt.Errorf("identity-scenario write-matrix-case supports --format yaml or json")
	}
}

func writeIdentityScenarioMatrixCaseScenario(outputPath, matrixPath string, scenario identityScenarioSpec, format string, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return fmt.Errorf("--output requires a path or -")
	}
	portableScenario, err := identityScenarioMatrixCaseScenarioForOutput(scenario, outputPath)
	if err != nil {
		return err
	}
	data, err := formatIdentityScenarioMatrixCaseScenario(portableScenario, format)
	if err != nil {
		return err
	}
	if outputPath == "-" {
		fmt.Print(string(data))
		return nil
	}
	same, err := identityScenarioSuiteSamePath(matrixPath, outputPath)
	if err != nil {
		return err
	}
	if same {
		return fmt.Errorf("--output must be different from the source matrix file")
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return err
	}
	fmt.Printf("Generated identity scenario from matrix case: %s\n", outputPath)
	return nil
}

func identityScenarioMatrixSuiteDefaultOutput(matrixPath string) string {
	trimmed := strings.TrimSpace(matrixPath)
	base := strings.TrimSuffix(filepath.Base(trimmed), filepath.Ext(trimmed))
	if base == "" || base == "." {
		base = "identity-matrix"
	}
	dir := filepath.Dir(trimmed)
	if dir == "." || dir == "" {
		return base + "-suite.yaml"
	}
	return filepath.Join(dir, base+"-suite.yaml")
}

func identityScenarioMatrixSuiteDefaultScenarioDir(outputPath string) string {
	trimmed := strings.TrimSpace(outputPath)
	base := strings.TrimSuffix(filepath.Base(trimmed), filepath.Ext(trimmed))
	if base == "" || base == "." {
		base = "identity-matrix-suite"
	}
	dir := filepath.Dir(trimmed)
	return filepath.Join(dir, base+"-cases")
}

func identityScenarioMatrixSuiteScenarioExt(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "yaml", "yml":
		return ".yaml", nil
	case "json":
		return ".json", nil
	default:
		return "", fmt.Errorf("identity-scenario write-matrix-suite supports --scenario-format yaml or json")
	}
}

func formatIdentityScenarioMatrixSuiteManifest(manifest identityScenarioSuiteSpec, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "yaml", "yml":
		data, err := yaml.Marshal(manifest)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		return data, nil
	case "json":
		data, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	default:
		return nil, fmt.Errorf("identity-scenario write-matrix-suite supports --format yaml or json")
	}
}

func identityScenarioMatrixCaseFileStem(name string, index int) string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	var builder strings.Builder
	lastDash := false
	for _, r := range trimmed {
		keep := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if keep {
			builder.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash && builder.Len() > 0 {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(builder.String(), "-")
	if slug == "" {
		slug = fmt.Sprintf("case-%d", index+1)
	}
	return fmt.Sprintf("%02d-%s", index+1, slug)
}

func writeIdentityScenarioMatrixSuite(matrixPath string, spec identityScenarioMatrixSpec, options identityScenarioMatrixSuiteWriteOptions, overwrite bool) error {
	outputPath := strings.TrimSpace(options.Output)
	if outputPath == "" {
		outputPath = identityScenarioMatrixSuiteDefaultOutput(matrixPath)
	}
	if outputPath == "-" {
		return fmt.Errorf("write-matrix-suite writes scenario files too; use --output <suite.yaml>")
	}
	scenarioDir := strings.TrimSpace(options.ScenarioDir)
	if scenarioDir == "" {
		scenarioDir = identityScenarioMatrixSuiteDefaultScenarioDir(outputPath)
	}
	scenarioExt, err := identityScenarioMatrixSuiteScenarioExt(options.ScenarioFormat)
	if err != nil {
		return err
	}
	selection, err := identityScenarioMatrixSelectionFromSpec(spec, matrixPath, identityScenarioMatrixSelectionOptions{
		CaseSelectors: options.CaseSelectors,
		Governance:    options.Governance,
	})
	if err != nil {
		return err
	}
	if err := identityScenarioMatrixSelectionWritableError(selection); err != nil {
		return err
	}
	same, err := identityScenarioSuiteSamePath(matrixPath, outputPath)
	if err != nil {
		return err
	}
	if same {
		return fmt.Errorf("--output must be different from the source matrix file")
	}
	suiteBaseDir := filepath.Dir(outputPath)
	manifest := identityScenarioSuiteSpec{
		Name:        strings.TrimSpace(spec.Name),
		Description: strings.TrimSpace(spec.Description),
		Owner:       strings.TrimSpace(spec.Defaults.Owner),
		Labels:      identityScenarioSuiteNormalizeLabels(spec.Defaults.Labels),
		Scenarios:   make([]identityScenarioSuiteScenarioSpec, 0, selection.SelectedCount),
	}
	if manifest.Name == "" {
		manifest.Name = strings.TrimSuffix(filepath.Base(matrixPath), filepath.Ext(matrixPath))
	}
	type scenarioFile struct {
		path string
		data []byte
	}
	files := make([]scenarioFile, 0, selection.SelectedCount)
	seenPaths := map[string]string{}
	for index, matrixCase := range spec.Cases {
		selectionCase := selection.Cases[index]
		if !selectionCase.Selected || len(selectionCase.MetadataErrors) > 0 {
			continue
		}
		scenario := identityScenarioScenarioFromMatrixCase(spec, matrixCase, index)
		fileName := identityScenarioMatrixCaseFileStem(scenario.Name, index) + scenarioExt
		scenarioPath := filepath.Join(scenarioDir, fileName)
		same, err := identityScenarioSuiteSamePath(matrixPath, scenarioPath)
		if err != nil {
			return err
		}
		if same {
			return fmt.Errorf("generated scenario path %s must be different from the source matrix file", scenarioPath)
		}
		if cleanPath, err := filepath.Abs(scenarioPath); err == nil {
			key := filepath.Clean(cleanPath)
			if existing := seenPaths[key]; existing != "" {
				return fmt.Errorf("generated scenario path collision: %s and %s", existing, scenarioPath)
			}
			seenPaths[key] = scenarioPath
		}
		portableScenario, err := identityScenarioMatrixCaseScenarioForOutput(scenario, scenarioPath)
		if err != nil {
			return err
		}
		data, err := formatIdentityScenarioMatrixCaseScenario(portableScenario, options.ScenarioFormat)
		if err != nil {
			return err
		}
		files = append(files, scenarioFile{path: scenarioPath, data: data})
		manifest.Scenarios = append(manifest.Scenarios, identityScenarioSuiteScenarioSpec{
			Path:   identityScenarioSuiteSelectedManifestPath(scenarioPath, suiteBaseDir),
			Name:   strings.TrimSpace(scenario.Name),
			Owner:  strings.TrimSpace(scenario.Owner),
			Labels: identityScenarioSuiteNormalizeLabels(scenario.Labels),
		})
	}
	if len(files) == 0 {
		return fmt.Errorf("write-matrix-suite selected no writable matrix cases")
	}
	suiteData, err := formatIdentityScenarioMatrixSuiteManifest(manifest, options.Format)
	if err != nil {
		return err
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, file := range files {
		if _, err := os.Stat(file.path); err == nil && !overwrite {
			return fmt.Errorf("%s already exists; re-run with --force to overwrite", file.path)
		} else if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.MkdirAll(scenarioDir, 0755); err != nil {
		return err
	}
	for _, file := range files {
		if err := os.WriteFile(file.path, file.data, 0644); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, suiteData, 0644); err != nil {
		return err
	}
	fmt.Printf("Generated identity scenario suite from matrix: %s\n", outputPath)
	fmt.Printf("Generated %d matrix case scenario file(s): %s\n", len(files), scenarioDir)
	return nil
}

func identityScenarioMatrixSelectionWritableError(report identityScenarioMatrixSelectionReport) error {
	if report.MetadataErrorCount > 0 {
		return fmt.Errorf("write-matrix-suite cannot write a suite with %d matrix case metadata error(s)", report.MetadataErrorCount)
	}
	if len(report.GateFailures) > 0 {
		return fmt.Errorf("write-matrix-suite cannot write a suite because gate(s) failed: %s", strings.Join(report.GateFailures, ", "))
	}
	if !report.Valid {
		return fmt.Errorf("write-matrix-suite cannot write an invalid matrix selection")
	}
	if report.SelectedCount == 0 {
		return fmt.Errorf("write-matrix-suite selected no matrix cases")
	}
	return nil
}

func cloneBoolPtr(value *bool) *bool {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func validateIdentityScenarioSuiteFileWithOptions(path string, options identityScenarioSuiteValidationGovernanceOptions) identityScenarioSuiteValidationReport {
	options.Owners = identityScenarioSuiteNormalizeLabels(options.Owners)
	options.IncludeLabels = identityScenarioSuiteNormalizeLabels(options.IncludeLabels)
	options.ExcludeLabels = identityScenarioSuiteNormalizeLabels(options.ExcludeLabels)
	report := identityScenarioSuiteValidationReport{
		SuiteFile:     path,
		Valid:         true,
		RequireOwner:  options.RequireOwner,
		StrictCI:      options.StrictCI,
		AdoptionCI:    options.AdoptionCI,
		FailOnSkipped: options.FailOnSkipped,
		OwnerFilters:  options.Owners,
		IncludeLabels: options.IncludeLabels,
		ExcludeLabels: options.ExcludeLabels,
	}
	if options.MinSelected > 0 {
		report.MinSelected = options.MinSelected
	}
	if options.MaxSkipped != nil {
		maxSkipped := *options.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	spec, err := loadIdentityScenarioSuiteSpec(path)
	if err != nil {
		report.addCheck("error", "suite_file", "%v", err)
		report.Valid = false
		return report
	}
	report.Name = strings.TrimSpace(spec.Name)
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		report.addCheck("warning", "name", "suite name is empty; using %q as the display name", report.Name)
	} else {
		report.addCheck("ok", "name", "suite name configured")
	}
	report.Description = strings.TrimSpace(spec.Description)
	report.Owner = strings.TrimSpace(spec.Owner)
	report.Labels = identityScenarioSuiteNormalizeLabels(spec.Labels)
	report.TotalScenarios = len(spec.Scenarios)
	if len(spec.Scenarios) == 0 {
		report.addCheck("error", "scenarios", "suite scenarios are required")
		report.Valid = false
		return report
	}
	seen := make(map[string]int, len(spec.Scenarios))
	for i, scenario := range spec.Scenarios {
		trimmed := strings.TrimSpace(scenario.Path)
		field := fmt.Sprintf("scenarios[%d]", i)
		owner := strings.TrimSpace(scenario.Owner)
		if owner == "" {
			owner = report.Owner
		}
		labels := identityScenarioSuiteMergeLabels(report.Labels, scenario.Labels)
		if trimmed == "" {
			report.addCheck("error", field, "scenario path is empty")
			continue
		}
		key := strings.ToLower(trimmed)
		if previous, ok := seen[key]; ok {
			report.addCheck("warning", field, "scenario path duplicates scenarios[%d]: %s", previous, trimmed)
		} else {
			seen[key] = i
		}
		selected, skipReason := shouldValidateIdentityScenarioSuiteScenario(owner, labels, options)
		if !selected {
			report.SkippedCount++
			report.Scenarios = append(report.Scenarios, identityScenarioSkippedValidationReport(scenario, trimmed, owner, labels, skipReason))
			continue
		}
		report.SelectedCount++
		if options.RequireOwner && strings.TrimSpace(owner) == "" {
			report.addCheck("error", field+".owner", "selected scenario owner is required")
		}
		scenarioReport := validateIdentityScenarioFile(trimmed)
		scenarioReport.Owner = owner
		scenarioReport.Labels = labels
		scenarioReport.Selected = true
		report.Scenarios = append(report.Scenarios, scenarioReport)
		report.ScenarioCount++
		report.Errors += scenarioReport.Errors
		report.Warnings += scenarioReport.Warnings
	}
	if options.MinSelected > 0 && report.SelectedCount < options.MinSelected {
		report.addCheck("error", "min_selected", "selected scenario count %d is below required minimum %d", report.SelectedCount, options.MinSelected)
	}
	applyIdentityScenarioSuiteValidationSkippedPolicy(&report, options)
	report.Valid = report.Errors == 0
	return report
}

func listIdentityScenarioSuiteSelection(path string, options identityScenarioSuiteValidationGovernanceOptions) (identityScenarioSuiteSelectionReport, error) {
	options.Owners = identityScenarioSuiteNormalizeLabels(options.Owners)
	options.IncludeLabels = identityScenarioSuiteNormalizeLabels(options.IncludeLabels)
	options.ExcludeLabels = identityScenarioSuiteNormalizeLabels(options.ExcludeLabels)
	spec, err := loadIdentityScenarioSuiteSpec(path)
	if err != nil {
		return identityScenarioSuiteSelectionReport{}, err
	}
	report := identityScenarioSuiteSelectionReport{
		Name:           strings.TrimSpace(spec.Name),
		Description:    strings.TrimSpace(spec.Description),
		SuiteFile:      path,
		Owner:          strings.TrimSpace(spec.Owner),
		Labels:         identityScenarioSuiteNormalizeLabels(spec.Labels),
		Valid:          true,
		TotalScenarios: len(spec.Scenarios),
		RequireOwner:   options.RequireOwner,
		StrictCI:       options.StrictCI,
		AdoptionCI:     options.AdoptionCI,
		FailOnSkipped:  options.FailOnSkipped,
		OwnerFilters:   options.Owners,
		IncludeLabels:  options.IncludeLabels,
		ExcludeLabels:  options.ExcludeLabels,
		Scenarios:      make([]identityScenarioSuiteSelectionScenarioReport, 0, len(spec.Scenarios)),
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	if options.MinSelected > 0 {
		report.MinSelected = options.MinSelected
	}
	if options.MaxSkipped != nil {
		maxSkipped := *options.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	for _, scenario := range spec.Scenarios {
		scenarioPath := strings.TrimSpace(scenario.Path)
		owner := strings.TrimSpace(scenario.Owner)
		if owner == "" {
			owner = report.Owner
		}
		labels := identityScenarioSuiteMergeLabels(report.Labels, scenario.Labels)
		entry := identityScenarioSuiteSelectionScenarioReport{
			Name:         identityScenarioSuiteScenarioDisplayName(scenario, scenarioPath),
			ScenarioFile: scenarioPath,
			Owner:        owner,
			Labels:       labels,
		}
		if scenarioPath == "" {
			entry.MetadataErrors = append(entry.MetadataErrors, "path_required")
			report.MetadataErrorCount++
			report.Valid = false
			report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "metadata")
			report.Scenarios = append(report.Scenarios, entry)
			continue
		}
		selected, skipReason := shouldValidateIdentityScenarioSuiteScenario(owner, labels, options)
		entry.Selected = selected
		entry.SkipReason = skipReason
		if selected {
			report.SelectedCount++
			if options.RequireOwner && strings.TrimSpace(owner) == "" {
				entry.MetadataErrors = append(entry.MetadataErrors, "owner_required")
				report.MetadataErrorCount++
				report.Valid = false
				report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "metadata")
			}
		} else {
			report.SkippedCount++
		}
		report.Scenarios = append(report.Scenarios, entry)
	}
	if options.MinSelected > 0 && report.SelectedCount < options.MinSelected {
		report.Valid = false
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "min_selected")
	}
	if options.FailOnSkipped && report.SkippedCount > 0 {
		report.Valid = false
		report.SkippedGateFailed = true
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "fail_on_skipped")
	}
	if options.MaxSkipped != nil && report.SkippedCount > *options.MaxSkipped {
		report.Valid = false
		report.SkippedBudgetFailed = true
		report.GateFailures = appendIdentityScenarioSuiteGateFailure(report.GateFailures, "max_skipped")
	}
	return report, nil
}

func explainIdentityScenarioSuiteSelection(path, selector string, options identityScenarioSuiteValidationGovernanceOptions) (identityScenarioSuiteSelectionExplainReport, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return identityScenarioSuiteSelectionExplainReport{}, fmt.Errorf("scenario selector is required")
	}
	selection, err := listIdentityScenarioSuiteSelection(path, options)
	if err != nil {
		return identityScenarioSuiteSelectionExplainReport{}, err
	}
	matchedIndex := -1
	for index, scenario := range selection.Scenarios {
		if !identityScenarioSuiteSelectionScenarioMatchesSelector(index, scenario, selector) {
			continue
		}
		if matchedIndex >= 0 {
			return identityScenarioSuiteSelectionExplainReport{}, fmt.Errorf("scenario selector %q matched more than one suite entry; use scenarios[index] or a more specific path", selector)
		}
		matchedIndex = index
	}
	if matchedIndex < 0 {
		return identityScenarioSuiteSelectionExplainReport{}, fmt.Errorf("scenario selector %q did not match any suite entry", selector)
	}
	scenario := selection.Scenarios[matchedIndex]
	report := identityScenarioSuiteSelectionExplainReport{
		Name:                selection.Name,
		Description:         selection.Description,
		SuiteFile:           selection.SuiteFile,
		Selector:            selector,
		ScenarioIndex:       matchedIndex,
		ScenarioName:        scenario.Name,
		ScenarioFile:        scenario.ScenarioFile,
		Owner:               scenario.Owner,
		Labels:              scenario.Labels,
		Selected:            scenario.Selected,
		SkipReason:          scenario.SkipReason,
		MetadataErrors:      scenario.MetadataErrors,
		Valid:               selection.Valid,
		TotalScenarios:      selection.TotalScenarios,
		SelectedCount:       selection.SelectedCount,
		SkippedCount:        selection.SkippedCount,
		MinSelected:         selection.MinSelected,
		StrictCI:            selection.StrictCI,
		AdoptionCI:          selection.AdoptionCI,
		FailOnSkipped:       selection.FailOnSkipped,
		MaxSkipped:          selection.MaxSkipped,
		SkippedGateFailed:   selection.SkippedGateFailed,
		SkippedBudgetFailed: selection.SkippedBudgetFailed,
		RequireOwner:        selection.RequireOwner,
		OwnerFilters:        selection.OwnerFilters,
		IncludeLabels:       selection.IncludeLabels,
		ExcludeLabels:       selection.ExcludeLabels,
		GateFailures:        selection.GateFailures,
	}
	report.FilterExplanations = explainIdentityScenarioSuiteSelectionFilters(scenario, options)
	return report, nil
}

func identityScenarioSuiteSelectionScenarioMatchesSelector(index int, scenario identityScenarioSuiteSelectionScenarioReport, selector string) bool {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return false
	}
	if strings.EqualFold(selector, fmt.Sprintf("scenarios[%d]", index)) || strings.EqualFold(selector, fmt.Sprintf("#%d", index)) {
		return true
	}
	if parsed, err := strconv.Atoi(selector); err == nil && parsed == index {
		return true
	}
	selectorClean := filepath.Clean(selector)
	selectorBase := filepath.Base(selectorClean)
	candidates := []string{
		scenario.Name,
		scenario.ScenarioFile,
		filepath.Clean(scenario.ScenarioFile),
		filepath.Base(scenario.ScenarioFile),
		strings.TrimSuffix(filepath.Base(scenario.ScenarioFile), filepath.Ext(scenario.ScenarioFile)),
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if strings.EqualFold(selector, candidate) || strings.EqualFold(selectorClean, candidate) || strings.EqualFold(selectorBase, candidate) {
			return true
		}
	}
	return false
}

func explainIdentityScenarioSuiteSelectionFilters(scenario identityScenarioSuiteSelectionScenarioReport, options identityScenarioSuiteValidationGovernanceOptions) []identityScenarioSuiteSelectionExplainFilterReport {
	options.Owners = identityScenarioSuiteNormalizeLabels(options.Owners)
	options.IncludeLabels = identityScenarioSuiteNormalizeLabels(options.IncludeLabels)
	options.ExcludeLabels = identityScenarioSuiteNormalizeLabels(options.ExcludeLabels)
	includeMatched := len(options.IncludeLabels) == 0 || identityScenarioSuiteDiffPackHasAnyLabel(scenario.Labels, options.IncludeLabels)
	excludeMatched := len(options.ExcludeLabels) == 0 || !identityScenarioSuiteDiffPackHasAnyLabel(scenario.Labels, options.ExcludeLabels)
	ownerMatched := len(options.Owners) == 0 || identityScenarioSuiteDiffPackMatchesOwner(scenario.Owner, options.Owners)
	ownerRequirementMatched := !options.RequireOwner || !scenario.Selected || strings.TrimSpace(scenario.Owner) != ""
	reports := []identityScenarioSuiteSelectionExplainFilterReport{
		{
			Name:       "include_label",
			Configured: len(options.IncludeLabels) > 0,
			Matched:    includeMatched,
			Values:     options.IncludeLabels,
			Detail:     identityScenarioSuiteSelectionIncludeLabelDetail(includeMatched, options.IncludeLabels),
		},
		{
			Name:       "exclude_label",
			Configured: len(options.ExcludeLabels) > 0,
			Matched:    excludeMatched,
			Values:     options.ExcludeLabels,
			Detail:     identityScenarioSuiteSelectionExcludeLabelDetail(excludeMatched, options.ExcludeLabels),
		},
		{
			Name:       "owner",
			Configured: len(options.Owners) > 0,
			Matched:    ownerMatched,
			Values:     options.Owners,
			Detail:     identityScenarioSuiteSelectionOwnerFilterDetail(ownerMatched, options.Owners),
		},
		{
			Name:       "require_owner",
			Configured: options.RequireOwner,
			Matched:    ownerRequirementMatched,
			Detail:     identityScenarioSuiteSelectionRequireOwnerDetail(ownerRequirementMatched, scenario.Selected, options.RequireOwner),
		},
	}
	return reports
}

func identityScenarioSuiteSelectionIncludeLabelDetail(matched bool, labels []string) string {
	if len(labels) == 0 {
		return "no include-label filter is configured"
	}
	if matched {
		return "scenario has at least one included label"
	}
	return "scenario has none of the included labels"
}

func identityScenarioSuiteSelectionExcludeLabelDetail(matched bool, labels []string) string {
	if len(labels) == 0 {
		return "no exclude-label filter is configured"
	}
	if matched {
		return "scenario does not have an excluded label"
	}
	return "scenario has at least one excluded label"
}

func identityScenarioSuiteSelectionOwnerFilterDetail(matched bool, owners []string) string {
	if len(owners) == 0 {
		return "no owner filter is configured"
	}
	if matched {
		return "scenario owner matches the owner filter"
	}
	return "scenario owner does not match the owner filter"
}

func identityScenarioSuiteSelectionRequireOwnerDetail(matched, selected, requireOwner bool) string {
	if !requireOwner {
		return "owner metadata is not required"
	}
	if !selected {
		return "scenario is skipped, so owner metadata is not enforced"
	}
	if matched {
		return "selected scenario has owner metadata"
	}
	return "selected scenario is missing required owner metadata"
}

func explainIdentityScenarioSuiteGateFailures(path string, options identityScenarioSuiteValidationGovernanceOptions) (identityScenarioSuiteGateFailureExplainReport, error) {
	selection, err := listIdentityScenarioSuiteSelection(path, options)
	if err != nil {
		return identityScenarioSuiteGateFailureExplainReport{}, err
	}
	return explainIdentityScenarioSuiteGateFailuresFromSelection(selection), nil
}

func explainIdentityScenarioSuiteGateFailuresFromSelection(selection identityScenarioSuiteSelectionReport) identityScenarioSuiteGateFailureExplainReport {
	report := identityScenarioSuiteGateFailureExplainReport{
		Name:               selection.Name,
		Description:        selection.Description,
		SuiteFile:          selection.SuiteFile,
		Valid:              selection.Valid,
		TotalScenarios:     selection.TotalScenarios,
		SelectedCount:      selection.SelectedCount,
		SkippedCount:       selection.SkippedCount,
		MetadataErrorCount: selection.MetadataErrorCount,
		MinSelected:        selection.MinSelected,
		StrictCI:           selection.StrictCI,
		AdoptionCI:         selection.AdoptionCI,
		FailOnSkipped:      selection.FailOnSkipped,
		MaxSkipped:         selection.MaxSkipped,
		RequireOwner:       selection.RequireOwner,
		OwnerFilters:       selection.OwnerFilters,
		IncludeLabels:      selection.IncludeLabels,
		ExcludeLabels:      selection.ExcludeLabels,
		GateFailures:       selection.GateFailures,
	}
	for _, gate := range selection.GateFailures {
		report.Failures = append(report.Failures, explainIdentityScenarioSuiteGateFailure(selection, gate))
	}
	return report
}

func explainIdentityScenarioSuiteGateFailure(selection identityScenarioSuiteSelectionReport, gate string) identityScenarioSuiteGateFailureExplainItem {
	switch strings.TrimSpace(gate) {
	case "metadata":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "metadata",
			Summary:           "Selected suite scenarios have missing required metadata.",
			Detail:            fmt.Sprintf("%d selected scenario metadata error(s) were found.", selection.MetadataErrorCount),
			Remediation:       "Add owner metadata to selected scenarios, add a suite-level owner, or adjust filters so only owned scenarios are selected.",
			AffectedScenarios: identityScenarioSuiteGateFailureMetadataScenarios(selection),
		}
	case "min_selected":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:        "min_selected",
			Summary:     "The filters selected too few scenarios.",
			Detail:      fmt.Sprintf("Selected %d scenario(s), below the required minimum of %d.", selection.SelectedCount, selection.MinSelected),
			Remediation: "Relax --owner, --include-label, or --exclude-label filters, add matching labels/owners to scenarios, or lower --min-selected when the smaller slice is intentional.",
		}
	case "fail_on_skipped":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "fail_on_skipped",
			Summary:           "At least one scenario was skipped while --fail-on-skipped is enabled.",
			Detail:            fmt.Sprintf("%d scenario(s) were skipped by filters.", selection.SkippedCount),
			Remediation:       "Remove --fail-on-skipped, relax filters, or move intentionally skipped scenarios into a separate suite.",
			AffectedScenarios: identityScenarioSuiteGateFailureSkippedScenarios(selection),
		}
	case "max_skipped":
		maxSkipped := 0
		if selection.MaxSkipped != nil {
			maxSkipped = *selection.MaxSkipped
		}
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "max_skipped",
			Summary:           "Skipped scenarios exceeded the configured budget.",
			Detail:            fmt.Sprintf("Skipped %d scenario(s), above --max-skipped %d.", selection.SkippedCount, maxSkipped),
			Remediation:       "Relax filters, increase --max-skipped during adoption, or split unrelated scenarios into another suite so the budget reflects intent.",
			AffectedScenarios: identityScenarioSuiteGateFailureSkippedScenarios(selection),
		}
	default:
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:        strings.TrimSpace(gate),
			Summary:     "A suite selection gate failed.",
			Remediation: "Inspect the suite selection report for this gate and adjust filters, ownership metadata, or budgets.",
		}
	}
}

func planIdentityScenarioSuite(path string, options identityScenarioSuiteValidationGovernanceOptions, planOptions identityScenarioSuitePlanOptions) (identityScenarioSuiteRunPlanReport, error) {
	selection, err := listIdentityScenarioSuiteSelection(path, options)
	if err != nil {
		return identityScenarioSuiteRunPlanReport{}, err
	}
	planOptions = normalizeIdentityScenarioSuitePlanOptions(planOptions)
	gateExplanation := explainIdentityScenarioSuiteGateFailuresFromSelection(selection)
	status := "ready"
	if !selection.Valid {
		status = "blocked"
	}
	report := identityScenarioSuiteRunPlanReport{
		Name:                selection.Name,
		Description:         selection.Description,
		SuiteFile:           selection.SuiteFile,
		PlanStatus:          status,
		DryRun:              true,
		SelectedSuiteOutput: planOptions.SelectedSuiteOutput,
		BaselinePath:        planOptions.BaselinePath,
		ArtifactPrefix:      planOptions.ArtifactPrefix,
		WithLiveSuite:       planOptions.WithLiveSuite,
		Valid:               selection.Valid,
		TotalScenarios:      selection.TotalScenarios,
		SelectedCount:       selection.SelectedCount,
		SkippedCount:        selection.SkippedCount,
		MetadataErrorCount:  selection.MetadataErrorCount,
		MinSelected:         selection.MinSelected,
		StrictCI:            selection.StrictCI,
		AdoptionCI:          selection.AdoptionCI,
		FailOnSkipped:       selection.FailOnSkipped,
		MaxSkipped:          selection.MaxSkipped,
		RequireOwner:        selection.RequireOwner,
		OwnerFilters:        selection.OwnerFilters,
		IncludeLabels:       selection.IncludeLabels,
		ExcludeLabels:       selection.ExcludeLabels,
		GateFailures:        selection.GateFailures,
		Selection:           selection,
		GateExplanation:     gateExplanation,
	}
	report.Notes = identityScenarioSuitePlanNotes(selection)
	report.NextCommands = identityScenarioSuitePlanCommands(selection.SuiteFile, options, planOptions, selection.Valid)
	report.BaselineRefreshCommands = identityScenarioSuitePlanBaselineRefreshCommands(selection.SuiteFile, options, planOptions, selection.Valid)
	return report, nil
}

func normalizeIdentityScenarioSuitePlanOptions(options identityScenarioSuitePlanOptions) identityScenarioSuitePlanOptions {
	options.SelectedSuiteOutput = strings.TrimSpace(options.SelectedSuiteOutput)
	if options.SelectedSuiteOutput == "" {
		options.SelectedSuiteOutput = "iket-identity-suite.selected.yaml"
	}
	options.BaselinePath = strings.TrimSpace(options.BaselinePath)
	if options.BaselinePath != "" {
		options.WithLiveSuite = true
	}
	options.ArtifactPrefix = strings.TrimSpace(options.ArtifactPrefix)
	if options.ArtifactPrefix == "" {
		options.ArtifactPrefix = "iket-identity-suite"
	}
	return options
}

func identityScenarioSuitePlanNotes(selection identityScenarioSuiteSelectionReport) []string {
	notes := []string{
		"Dry run only: scenario files are not validated and live identity providers are not called.",
	}
	if selection.Valid {
		notes = append(notes, "Selection gates are clean; write and validate the selected suite before running provider-backed checks.")
	} else {
		notes = append(notes, "Selection gates are blocked; review gate explanations before writing or running the selected suite.")
	}
	if selection.SkippedCount > 0 {
		notes = append(notes, "Skipped scenarios stay visible so filter drift can be reviewed instead of disappearing silently.")
	}
	return notes
}

func identityScenarioSuitePlanCommands(suitePath string, options identityScenarioSuiteValidationGovernanceOptions, planOptions identityScenarioSuitePlanOptions, valid bool) []string {
	planOptions = normalizeIdentityScenarioSuitePlanOptions(planOptions)
	flags := identityScenarioSuiteGovernanceCommandFlags(options)
	suiteArg := identityScenarioCIWorkflowShellQuote(suitePath)
	selectedSuiteArg := identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteOutput)
	liveSuffix := ""
	if planOptions.BaselinePath != "" {
		liveSuffix = "--baseline " + identityScenarioCIWorkflowShellQuote(planOptions.BaselinePath)
	}
	commands := []string{
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario list-suite "+suiteArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selection.md")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario explain-gate-failures "+suiteArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-gate-failures.md")),
	}
	if !valid {
		return append(commands, "# Fix gate failures, or intentionally relax filters and budgets, before writing the selected suite.")
	}
	commands = append(commands,
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario write-selected-suite "+suiteArg, flags, "--output "+selectedSuiteArg),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-suite "+selectedSuiteArg, flags, "--format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-validation.junit.xml")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-suite "+selectedSuiteArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-validation.md")),
	)
	if planOptions.WithLiveSuite {
		commands = append(commands,
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario suite "+selectedSuiteArg, flags, strings.TrimSpace(liveSuffix+" --format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-live.junit.xml"))),
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario suite "+selectedSuiteArg, flags, strings.TrimSpace(liveSuffix+" --format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-live.md"))),
		)
	}
	return commands
}

func identityScenarioSuitePlanBaselineRefreshCommands(suitePath string, options identityScenarioSuiteValidationGovernanceOptions, planOptions identityScenarioSuitePlanOptions, valid bool) []string {
	if !valid {
		return nil
	}
	planOptions = normalizeIdentityScenarioSuitePlanOptions(planOptions)
	if planOptions.BaselinePath == "" {
		return nil
	}
	flags := identityScenarioSuiteGovernanceCommandFlags(options)
	suiteArg := identityScenarioCIWorkflowShellQuote(suitePath)
	selectedSuiteArg := identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteOutput)
	return []string{
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario write-selected-suite "+suiteArg, flags, "--output "+selectedSuiteArg),
		identityScenarioSuiteCommandWithFlags(
			"iket gateway identity-scenario suite "+selectedSuiteArg,
			flags,
			"--write-baseline --baseline "+identityScenarioCIWorkflowShellQuote(planOptions.BaselinePath),
		),
	}
}

func identityScenarioSuiteCommandWithFlags(base string, flags []string, suffix string) string {
	parts := []string{strings.TrimSpace(base)}
	parts = append(parts, flags...)
	if strings.TrimSpace(suffix) != "" {
		parts = append(parts, strings.TrimSpace(suffix))
	}
	return strings.Join(parts, " ")
}

func identityScenarioSuiteGovernanceCommandFlags(options identityScenarioSuiteValidationGovernanceOptions) []string {
	flags := make([]string, 0)
	if options.StrictCI {
		flags = append(flags, "--strict-ci")
	}
	if options.AdoptionCI {
		flags = append(flags, "--adoption-ci")
	}
	for _, owner := range identityScenarioSuiteNormalizeLabels(options.Owners) {
		flags = append(flags, "--owner "+identityScenarioCIWorkflowShellQuote(owner))
	}
	for _, label := range identityScenarioSuiteNormalizeLabels(options.IncludeLabels) {
		flags = append(flags, "--include-label "+identityScenarioCIWorkflowShellQuote(label))
	}
	for _, label := range identityScenarioSuiteNormalizeLabels(options.ExcludeLabels) {
		flags = append(flags, "--exclude-label "+identityScenarioCIWorkflowShellQuote(label))
	}
	if options.RequireOwner {
		flags = append(flags, "--require-owner")
	}
	if options.MinSelected > 0 {
		flags = append(flags, fmt.Sprintf("--min-selected %d", options.MinSelected))
	}
	if options.FailOnSkipped {
		flags = append(flags, "--fail-on-skipped")
	}
	if options.MaxSkipped != nil {
		flags = append(flags, fmt.Sprintf("--max-skipped %d", *options.MaxSkipped))
	}
	return flags
}

func explainIdentityScenarioMatrixGateFailures(path string, options identityScenarioMatrixSelectionOptions) (identityScenarioMatrixGateFailureExplainReport, error) {
	selection, err := listIdentityScenarioMatrixSelectionWithOptions(path, options)
	if err != nil {
		return identityScenarioMatrixGateFailureExplainReport{}, err
	}
	return explainIdentityScenarioMatrixGateFailuresFromSelection(selection), nil
}

func explainIdentityScenarioMatrixGateFailuresFromSelection(selection identityScenarioMatrixSelectionReport) identityScenarioMatrixGateFailureExplainReport {
	report := identityScenarioMatrixGateFailureExplainReport{
		Name:               selection.Name,
		Description:        selection.Description,
		MatrixFile:         selection.MatrixFile,
		Valid:              selection.Valid,
		TotalCases:         selection.TotalCases,
		SelectedCount:      selection.SelectedCount,
		SkippedCount:       selection.SkippedCount,
		MetadataErrorCount: selection.MetadataErrorCount,
		MinSelected:        selection.MinSelected,
		StrictCI:           selection.StrictCI,
		AdoptionCI:         selection.AdoptionCI,
		FailOnSkipped:      selection.FailOnSkipped,
		MaxSkipped:         selection.MaxSkipped,
		RequireOwner:       selection.RequireOwner,
		OwnerFilters:       selection.OwnerFilters,
		IncludeLabels:      selection.IncludeLabels,
		ExcludeLabels:      selection.ExcludeLabels,
		GateFailures:       selection.GateFailures,
	}
	for _, gate := range selection.GateFailures {
		report.Failures = append(report.Failures, explainIdentityScenarioMatrixGateFailure(selection, gate))
	}
	return report
}

func explainIdentityScenarioMatrixGateFailure(selection identityScenarioMatrixSelectionReport, gate string) identityScenarioSuiteGateFailureExplainItem {
	switch strings.TrimSpace(gate) {
	case "metadata":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "metadata",
			Summary:           "Selected matrix cases have missing required metadata.",
			Detail:            fmt.Sprintf("%d selected matrix case metadata error(s) were found.", selection.MetadataErrorCount),
			Remediation:       "Add owner metadata to selected matrix cases, add defaults.owner, or adjust filters so only owned cases are selected.",
			AffectedScenarios: identityScenarioMatrixGateFailureMetadataCases(selection),
		}
	case "min_selected":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:        "min_selected",
			Summary:     "The filters selected too few matrix cases.",
			Detail:      fmt.Sprintf("Selected %d matrix case(s), below the required minimum of %d.", selection.SelectedCount, selection.MinSelected),
			Remediation: "Relax --case, --owner, --include-label, or --exclude-label filters, add matching labels/owners to cases, or lower --min-selected when the smaller slice is intentional.",
		}
	case "fail_on_skipped":
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "fail_on_skipped",
			Summary:           "At least one matrix case was skipped while --fail-on-skipped is enabled.",
			Detail:            fmt.Sprintf("%d matrix case(s) were skipped by filters.", selection.SkippedCount),
			Remediation:       "Remove --fail-on-skipped, relax filters, or move intentionally skipped matrix cases into another matrix or suite.",
			AffectedScenarios: identityScenarioMatrixGateFailureSkippedCases(selection),
		}
	case "max_skipped":
		maxSkipped := 0
		if selection.MaxSkipped != nil {
			maxSkipped = *selection.MaxSkipped
		}
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:              "max_skipped",
			Summary:           "Skipped matrix cases exceeded the configured budget.",
			Detail:            fmt.Sprintf("Skipped %d matrix case(s), above --max-skipped %d.", selection.SkippedCount, maxSkipped),
			Remediation:       "Relax filters, increase --max-skipped during adoption, or split unrelated matrix rows so the budget reflects intent.",
			AffectedScenarios: identityScenarioMatrixGateFailureSkippedCases(selection),
		}
	default:
		return identityScenarioSuiteGateFailureExplainItem{
			Gate:        strings.TrimSpace(gate),
			Summary:     "A matrix selection gate failed.",
			Remediation: "Inspect the matrix selection report for this gate and adjust filters, ownership metadata, or budgets.",
		}
	}
}

func planIdentityScenarioMatrix(path string, options identityScenarioMatrixSelectionOptions, planOptions identityScenarioMatrixPlanOptions) (identityScenarioMatrixRunPlanReport, error) {
	selection, err := listIdentityScenarioMatrixSelectionWithOptions(path, options)
	if err != nil {
		return identityScenarioMatrixRunPlanReport{}, err
	}
	planOptions = normalizeIdentityScenarioMatrixPlanOptions(path, planOptions)
	gateExplanation := explainIdentityScenarioMatrixGateFailuresFromSelection(selection)
	status := "ready"
	if !selection.Valid {
		status = "blocked"
	}
	report := identityScenarioMatrixRunPlanReport{
		Name:                      selection.Name,
		Description:               selection.Description,
		MatrixFile:                selection.MatrixFile,
		PlanStatus:                status,
		DryRun:                    true,
		SelectedSuiteOutput:       planOptions.SelectedSuiteOutput,
		BaselinePath:              planOptions.BaselinePath,
		SelectedSuiteBaselinePath: planOptions.SelectedSuiteBaselinePath,
		ScenarioDir:               planOptions.ScenarioDir,
		ArtifactPrefix:            planOptions.ArtifactPrefix,
		WithLiveMatrix:            planOptions.WithLiveMatrix,
		WithLiveSelectedSuite:     planOptions.WithLiveSelectedSuite,
		Valid:                     selection.Valid,
		TotalCases:                selection.TotalCases,
		SelectedCount:             selection.SelectedCount,
		SkippedCount:              selection.SkippedCount,
		MetadataErrorCount:        selection.MetadataErrorCount,
		MinSelected:               selection.MinSelected,
		StrictCI:                  selection.StrictCI,
		AdoptionCI:                selection.AdoptionCI,
		FailOnSkipped:             selection.FailOnSkipped,
		MaxSkipped:                selection.MaxSkipped,
		RequireOwner:              selection.RequireOwner,
		OwnerFilters:              selection.OwnerFilters,
		IncludeLabels:             selection.IncludeLabels,
		ExcludeLabels:             selection.ExcludeLabels,
		GateFailures:              selection.GateFailures,
		Selection:                 selection,
		GateExplanation:           gateExplanation,
	}
	report.Notes = identityScenarioMatrixPlanNotes(selection)
	report.NextCommands = identityScenarioMatrixPlanCommands(selection.MatrixFile, options, planOptions, selection.Valid)
	report.BaselineRefreshCommands = identityScenarioMatrixPlanBaselineRefreshCommands(selection.MatrixFile, options, planOptions, selection.Valid)
	return report, nil
}

func normalizeIdentityScenarioMatrixPlanOptions(matrixPath string, options identityScenarioMatrixPlanOptions) identityScenarioMatrixPlanOptions {
	options.SelectedSuiteOutput = strings.TrimSpace(options.SelectedSuiteOutput)
	if options.SelectedSuiteOutput == "" {
		options.SelectedSuiteOutput = identityScenarioMatrixSuiteDefaultOutput(matrixPath)
	}
	options.BaselinePath = strings.TrimSpace(options.BaselinePath)
	if options.BaselinePath != "" {
		options.WithLiveMatrix = true
	}
	options.SelectedSuiteBaselinePath = strings.TrimSpace(options.SelectedSuiteBaselinePath)
	if options.SelectedSuiteBaselinePath != "" {
		options.WithLiveSelectedSuite = true
	}
	options.ScenarioDir = strings.TrimSpace(options.ScenarioDir)
	if options.ScenarioDir == "" {
		options.ScenarioDir = identityScenarioMatrixSuiteDefaultScenarioDir(options.SelectedSuiteOutput)
	}
	options.ArtifactPrefix = strings.TrimSpace(options.ArtifactPrefix)
	if options.ArtifactPrefix == "" {
		options.ArtifactPrefix = "iket-identity-matrix"
	}
	return options
}

func identityScenarioMatrixPlanNotes(selection identityScenarioMatrixSelectionReport) []string {
	notes := []string{
		"Dry run only: matrix cases are not validated and live identity providers are not called.",
	}
	if selection.Valid {
		notes = append(notes, "Selection gates are clean; validate the matrix, export a selected suite, and validate that suite before provider-backed checks.")
	} else {
		notes = append(notes, "Selection gates are blocked; review gate explanations before exporting or running the matrix.")
	}
	if selection.SkippedCount > 0 {
		notes = append(notes, "Skipped matrix cases stay visible so filter drift can be reviewed instead of disappearing silently.")
	}
	return notes
}

func identityScenarioMatrixPlanCommands(matrixPath string, options identityScenarioMatrixSelectionOptions, planOptions identityScenarioMatrixPlanOptions, valid bool) []string {
	planOptions = normalizeIdentityScenarioMatrixPlanOptions(matrixPath, planOptions)
	flags := identityScenarioMatrixSelectionCommandFlags(options)
	suiteFlags := identityScenarioSuiteGovernanceCommandFlags(options.Governance)
	matrixArg := identityScenarioCIWorkflowShellQuote(matrixPath)
	selectedSuiteArg := identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteOutput)
	scenarioDirArg := identityScenarioCIWorkflowShellQuote(planOptions.ScenarioDir)
	matrixLiveSuffix := ""
	if planOptions.BaselinePath != "" {
		matrixLiveSuffix = "--baseline " + identityScenarioCIWorkflowShellQuote(planOptions.BaselinePath)
	}
	selectedSuiteLiveSuffix := ""
	if planOptions.SelectedSuiteBaselinePath != "" {
		selectedSuiteLiveSuffix = "--baseline " + identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteBaselinePath)
	}
	commands := []string{
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario list-matrix "+matrixArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selection.md")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario explain-matrix-gate-failures "+matrixArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-gate-failures.md")),
	}
	if !valid {
		return append(commands, "# Fix gate failures, or intentionally relax filters and budgets, before exporting or running the matrix.")
	}
	commands = append(commands,
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-matrix "+matrixArg, flags, "--format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-validation.junit.xml")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-matrix "+matrixArg, flags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-validation.md")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario write-matrix-suite "+matrixArg, flags, "--output "+selectedSuiteArg+" --scenario-dir "+scenarioDirArg),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-suite "+selectedSuiteArg, suiteFlags, "--format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selected-suite-validation.junit.xml")),
		identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario validate-suite "+selectedSuiteArg, suiteFlags, "--format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selected-suite-validation.md")),
	)
	if planOptions.WithLiveMatrix {
		commands = append(commands,
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario matrix "+matrixArg, flags, strings.TrimSpace(matrixLiveSuffix+" --format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-live.junit.xml"))),
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario matrix "+matrixArg, flags, strings.TrimSpace(matrixLiveSuffix+" --format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-live.md"))),
		)
	}
	if planOptions.WithLiveSelectedSuite {
		commands = append(commands,
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario suite "+selectedSuiteArg, suiteFlags, strings.TrimSpace(selectedSuiteLiveSuffix+" --format junit --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selected-suite-live.junit.xml"))),
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario suite "+selectedSuiteArg, suiteFlags, strings.TrimSpace(selectedSuiteLiveSuffix+" --format markdown --output "+identityScenarioCIWorkflowShellQuote(planOptions.ArtifactPrefix+"-selected-suite-live.md"))),
		)
	}
	return commands
}

func identityScenarioMatrixPlanBaselineRefreshCommands(matrixPath string, options identityScenarioMatrixSelectionOptions, planOptions identityScenarioMatrixPlanOptions, valid bool) []string {
	if !valid {
		return nil
	}
	planOptions = normalizeIdentityScenarioMatrixPlanOptions(matrixPath, planOptions)
	if planOptions.BaselinePath == "" && planOptions.SelectedSuiteBaselinePath == "" {
		return nil
	}
	flags := identityScenarioMatrixSelectionCommandFlags(options)
	suiteFlags := identityScenarioSuiteGovernanceCommandFlags(options.Governance)
	matrixArg := identityScenarioCIWorkflowShellQuote(matrixPath)
	selectedSuiteArg := identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteOutput)
	scenarioDirArg := identityScenarioCIWorkflowShellQuote(planOptions.ScenarioDir)
	commands := make([]string, 0, 3)
	if planOptions.BaselinePath != "" {
		commands = append(commands, identityScenarioSuiteCommandWithFlags(
			"iket gateway identity-scenario matrix "+matrixArg,
			flags,
			"--write-baseline --baseline "+identityScenarioCIWorkflowShellQuote(planOptions.BaselinePath),
		))
	}
	if planOptions.SelectedSuiteBaselinePath != "" {
		commands = append(commands,
			identityScenarioSuiteCommandWithFlags("iket gateway identity-scenario write-matrix-suite "+matrixArg, flags, "--output "+selectedSuiteArg+" --scenario-dir "+scenarioDirArg),
			identityScenarioSuiteCommandWithFlags(
				"iket gateway identity-scenario suite "+selectedSuiteArg,
				suiteFlags,
				"--write-baseline --baseline "+identityScenarioCIWorkflowShellQuote(planOptions.SelectedSuiteBaselinePath),
			),
		)
	}
	return commands
}

func identityScenarioMatrixSelectionCommandFlags(options identityScenarioMatrixSelectionOptions) []string {
	options = normalizeIdentityScenarioMatrixSelectionOptions(options)
	flags := make([]string, 0, len(options.CaseSelectors)+len(options.Governance.Owners)+len(options.Governance.IncludeLabels)+len(options.Governance.ExcludeLabels)+6)
	for _, selector := range options.CaseSelectors {
		flags = append(flags, "--case "+identityScenarioCIWorkflowShellQuote(selector))
	}
	flags = append(flags, identityScenarioSuiteGovernanceCommandFlags(options.Governance)...)
	return flags
}

func identityScenarioMatrixGateFailureMetadataCases(selection identityScenarioMatrixSelectionReport) []identityScenarioSuiteGateFailureScenarioReport {
	cases := make([]identityScenarioSuiteGateFailureScenarioReport, 0)
	for _, matrixCase := range selection.Cases {
		if len(matrixCase.MetadataErrors) == 0 {
			continue
		}
		cases = append(cases, identityScenarioMatrixGateFailureCaseFromSelection(selection.MatrixFile, matrixCase))
	}
	return cases
}

func identityScenarioMatrixGateFailureSkippedCases(selection identityScenarioMatrixSelectionReport) []identityScenarioSuiteGateFailureScenarioReport {
	cases := make([]identityScenarioSuiteGateFailureScenarioReport, 0, selection.SkippedCount)
	for _, matrixCase := range selection.Cases {
		if matrixCase.Selected {
			continue
		}
		cases = append(cases, identityScenarioMatrixGateFailureCaseFromSelection(selection.MatrixFile, matrixCase))
	}
	return cases
}

func identityScenarioMatrixGateFailureCaseFromSelection(matrixFile string, matrixCase identityScenarioMatrixSelectionCaseReport) identityScenarioSuiteGateFailureScenarioReport {
	return identityScenarioSuiteGateFailureScenarioReport{
		Name:           matrixCase.Name,
		ScenarioFile:   identityScenarioMatrixCaseLocation(matrixFile, matrixCase.Index),
		Owner:          matrixCase.Owner,
		Labels:         matrixCase.Labels,
		Selected:       matrixCase.Selected,
		SkipReason:     matrixCase.SkipReason,
		MetadataErrors: matrixCase.MetadataErrors,
	}
}

func identityScenarioSuiteGateFailureMetadataScenarios(selection identityScenarioSuiteSelectionReport) []identityScenarioSuiteGateFailureScenarioReport {
	scenarios := make([]identityScenarioSuiteGateFailureScenarioReport, 0)
	for _, scenario := range selection.Scenarios {
		if len(scenario.MetadataErrors) == 0 {
			continue
		}
		scenarios = append(scenarios, identityScenarioSuiteGateFailureScenarioFromSelection(scenario))
	}
	return scenarios
}

func identityScenarioSuiteGateFailureSkippedScenarios(selection identityScenarioSuiteSelectionReport) []identityScenarioSuiteGateFailureScenarioReport {
	scenarios := make([]identityScenarioSuiteGateFailureScenarioReport, 0, selection.SkippedCount)
	for _, scenario := range selection.Scenarios {
		if scenario.Selected {
			continue
		}
		scenarios = append(scenarios, identityScenarioSuiteGateFailureScenarioFromSelection(scenario))
	}
	return scenarios
}

func identityScenarioSuiteGateFailureScenarioFromSelection(scenario identityScenarioSuiteSelectionScenarioReport) identityScenarioSuiteGateFailureScenarioReport {
	return identityScenarioSuiteGateFailureScenarioReport{
		Name:           scenario.Name,
		ScenarioFile:   scenario.ScenarioFile,
		Owner:          scenario.Owner,
		Labels:         scenario.Labels,
		Selected:       scenario.Selected,
		SkipReason:     scenario.SkipReason,
		MetadataErrors: scenario.MetadataErrors,
	}
}

func identityScenarioSuiteSelectedManifestWritableError(report identityScenarioSuiteSelectionReport) error {
	if report.MetadataErrorCount > 0 {
		return fmt.Errorf("write-selected-suite cannot write a suite with %d metadata error(s)", report.MetadataErrorCount)
	}
	if len(report.GateFailures) > 0 {
		return fmt.Errorf("write-selected-suite cannot write a suite because gate(s) failed: %s", strings.Join(report.GateFailures, ", "))
	}
	if !report.Valid {
		return fmt.Errorf("write-selected-suite cannot write an invalid suite selection")
	}
	if report.SelectedCount == 0 {
		return fmt.Errorf("write-selected-suite selected no scenarios")
	}
	return nil
}

func identityScenarioSuiteSelectedManifestFromSelection(report identityScenarioSuiteSelectionReport, outputPath string) (identityScenarioSuiteSpec, error) {
	if err := identityScenarioSuiteSelectedManifestWritableError(report); err != nil {
		return identityScenarioSuiteSpec{}, err
	}
	baseDir, err := identityScenarioSuiteSelectedManifestBaseDir(outputPath)
	if err != nil {
		return identityScenarioSuiteSpec{}, err
	}
	manifest := identityScenarioSuiteSpec{
		Name:        strings.TrimSpace(report.Name),
		Description: strings.TrimSpace(report.Description),
		Owner:       strings.TrimSpace(report.Owner),
		Labels:      identityScenarioSuiteNormalizeLabels(report.Labels),
		Scenarios:   make([]identityScenarioSuiteScenarioSpec, 0, report.SelectedCount),
	}
	for _, scenario := range report.Scenarios {
		if !scenario.Selected {
			continue
		}
		if len(scenario.MetadataErrors) > 0 {
			continue
		}
		manifest.Scenarios = append(manifest.Scenarios, identityScenarioSuiteScenarioSpec{
			Path:   identityScenarioSuiteSelectedManifestPath(scenario.ScenarioFile, baseDir),
			Name:   strings.TrimSpace(scenario.Name),
			Owner:  strings.TrimSpace(scenario.Owner),
			Labels: identityScenarioSuiteNormalizeLabels(scenario.Labels),
		})
	}
	if len(manifest.Scenarios) == 0 {
		return identityScenarioSuiteSpec{}, fmt.Errorf("write-selected-suite selected no writable scenarios")
	}
	return manifest, nil
}

func identityScenarioSuiteSelectedManifestBaseDir(outputPath string) (string, error) {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return "", fmt.Errorf("--output requires a path or -")
	}
	if outputPath == "-" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return cwd, nil
	}
	return filepath.Dir(outputPath), nil
}

func identityScenarioSuiteSelectedManifestPath(path, baseDir string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return path
	}
	if baseDir == "" {
		return filepath.ToSlash(path)
	}
	if rel, err := filepath.Rel(baseDir, path); err == nil && strings.TrimSpace(rel) != "" {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

func writeIdentityScenarioSuiteSelectedManifest(outputPath, sourcePath string, manifest identityScenarioSuiteSpec, overwrite bool) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return fmt.Errorf("--output requires a path or -")
	}
	data, err := yaml.Marshal(manifest)
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if outputPath == "-" {
		fmt.Print(string(data))
		return nil
	}
	same, err := identityScenarioSuiteSamePath(sourcePath, outputPath)
	if err != nil {
		return err
	}
	if same {
		return fmt.Errorf("--output must be different from the source suite file")
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return fmt.Errorf("%s already exists; re-run with --force to overwrite", outputPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write selected identity scenario suite: %w", err)
	}
	fmt.Printf("Wrote selected identity scenario suite: %s\n", outputPath)
	return nil
}

func identityScenarioSuiteSamePath(left, right string) (bool, error) {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if left == "" || right == "" || right == "-" {
		return false, nil
	}
	leftAbs, err := filepath.Abs(left)
	if err != nil {
		return false, err
	}
	rightAbs, err := filepath.Abs(right)
	if err != nil {
		return false, err
	}
	return filepath.Clean(leftAbs) == filepath.Clean(rightAbs), nil
}

func appendIdentityScenarioSuiteGateFailure(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			return values
		}
	}
	return append(values, value)
}

func applyIdentityScenarioSuiteValidationSkippedPolicy(report *identityScenarioSuiteValidationReport, options identityScenarioSuiteValidationGovernanceOptions) {
	if options.FailOnSkipped && report.SkippedCount > 0 {
		report.SkippedGateFailed = true
		report.addCheck("error", "fail_on_skipped", "skipped scenario count %d is above --fail-on-skipped zero budget", report.SkippedCount)
	}
	if options.MaxSkipped != nil && report.SkippedCount > *options.MaxSkipped {
		report.SkippedBudgetFailed = true
		report.addCheck("error", "max_skipped", "skipped scenario count %d exceeds --max-skipped %d", report.SkippedCount, *options.MaxSkipped)
	}
}

func shouldValidateIdentityScenarioSuiteScenario(owner string, labels []string, options identityScenarioSuiteValidationGovernanceOptions) (bool, string) {
	if len(options.IncludeLabels) > 0 && !identityScenarioSuiteDiffPackHasAnyLabel(labels, options.IncludeLabels) {
		return false, "excluded_by_include_label_filter"
	}
	if len(options.ExcludeLabels) > 0 && identityScenarioSuiteDiffPackHasAnyLabel(labels, options.ExcludeLabels) {
		return false, "excluded_by_exclude_label_filter"
	}
	if len(options.Owners) > 0 && !identityScenarioSuiteDiffPackMatchesOwner(owner, options.Owners) {
		return false, "excluded_by_owner_filter"
	}
	return true, ""
}

func identityScenarioSkippedValidationReport(scenario identityScenarioSuiteScenarioSpec, scenarioPath, owner string, labels []string, skipReason string) identityScenarioValidationReport {
	name := strings.TrimSpace(scenario.Name)
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(scenarioPath), filepath.Ext(scenarioPath))
	}
	return identityScenarioValidationReport{
		ScenarioFile: scenarioPath,
		Name:         name,
		Owner:        owner,
		Labels:       labels,
		SkipReason:   skipReason,
		Valid:        true,
	}
}

type identityScenarioValidationWarningPolicy struct {
	FailOnWarning bool
	MaxWarnings   *int
}

func identityScenarioValidationWarningPolicyFromFlags(failOnWarning bool, maxWarnings int) (identityScenarioValidationWarningPolicy, error) {
	if maxWarnings < -1 {
		return identityScenarioValidationWarningPolicy{}, fmt.Errorf("--max-warnings must be -1 or greater")
	}
	policy := identityScenarioValidationWarningPolicy{FailOnWarning: failOnWarning}
	if maxWarnings >= 0 {
		policy.MaxWarnings = &maxWarnings
	}
	return policy, nil
}

func identityScenarioSuiteMaxSkippedFromFlag(maxSkipped int) (*int, error) {
	if maxSkipped < -1 {
		return nil, fmt.Errorf("--max-skipped must be -1 or greater")
	}
	if maxSkipped >= 0 {
		value := maxSkipped
		return &value, nil
	}
	return nil, nil
}

func applyIdentityScenarioSuiteStrictCIDefaults(cmd *cobra.Command, strictCI bool, includeWarningBudget bool, minSelected *int, requireOwner *bool, maxSkipped *int, maxWarnings *int) {
	if !strictCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if minSelected != nil && !flagChanged("min-selected") {
		*minSelected = 1
	}
	if requireOwner != nil && !flagChanged("require-owner") {
		*requireOwner = true
	}
	if maxSkipped != nil && !flagChanged("max-skipped") {
		*maxSkipped = 0
	}
	if includeWarningBudget && maxWarnings != nil && !flagChanged("max-warnings") {
		*maxWarnings = 0
	}
}

func validateIdentityScenarioSuiteCIPresetFlags(strictCI, adoptionCI bool) error {
	if strictCI && adoptionCI {
		return fmt.Errorf("--strict-ci cannot be combined with --adoption-ci")
	}
	return nil
}

func applyIdentityScenarioSuiteAdoptionCIDefaults(cmd *cobra.Command, adoptionCI bool, minSelected *int, requireOwner *bool) {
	if !adoptionCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if minSelected != nil && !flagChanged("min-selected") {
		*minSelected = 1
	}
	if requireOwner != nil && !flagChanged("require-owner") {
		*requireOwner = true
	}
}

func identityScenarioSelectionGovernanceOptionsFromFlags(cmd *cobra.Command, owners, includeLabels, excludeLabels []string, requireOwner bool, minSelected int, failOnSkipped bool, maxSkipped int, strictCI, adoptionCI bool) (identityScenarioSuiteValidationGovernanceOptions, error) {
	if err := validateIdentityScenarioSuiteCIPresetFlags(strictCI, adoptionCI); err != nil {
		return identityScenarioSuiteValidationGovernanceOptions{}, err
	}
	applyIdentityScenarioSuiteStrictCIDefaults(cmd, strictCI, false, &minSelected, &requireOwner, &maxSkipped, nil)
	applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, adoptionCI, &minSelected, &requireOwner)
	if minSelected < 0 {
		return identityScenarioSuiteValidationGovernanceOptions{}, fmt.Errorf("--min-selected must be 0 or greater")
	}
	maxSkippedPtr, err := identityScenarioSuiteMaxSkippedFromFlag(maxSkipped)
	if err != nil {
		return identityScenarioSuiteValidationGovernanceOptions{}, err
	}
	return identityScenarioSuiteValidationGovernanceOptions{
		Owners:        owners,
		IncludeLabels: includeLabels,
		ExcludeLabels: excludeLabels,
		RequireOwner:  requireOwner,
		MinSelected:   minSelected,
		StrictCI:      strictCI,
		AdoptionCI:    adoptionCI,
		FailOnSkipped: failOnSkipped,
		MaxSkipped:    maxSkippedPtr,
	}, nil
}

func identityScenarioSuiteExplainCIPreset(presetName string) (identityScenarioSuiteCIPresetExplain, error) {
	switch strings.ToLower(strings.TrimSpace(presetName)) {
	case "strict", "strict-ci":
		return identityScenarioSuiteCIPresetExplain{
			Name:                    "strict",
			Description:             "Mature blocking CI preset for fully governed identity scenario suites.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--adoption-ci"},
			Defaults: []identityScenarioSuiteCIPresetSetting{
				{Flag: "--require-owner", Value: true, Description: "Require selected suite scenarios to resolve owner metadata."},
				{Flag: "--min-selected", Value: 1, Description: "Fail filtered jobs that select no scenarios."},
				{Flag: "--max-skipped", Value: 0, Description: "Fail when filters skip any suite scenario."},
				{Flag: "--max-warnings", Value: 0, Description: "Validation only: fail when any suite validation warning remains."},
			},
		}, nil
	case "adoption", "adoption-ci":
		return identityScenarioSuiteCIPresetExplain{
			Name:                    "adoption",
			Description:             "Softer rollout CI preset for onboarding identity scenario ownership and non-empty selection.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--strict-ci"},
			Defaults: []identityScenarioSuiteCIPresetSetting{
				{Flag: "--require-owner", Value: true, Description: "Require selected suite scenarios to resolve owner metadata."},
				{Flag: "--min-selected", Value: 1, Description: "Fail filtered jobs that select no scenarios."},
			},
			UnsetByDefault: []string{
				"--fail-on-warning",
				"--max-warnings",
				"--fail-on-skipped",
				"--max-skipped",
			},
		}, nil
	default:
		return identityScenarioSuiteCIPresetExplain{}, fmt.Errorf("unsupported identity-scenario CI preset %q; choose strict or adoption", strings.TrimSpace(presetName))
	}
}

func applyIdentityScenarioValidationWarningGate(report *identityScenarioValidationReport, failOnWarning bool) {
	applyIdentityScenarioValidationWarningPolicy(report, identityScenarioValidationWarningPolicy{FailOnWarning: failOnWarning})
}

func applyIdentityScenarioValidationWarningPolicy(report *identityScenarioValidationReport, policy identityScenarioValidationWarningPolicy) {
	report.FailOnWarning = policy.FailOnWarning
	if policy.MaxWarnings != nil {
		maxWarnings := *policy.MaxWarnings
		report.MaxWarnings = &maxWarnings
	}
	if policy.FailOnWarning && report.Warnings > 0 {
		report.WarningGateFailed = true
		report.Valid = false
	}
	if policy.MaxWarnings != nil && report.Warnings > *policy.MaxWarnings {
		report.WarningBudgetFailed = true
		report.Valid = false
	}
}

func applyIdentityScenarioSuiteValidationWarningGate(report *identityScenarioSuiteValidationReport, failOnWarning bool) {
	applyIdentityScenarioSuiteValidationWarningPolicy(report, identityScenarioValidationWarningPolicy{FailOnWarning: failOnWarning})
}

func applyIdentityScenarioSuiteValidationWarningPolicy(report *identityScenarioSuiteValidationReport, policy identityScenarioValidationWarningPolicy) {
	report.FailOnWarning = policy.FailOnWarning
	if policy.MaxWarnings != nil {
		maxWarnings := *policy.MaxWarnings
		report.MaxWarnings = &maxWarnings
	}
	for i := range report.Scenarios {
		applyIdentityScenarioValidationWarningPolicy(&report.Scenarios[i], policy)
	}
	if policy.FailOnWarning && report.Warnings > 0 {
		report.WarningGateFailed = true
		report.Valid = false
	}
	if policy.MaxWarnings != nil && report.Warnings > *policy.MaxWarnings {
		report.WarningBudgetFailed = true
		report.Valid = false
	}
}

func validateIdentityScenarioSpec(report *identityScenarioValidationReport, spec identityScenarioSpec) {
	if strings.TrimSpace(spec.Provider) == "" {
		report.addCheck("error", "provider", "scenario provider is required")
	} else {
		report.addCheck("ok", "provider", "scenario provider is set to %q", strings.TrimSpace(spec.Provider))
	}
	cfg := validateIdentityScenarioConfig(report, spec)
	validateIdentityScenarioFiles(report, spec)
	validateIdentityScenarioInputs(report, spec, cfg)
}

func validateIdentityScenarioConfig(report *identityScenarioValidationReport, spec identityScenarioSpec) *iketconfig.Config {
	configPath := strings.TrimSpace(spec.Config)
	if configPath == "" {
		report.addCheck("warning", "config", "no local config path supplied; provider, claim-map, policy, and route wiring checks were skipped")
		return nil
	}
	cfg, _, err := loadConfigForIdentityProviderTest(configPath)
	if err != nil {
		report.addCheck("error", "config", "%v", err)
		return nil
	}
	report.addCheck("ok", "config", "local config parsed successfully: %s", configPath)
	providerName := strings.TrimSpace(spec.Provider)
	if providerName != "" {
		provider, ok := cfg.Identity.Providers[providerName]
		if !ok {
			report.addCheck("error", "provider", "identity provider %q not found in local config", providerName)
		} else {
			report.addCheck("ok", "provider", "identity provider %q found (type=%s)", providerName, strings.TrimSpace(provider.Type))
			if (strings.TrimSpace(spec.LDAPUsername) != "" || strings.TrimSpace(spec.LDAPPasswordRef) != "") && strings.TrimSpace(provider.Type) != "ldap" {
				report.addCheck("error", "ldapUsername", "LDAP bind inputs require provider %q to be type ldap, got %q", providerName, strings.TrimSpace(provider.Type))
			}
		}
	}
	if claimMap := strings.TrimSpace(spec.ClaimMap); claimMap != "" {
		if _, ok := cfg.Identity.ClaimMaps[claimMap]; !ok {
			report.addCheck("error", "claimMap", "claim map %q not found in local config", claimMap)
		} else {
			report.addCheck("ok", "claimMap", "claim map %q found", claimMap)
		}
	}
	if claimMap := strings.TrimSpace(spec.CompareClaimMap); claimMap != "" {
		if _, ok := cfg.Identity.ClaimMaps[claimMap]; !ok {
			report.addCheck("error", "compareClaimMap", "comparison claim map %q not found in local config", claimMap)
		} else {
			report.addCheck("ok", "compareClaimMap", "comparison claim map %q found", claimMap)
		}
	}
	if policy := strings.TrimSpace(spec.AuthorizationPolicy); policy != "" {
		if _, ok := cfg.Authorization.Policies[policy]; !ok {
			report.addCheck("error", "authorizationPolicy", "authorization policy %q not found in local config", policy)
		} else {
			report.addCheck("ok", "authorizationPolicy", "authorization policy %q found", policy)
		}
	}
	return cfg
}

func validateIdentityScenarioFiles(report *identityScenarioValidationReport, spec identityScenarioSpec) {
	if path := strings.TrimSpace(spec.SampleClaimsFile); path != "" {
		if _, err := loadSampleClaimsMap(path); err != nil {
			report.addCheck("error", "sampleClaimsFile", "sample claims file could not be loaded: %v", err)
		} else {
			report.addCheck("ok", "sampleClaimsFile", "sample claims file loaded: %s", path)
		}
	}
	if path := strings.TrimSpace(spec.CompareSampleClaimsFile); path != "" {
		if _, err := loadSampleClaimsMap(path); err != nil {
			report.addCheck("error", "compareSampleClaimsFile", "comparison sample claims file could not be loaded: %v", err)
		} else {
			report.addCheck("ok", "compareSampleClaimsFile", "comparison sample claims file loaded: %s", path)
		}
	}
	if _, err := readSampleBearerToken(simulatePrincipalInput{
		BearerToken:     spec.BearerToken,
		BearerTokenFile: spec.BearerTokenFile,
	}); err != nil {
		report.addCheck("error", "bearerTokenFile", "%v", err)
	} else if strings.TrimSpace(spec.BearerTokenFile) != "" {
		report.addCheck("ok", "bearerTokenFile", "bearer token file loaded: %s", spec.BearerTokenFile)
	}
	if _, err := readSampleBearerToken(simulatePrincipalInput{
		BearerToken:     spec.CompareBearerToken,
		BearerTokenFile: spec.CompareBearerTokenFile,
	}); err != nil {
		report.addCheck("error", "compareBearerTokenFile", "%v", err)
	} else if strings.TrimSpace(spec.CompareBearerTokenFile) != "" {
		report.addCheck("ok", "compareBearerTokenFile", "comparison bearer token file loaded: %s", spec.CompareBearerTokenFile)
	}
	validateIdentityScenarioSecretFileRef(report, "ldapPasswordRef", spec.LDAPPasswordRef)
}

func validateIdentityScenarioSecretFileRef(report *identityScenarioValidationReport, field, ref string) {
	ref = strings.TrimSpace(ref)
	if ref == "" || !strings.HasPrefix(ref, "file:") {
		return
	}
	path := strings.TrimSpace(strings.TrimPrefix(ref, "file:"))
	if path == "" {
		report.addCheck("error", field, "file secret ref is empty")
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		report.addCheck("error", field, "file secret ref could not be read: %v", err)
		return
	}
	if strings.TrimSpace(string(data)) == "" {
		report.addCheck("error", field, "file secret ref is empty: %s", path)
		return
	}
	report.addCheck("ok", field, "file secret ref exists and is non-empty: %s", path)
}

func validateIdentityScenarioInputs(report *identityScenarioValidationReport, spec identityScenarioSpec, cfg *iketconfig.Config) {
	if _, err := parseSimulateHeaders(spec.Route.Headers); err != nil {
		report.addCheck("error", "route.headers", "%v", err)
	} else if len(spec.Route.Headers) > 0 {
		report.addCheck("ok", "route.headers", "route headers parsed")
	}
	if _, err := parseSimulateHeaders(spec.CompareRoute.Headers); err != nil {
		report.addCheck("error", "compareRoute.headers", "%v", err)
	} else if len(spec.CompareRoute.Headers) > 0 {
		report.addCheck("ok", "compareRoute.headers", "comparison route headers parsed")
	}
	if (strings.TrimSpace(spec.BearerToken) != "" || strings.TrimSpace(spec.BearerTokenFile) != "") && strings.TrimSpace(spec.Route.Path) == "" {
		report.addCheck("error", "route.path", "bearer token inputs require route.path")
	}
	if (strings.TrimSpace(spec.CompareBearerToken) != "" || strings.TrimSpace(spec.CompareBearerTokenFile) != "") && strings.TrimSpace(spec.Route.Path) == "" && strings.TrimSpace(spec.CompareRoute.Path) == "" {
		report.addCheck("error", "compareRoute.path", "comparison bearer token inputs require route.path or compareRoute.path")
	}
	if routeExpectationsNeedRoute(spec.Expect) && strings.TrimSpace(spec.Route.Path) == "" {
		report.addCheck("error", "route.path", "route expectations require route.path")
	}
	if compareRouteExpectationsNeedRoute(spec.Expect) && strings.TrimSpace(spec.Route.Path) == "" && strings.TrimSpace(spec.CompareRoute.Path) == "" {
		report.addCheck("error", "compareRoute.path", "comparison route expectations require route.path or compareRoute.path")
	}
	ldapUsername := strings.TrimSpace(spec.LDAPUsername)
	ldapPasswordRef := strings.TrimSpace(spec.LDAPPasswordRef)
	if (ldapUsername == "") != (ldapPasswordRef == "") {
		report.addCheck("error", "ldapUsername", "LDAP bind validation requires both ldapUsername and ldapPasswordRef")
	}
	if ldapExpectationsNeedBind(spec.Expect) && (ldapUsername == "" || ldapPasswordRef == "") {
		report.addCheck("error", "expect", "LDAP bind expectations require ldapUsername and ldapPasswordRef")
	}
	if cfg != nil {
		validateIdentityScenarioRouteReferences(report, spec, cfg)
	}
}

func validateIdentityScenarioRouteReferences(report *identityScenarioValidationReport, spec identityScenarioSpec, cfg *iketconfig.Config) {
	if strings.TrimSpace(spec.Route.Path) != "" {
		if _, matched := findIdentityScenarioRoute(cfg, spec.Route.Path, spec.Route.Method); !matched {
			report.addCheck("warning", "route", "no configured route matched %s %s", identityScenarioRouteMethod(spec.Route.Method), strings.TrimSpace(spec.Route.Path))
		} else {
			report.addCheck("ok", "route", "configured route matched %s %s", identityScenarioRouteMethod(spec.Route.Method), strings.TrimSpace(spec.Route.Path))
		}
	}
	comparePath := strings.TrimSpace(spec.CompareRoute.Path)
	if comparePath == "" {
		return
	}
	if _, matched := findIdentityScenarioRoute(cfg, comparePath, spec.CompareRoute.Method); !matched {
		report.addCheck("warning", "compareRoute", "no configured comparison route matched %s %s", identityScenarioRouteMethod(spec.CompareRoute.Method), comparePath)
	} else {
		report.addCheck("ok", "compareRoute", "configured comparison route matched %s %s", identityScenarioRouteMethod(spec.CompareRoute.Method), comparePath)
	}
}

func findIdentityScenarioRoute(cfg *iketconfig.Config, path, method string) (*iketconfig.RouterConfig, bool) {
	if cfg == nil || strings.TrimSpace(path) == "" {
		return nil, false
	}
	method = identityScenarioRouteMethod(method)
	for _, serviceConfig := range cfg.Services {
		for _, service := range serviceConfig.Services {
			for i := range service.Routes {
				route := &service.Routes[i]
				if strings.TrimSpace(route.Path) == strings.TrimSpace(path) && identityScenarioRouteMethod(route.Method) == method {
					return route, true
				}
			}
		}
	}
	return nil, false
}

func identityScenarioRouteMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return "GET"
	}
	return method
}

func routeExpectationsNeedRoute(expect identityScenarioExpectations) bool {
	return expect.RouteMatched != nil ||
		strings.TrimSpace(expect.RouteAccessOutcome) != "" ||
		len(expect.ProjectedHeaders) > 0 ||
		strings.TrimSpace(expect.SelectedBackendHost) != ""
}

func compareRouteExpectationsNeedRoute(expect identityScenarioExpectations) bool {
	return expect.ComparedRouteMatched != nil ||
		strings.TrimSpace(expect.ComparedRouteAccessOutcome) != "" ||
		len(expect.ComparedProjectedHeaders) > 0 ||
		strings.TrimSpace(expect.ComparedSelectedBackendHost) != ""
}

func ldapExpectationsNeedBind(expect identityScenarioExpectations) bool {
	return strings.TrimSpace(expect.LDAPBindSubject) != "" ||
		len(trimStringSlice(expect.LDAPBindGroupsAll)) > 0 ||
		len(trimStringSlice(expect.LDAPBindRolesAll)) > 0
}

func identityScenarioValidationLevelIsWarning(level string) bool {
	level = strings.ToLower(strings.TrimSpace(level))
	return level == "warning" || level == "warn"
}

func renderIdentityScenarioValidationText(report identityScenarioValidationReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario validation: %s\n", report.Name)
	fmt.Fprintf(&builder, "scenario_file: %s\n", report.ScenarioFile)
	if report.Config != "" {
		fmt.Fprintf(&builder, "config: %s\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "provider: %s\n", report.Provider)
	}
	if report.FailOnWarning {
		fmt.Fprintf(&builder, "fail_on_warning: true\n")
	}
	if report.MaxWarnings != nil {
		fmt.Fprintf(&builder, "max_warnings: %d\n", *report.MaxWarnings)
	}
	if report.WarningGateFailed {
		fmt.Fprintf(&builder, "warning_gate_failed: true\n")
	}
	if report.WarningBudgetFailed {
		fmt.Fprintf(&builder, "warning_budget_failed: true\n")
	}
	builder.WriteString("\n")
	for _, check := range report.Checks {
		level := strings.ToUpper(check.Level)
		if level == "WARNING" {
			level = "WARN"
		}
		if check.Field != "" {
			fmt.Fprintf(&builder, "%-5s %s: %s\n", level, check.Field, check.Message)
		} else {
			fmt.Fprintf(&builder, "%-5s %s\n", level, check.Message)
		}
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Validation summary: %d errors, %d warnings\n", report.Errors, report.Warnings)
	return builder.String()
}

func renderIdentityScenarioValidationMarkdown(report identityScenarioValidationReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Validation: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- scenario_file: `%s`\n", report.ScenarioFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- errors: %d\n", report.Errors)
	fmt.Fprintf(&builder, "- warnings: %d\n", report.Warnings)
	if report.FailOnWarning {
		fmt.Fprintf(&builder, "- fail_on_warning: `true`\n")
	}
	if report.MaxWarnings != nil {
		fmt.Fprintf(&builder, "- max_warnings: %d\n", *report.MaxWarnings)
	}
	if report.WarningGateFailed {
		fmt.Fprintf(&builder, "- warning_gate_failed: `true`\n")
	}
	if report.WarningBudgetFailed {
		fmt.Fprintf(&builder, "- warning_budget_failed: `true`\n")
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "- config: `%s`\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "- provider: `%s`\n", report.Provider)
	}
	if len(report.Checks) == 0 {
		builder.WriteString("\nNo validation checks were recorded.\n")
		return builder.String()
	}
	builder.WriteString("\n## Checks\n\n")
	builder.WriteString("| Level | Field | Message |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, check := range report.Checks {
		fmt.Fprintf(&builder, "| `%s` | `%s` | %s |\n", markdownEscapeTableCell(check.Level), markdownEscapeTableCell(check.Field), markdownEscapeTableCell(check.Message))
	}
	return builder.String()
}

func renderIdentityScenarioValidationJUnit(report identityScenarioValidationReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Checks))
	failures := 0
	for index, check := range report.Checks {
		name := strings.TrimSpace(check.Field)
		if name == "" {
			name = fmt.Sprintf("check_%d", index+1)
		}
		level := strings.ToLower(strings.TrimSpace(check.Level))
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      name,
			ClassName: "identity-scenario.validate",
			SystemOut: fmt.Sprintf("level=%s message=%s", level, check.Message),
		}
		if level == "error" || (report.FailOnWarning && identityScenarioValidationLevelIsWarning(level)) {
			failures++
			message := "validation error"
			if level != "error" {
				message = "validation warning promoted"
			}
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: message,
				Body:    check.Message,
			}
		}
		testCases = append(testCases, testCase)
	}
	if report.WarningBudgetFailed && report.MaxWarnings != nil {
		failures++
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "warning_budget",
			ClassName: "identity-scenario.validate",
			SystemOut: fmt.Sprintf("warnings=%d max_warnings=%d", report.Warnings, *report.MaxWarnings),
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "validation warning budget exceeded",
				Body:    fmt.Sprintf("validation reported %d warning(s), above --max-warnings %d", report.Warnings, *report.MaxWarnings),
			},
		})
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "validation_no_checks",
			ClassName: "identity-scenario.validate",
			SystemOut: "No validation checks were recorded.",
		})
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      report.Name,
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func formatIdentityScenarioValidationReport(report identityScenarioValidationReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioValidationText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioValidationJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioValidationMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario validation report format %q", format)
	}
}

func identityScenarioSuiteValidationKind(report identityScenarioSuiteValidationReport) string {
	switch strings.ToLower(strings.TrimSpace(report.Kind)) {
	case "matrix":
		return "matrix"
	default:
		return "suite"
	}
}

func identityScenarioSuiteValidationKindTitle(report identityScenarioSuiteValidationReport) string {
	kind := identityScenarioSuiteValidationKind(report)
	return strings.ToUpper(kind[:1]) + kind[1:]
}

func identityScenarioSuiteValidationClassName(report identityScenarioSuiteValidationReport) string {
	return "identity-scenario.validate-" + identityScenarioSuiteValidationKind(report)
}

func identityScenarioSuiteValidationJUnitContext(report identityScenarioSuiteValidationReport) string {
	file := strings.TrimSpace(report.SuiteFile)
	if file == "" {
		return ""
	}
	return fmt.Sprintf("%s_file=%s", identityScenarioSuiteValidationKind(report), file)
}

func identityScenarioAppendJUnitSystemOut(parts ...string) string {
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			normalized = append(normalized, trimmed)
		}
	}
	return strings.Join(normalized, " ")
}

func renderIdentityScenarioSuiteValidationText(report identityScenarioSuiteValidationReport) string {
	var builder strings.Builder
	kind := identityScenarioSuiteValidationKind(report)
	kindTitle := identityScenarioSuiteValidationKindTitle(report)
	fmt.Fprintf(&builder, "Identity scenario %s validation: %s\n", kind, report.Name)
	fmt.Fprintf(&builder, "%s_file: %s\n", kind, report.SuiteFile)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "owner: %s\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "labels: %s\n", strings.Join(report.Labels, ", "))
	}
	if report.TotalScenarios > 0 || report.SelectedCount > 0 || report.SkippedCount > 0 {
		fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount)
	}
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if report.SkippedGateFailed {
		fmt.Fprintf(&builder, "skipped_gate_failed: true\n")
	}
	if report.SkippedBudgetFailed {
		fmt.Fprintf(&builder, "skipped_budget_failed: true\n")
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if report.FailOnWarning {
		fmt.Fprintf(&builder, "fail_on_warning: true\n")
	}
	if report.MaxWarnings != nil {
		fmt.Fprintf(&builder, "max_warnings: %d\n", *report.MaxWarnings)
	}
	if report.WarningGateFailed {
		fmt.Fprintf(&builder, "warning_gate_failed: true\n")
	}
	if report.WarningBudgetFailed {
		fmt.Fprintf(&builder, "warning_budget_failed: true\n")
	}
	builder.WriteString("\n")
	for _, check := range report.Checks {
		level := strings.ToUpper(check.Level)
		if level == "WARNING" {
			level = "WARN"
		}
		if check.Field != "" {
			fmt.Fprintf(&builder, "%-5s %s: %s\n", level, check.Field, check.Message)
		} else {
			fmt.Fprintf(&builder, "%-5s %s\n", level, check.Message)
		}
	}
	if len(report.Checks) > 0 {
		builder.WriteString("\n")
	}
	for _, scenario := range report.Scenarios {
		status := "OK"
		if !scenario.Valid {
			status = "FAIL"
		} else if scenario.SkipReason != "" {
			status = "SKIP"
		}
		metadata := ""
		if scenario.Owner != "" {
			metadata += " owner=" + scenario.Owner
		}
		if len(scenario.Labels) > 0 {
			metadata += " labels=" + strings.Join(scenario.Labels, ",")
		}
		if scenario.SkipReason != "" {
			metadata += " skip_reason=" + scenario.SkipReason
		}
		fmt.Fprintf(&builder, "%-5s %s (%s) errors=%d warnings=%d%s\n", status, scenario.Name, scenario.ScenarioFile, scenario.Errors, scenario.Warnings, metadata)
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "%s validation summary: %d selected scenarios, %d skipped, %d errors, %d warnings\n", kindTitle, report.ScenarioCount, report.SkippedCount, report.Errors, report.Warnings)
	return builder.String()
}

func renderIdentityScenarioSuiteValidationMarkdown(report identityScenarioSuiteValidationReport) string {
	var builder strings.Builder
	kind := identityScenarioSuiteValidationKind(report)
	kindTitle := identityScenarioSuiteValidationKindTitle(report)
	fmt.Fprintf(&builder, "# Iket Identity Scenario %s Validation: %s\n\n", kindTitle, report.Name)
	fmt.Fprintf(&builder, "- %s_file: `%s`\n", kind, report.SuiteFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- scenarios: %d\n", report.ScenarioCount)
	if report.TotalScenarios > 0 || report.SelectedCount > 0 || report.SkippedCount > 0 {
		fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
		fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
		fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	}
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	fmt.Fprintf(&builder, "- errors: %d\n", report.Errors)
	fmt.Fprintf(&builder, "- warnings: %d\n", report.Warnings)
	if report.Owner != "" {
		fmt.Fprintf(&builder, "- owner: `%s`\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "- labels: `%s`\n", strings.Join(report.Labels, ", "))
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if report.SkippedGateFailed {
		fmt.Fprintf(&builder, "- skipped_gate_failed: `true`\n")
	}
	if report.SkippedBudgetFailed {
		fmt.Fprintf(&builder, "- skipped_budget_failed: `true`\n")
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if report.FailOnWarning {
		fmt.Fprintf(&builder, "- fail_on_warning: `true`\n")
	}
	if report.MaxWarnings != nil {
		fmt.Fprintf(&builder, "- max_warnings: %d\n", *report.MaxWarnings)
	}
	if report.WarningGateFailed {
		fmt.Fprintf(&builder, "- warning_gate_failed: `true`\n")
	}
	if report.WarningBudgetFailed {
		fmt.Fprintf(&builder, "- warning_budget_failed: `true`\n")
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if len(report.Checks) > 0 {
		fmt.Fprintf(&builder, "\n## %s Checks\n\n", kindTitle)
		builder.WriteString("| Level | Field | Message |\n")
		builder.WriteString("| --- | --- | --- |\n")
		for _, check := range report.Checks {
			fmt.Fprintf(&builder, "| `%s` | `%s` | %s |\n", markdownEscapeTableCell(check.Level), markdownEscapeTableCell(check.Field), markdownEscapeTableCell(check.Message))
		}
	}
	if len(report.Scenarios) > 0 {
		builder.WriteString("\n## Scenarios\n\n")
		builder.WriteString("| Status | Name | File | Owner | Labels | Errors | Warnings | Skip Reason |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | ---: | ---: | --- |\n")
		for _, scenario := range report.Scenarios {
			status := "passed"
			if !scenario.Valid {
				status = "failed"
			} else if scenario.SkipReason != "" {
				status = "skipped"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | %d | %d | `%s` |\n", status, markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Errors, scenario.Warnings, markdownEscapeTableCell(scenario.SkipReason))
		}
	}
	return builder.String()
}

func renderIdentityScenarioSuiteValidationJUnit(report identityScenarioSuiteValidationReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Checks)+len(report.Scenarios))
	failures := 0
	kind := identityScenarioSuiteValidationKind(report)
	className := identityScenarioSuiteValidationClassName(report)
	context := identityScenarioSuiteValidationJUnitContext(report)
	for index, check := range report.Checks {
		name := strings.TrimSpace(check.Field)
		if name == "" {
			name = fmt.Sprintf("%s_check_%d", kind, index+1)
		}
		level := strings.ToLower(strings.TrimSpace(check.Level))
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      name,
			ClassName: className,
			SystemOut: identityScenarioAppendJUnitSystemOut(context, fmt.Sprintf("level=%s message=%s", level, check.Message)),
		}
		if level == "error" || (report.FailOnWarning && identityScenarioValidationLevelIsWarning(level)) {
			failures++
			message := kind + " validation error"
			if level != "error" {
				message = kind + " validation warning promoted"
			}
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: message,
				Body:    check.Message,
			}
		}
		testCases = append(testCases, testCase)
	}
	if report.WarningBudgetFailed && report.MaxWarnings != nil {
		failures++
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "warning_budget",
			ClassName: className,
			SystemOut: identityScenarioAppendJUnitSystemOut(context, fmt.Sprintf("warnings=%d max_warnings=%d", report.Warnings, *report.MaxWarnings)),
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: kind + " validation warning budget exceeded",
				Body:    fmt.Sprintf("%s validation reported %d warning(s), above --max-warnings %d", kind, report.Warnings, *report.MaxWarnings),
			},
		})
	}
	for _, scenario := range report.Scenarios {
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      scenario.Name,
			ClassName: className + ".scenario",
			SystemOut: identityScenarioAppendJUnitSystemOut(context, fmt.Sprintf("scenario_file=%s owner=%s labels=%s skip_reason=%s errors=%d warnings=%d", scenario.ScenarioFile, scenario.Owner, strings.Join(scenario.Labels, ","), scenario.SkipReason, scenario.Errors, scenario.Warnings)),
		}
		if !scenario.Valid {
			failures++
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "scenario validation failed",
				Body:    renderIdentityScenarioValidationText(scenario),
			}
		}
		testCases = append(testCases, testCase)
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      kind + "_validation_no_checks",
			ClassName: className,
			SystemOut: identityScenarioAppendJUnitSystemOut(context, fmt.Sprintf("No %s validation checks were recorded.", kind)),
		})
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      report.Name,
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func formatIdentityScenarioSuiteValidationReport(report identityScenarioSuiteValidationReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteValidationText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioSuiteValidationJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioSuiteValidationMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario %s validation report format %q", identityScenarioSuiteValidationKind(report), format)
	}
}

func renderIdentityScenarioMatrixSelectionText(report identityScenarioMatrixSelectionReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario matrix selection: %s\n", report.Name)
	fmt.Fprintf(&builder, "matrix_file: %s\n", report.MatrixFile)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "config: %s\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "provider: %s\n", report.Provider)
	}
	if report.ClaimMap != "" {
		fmt.Fprintf(&builder, "claim_map: %s\n", report.ClaimMap)
	}
	if report.AuthorizationPolicy != "" {
		fmt.Fprintf(&builder, "authorization_policy: %s\n", report.AuthorizationPolicy)
	}
	if strings.TrimSpace(report.Route.Path) != "" {
		fmt.Fprintf(&builder, "route: %s %s\n", identityScenarioRouteMethod(report.Route.Method), strings.TrimSpace(report.Route.Path))
	}
	if len(report.CaseSelectors) > 0 {
		fmt.Fprintf(&builder, "case_selectors: %s\n", strings.Join(report.CaseSelectors, ", "))
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	fmt.Fprintf(&builder, "selection: valid=%t total=%d selected=%d skipped=%d metadata_errors=%d\n", report.Valid, report.TotalCases, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	builder.WriteString("\n")
	for _, matrixCase := range report.Cases {
		status := "SELECT"
		if len(matrixCase.MetadataErrors) > 0 {
			status = "ERROR"
		} else if !matrixCase.Selected {
			status = "SKIP"
		}
		details := []string{
			"selector=" + matrixCase.Selector,
		}
		if matrixCase.Subject != "" {
			details = append(details, "subject="+matrixCase.Subject)
		}
		if matrixCase.Tenant != "" {
			details = append(details, "tenant="+matrixCase.Tenant)
		}
		if matrixCase.Owner != "" {
			details = append(details, "owner="+matrixCase.Owner)
		}
		if len(matrixCase.Labels) > 0 {
			details = append(details, "labels="+strings.Join(matrixCase.Labels, ","))
		}
		if len(matrixCase.Scopes) > 0 {
			details = append(details, "scopes="+strings.Join(matrixCase.Scopes, ","))
		}
		if len(matrixCase.Roles) > 0 {
			details = append(details, "roles="+strings.Join(matrixCase.Roles, ","))
		}
		if len(matrixCase.Groups) > 0 {
			details = append(details, "groups="+strings.Join(matrixCase.Groups, ","))
		}
		if matrixCase.RouteAccessOutcome != "" {
			details = append(details, "expect_route_access="+matrixCase.RouteAccessOutcome)
		}
		if matrixCase.AuthorizationAllowed != nil {
			details = append(details, fmt.Sprintf("expect_authorization_allowed=%t", *matrixCase.AuthorizationAllowed))
		}
		if matrixCase.SkipReason != "" {
			details = append(details, "skip_reason="+matrixCase.SkipReason)
		}
		if len(matrixCase.MetadataErrors) > 0 {
			details = append(details, "metadata_errors="+strings.Join(matrixCase.MetadataErrors, ","))
		}
		fmt.Fprintf(&builder, "%-6s %s (%s)\n", status, matrixCase.Name, strings.Join(details, " "))
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Matrix selection summary: %d selected cases, %d skipped, %d metadata errors\n", report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	return builder.String()
}

func renderIdentityScenarioMatrixSelectionMarkdown(report identityScenarioMatrixSelectionReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Matrix Selection: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- matrix_file: `%s`\n", report.MatrixFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- total_cases: %d\n", report.TotalCases)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "- config: `%s`\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "- provider: `%s`\n", report.Provider)
	}
	if report.ClaimMap != "" {
		fmt.Fprintf(&builder, "- claim_map: `%s`\n", report.ClaimMap)
	}
	if report.AuthorizationPolicy != "" {
		fmt.Fprintf(&builder, "- authorization_policy: `%s`\n", report.AuthorizationPolicy)
	}
	if strings.TrimSpace(report.Route.Path) != "" {
		fmt.Fprintf(&builder, "- route: `%s %s`\n", identityScenarioRouteMethod(report.Route.Method), strings.TrimSpace(report.Route.Path))
	}
	if len(report.CaseSelectors) > 0 {
		fmt.Fprintf(&builder, "- case_selectors: `%s`\n", strings.Join(report.CaseSelectors, ", "))
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if len(report.Cases) == 0 {
		builder.WriteString("\nNo matrix cases were found.\n")
		return builder.String()
	}
	builder.WriteString("\n## Cases\n\n")
	builder.WriteString("| Status | Selector | Name | Owner | Labels | Subject | Tenant | Scopes | Roles | Groups | Expected | Skip Reason | Metadata Errors |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, matrixCase := range report.Cases {
		status := "selected"
		if len(matrixCase.MetadataErrors) > 0 {
			status = "error"
		} else if !matrixCase.Selected {
			status = "skipped"
		}
		expected := matrixCase.RouteAccessOutcome
		if matrixCase.AuthorizationAllowed != nil {
			if expected != "" {
				expected += ", "
			}
			expected += fmt.Sprintf("authorization_allowed=%t", *matrixCase.AuthorizationAllowed)
		}
		fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n",
			status,
			markdownEscapeTableCell(matrixCase.Selector),
			markdownEscapeTableCell(matrixCase.Name),
			markdownEscapeTableCell(matrixCase.Owner),
			markdownEscapeTableCell(strings.Join(matrixCase.Labels, ", ")),
			markdownEscapeTableCell(matrixCase.Subject),
			markdownEscapeTableCell(matrixCase.Tenant),
			markdownEscapeTableCell(strings.Join(matrixCase.Scopes, ", ")),
			markdownEscapeTableCell(strings.Join(matrixCase.Roles, ", ")),
			markdownEscapeTableCell(strings.Join(matrixCase.Groups, ", ")),
			markdownEscapeTableCell(expected),
			markdownEscapeTableCell(matrixCase.SkipReason),
			markdownEscapeTableCell(strings.Join(matrixCase.MetadataErrors, ", ")),
		)
	}
	return builder.String()
}

func formatIdentityScenarioMatrixSelectionReport(report identityScenarioMatrixSelectionReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioMatrixSelectionText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioMatrixSelectionMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario list-matrix supports --format text, json, or markdown")
	}
}

func renderIdentityScenarioMatrixCaseExplainText(report identityScenarioMatrixCaseExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario matrix case explanation: %s\n", report.Name)
	fmt.Fprintf(&builder, "matrix_file: %s\n", report.MatrixFile)
	fmt.Fprintf(&builder, "selector: %s\n", report.Selector)
	fmt.Fprintf(&builder, "case: %s %s\n", report.CaseSelector, report.CaseName)
	fmt.Fprintf(&builder, "case_location: %s\n", report.CaseLocation)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "config: %s\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "provider: %s\n", report.Provider)
	}
	if report.ClaimMap != "" {
		fmt.Fprintf(&builder, "claim_map: %s\n", report.ClaimMap)
	}
	if report.AuthorizationPolicy != "" {
		fmt.Fprintf(&builder, "authorization_policy: %s\n", report.AuthorizationPolicy)
	}
	if strings.TrimSpace(report.Route.Path) != "" {
		fmt.Fprintf(&builder, "route: %s %s\n", identityScenarioRouteMethod(report.Route.Method), strings.TrimSpace(report.Route.Path))
	}
	if report.EffectiveCase.Owner != "" {
		fmt.Fprintf(&builder, "owner: %s\n", report.EffectiveCase.Owner)
	}
	if len(report.EffectiveCase.Labels) > 0 {
		fmt.Fprintf(&builder, "labels: %s\n", strings.Join(identityScenarioSuiteNormalizeLabels(report.EffectiveCase.Labels), ", "))
	}
	if report.EffectiveCase.Subject != "" {
		fmt.Fprintf(&builder, "subject: %s\n", report.EffectiveCase.Subject)
	}
	if report.EffectiveCase.UserID != "" {
		fmt.Fprintf(&builder, "user_id: %s\n", report.EffectiveCase.UserID)
	}
	if report.EffectiveCase.Username != "" {
		fmt.Fprintf(&builder, "username: %s\n", report.EffectiveCase.Username)
	}
	if report.EffectiveCase.Email != "" {
		fmt.Fprintf(&builder, "email: %s\n", report.EffectiveCase.Email)
	}
	if report.EffectiveCase.ClientID != "" {
		fmt.Fprintf(&builder, "client_id: %s\n", report.EffectiveCase.ClientID)
	}
	if report.EffectiveCase.Tenant != "" {
		fmt.Fprintf(&builder, "tenant: %s\n", report.EffectiveCase.Tenant)
	}
	if len(report.EffectiveCase.Scopes) > 0 {
		fmt.Fprintf(&builder, "scopes: %s\n", strings.Join(report.EffectiveCase.Scopes, ", "))
	}
	if len(report.EffectiveCase.Roles) > 0 {
		fmt.Fprintf(&builder, "roles: %s\n", strings.Join(report.EffectiveCase.Roles, ", "))
	}
	if len(report.EffectiveCase.Groups) > 0 {
		fmt.Fprintf(&builder, "groups: %s\n", strings.Join(report.EffectiveCase.Groups, ", "))
	}
	if report.EffectiveCase.Expect.RouteAccessOutcome != "" {
		fmt.Fprintf(&builder, "expect_route_access: %s\n", report.EffectiveCase.Expect.RouteAccessOutcome)
	}
	if report.EffectiveCase.Expect.AuthorizationAllowed != nil {
		fmt.Fprintf(&builder, "expect_authorization_allowed: %t\n", *report.EffectiveCase.Expect.AuthorizationAllowed)
	}
	builder.WriteString("\nSample claims:\n")
	builder.WriteString(identityScenarioMarshalJSONForReport(report.Scenario.SampleClaims))
	builder.WriteString("\n\nExpanded scenario:\n")
	builder.WriteString(identityScenarioMarshalJSONForReport(report.Scenario))
	if len(report.NextCommands) > 0 {
		builder.WriteString("\n\nNext commands:\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "- %s\n", command)
		}
	}
	return builder.String()
}

func renderIdentityScenarioMatrixCaseExplainMarkdown(report identityScenarioMatrixCaseExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Matrix Case Explanation: %s\n\n", report.CaseName)
	fmt.Fprintf(&builder, "- matrix: `%s`\n", report.Name)
	fmt.Fprintf(&builder, "- matrix_file: `%s`\n", report.MatrixFile)
	fmt.Fprintf(&builder, "- selector: `%s`\n", report.Selector)
	fmt.Fprintf(&builder, "- case: `%s` `%s`\n", report.CaseSelector, report.CaseName)
	fmt.Fprintf(&builder, "- case_location: `%s`\n", report.CaseLocation)
	if report.Config != "" {
		fmt.Fprintf(&builder, "- config: `%s`\n", report.Config)
	}
	if report.Provider != "" {
		fmt.Fprintf(&builder, "- provider: `%s`\n", report.Provider)
	}
	if report.ClaimMap != "" {
		fmt.Fprintf(&builder, "- claim_map: `%s`\n", report.ClaimMap)
	}
	if report.AuthorizationPolicy != "" {
		fmt.Fprintf(&builder, "- authorization_policy: `%s`\n", report.AuthorizationPolicy)
	}
	if strings.TrimSpace(report.Route.Path) != "" {
		fmt.Fprintf(&builder, "- route: `%s %s`\n", identityScenarioRouteMethod(report.Route.Method), strings.TrimSpace(report.Route.Path))
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	builder.WriteString("\n## Effective Identity\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	identityRows := []struct {
		field string
		value string
	}{
		{"owner", report.EffectiveCase.Owner},
		{"labels", strings.Join(identityScenarioSuiteNormalizeLabels(report.EffectiveCase.Labels), ", ")},
		{"subject", report.EffectiveCase.Subject},
		{"user_id", report.EffectiveCase.UserID},
		{"username", report.EffectiveCase.Username},
		{"email", report.EffectiveCase.Email},
		{"client_id", report.EffectiveCase.ClientID},
		{"tenant", report.EffectiveCase.Tenant},
		{"scopes", strings.Join(report.EffectiveCase.Scopes, ", ")},
		{"roles", strings.Join(report.EffectiveCase.Roles, ", ")},
		{"groups", strings.Join(report.EffectiveCase.Groups, ", ")},
		{"audience", strings.Join(report.EffectiveCase.Audience, ", ")},
	}
	for _, row := range identityRows {
		if row.value == "" {
			continue
		}
		fmt.Fprintf(&builder, "| `%s` | `%s` |\n", markdownEscapeTableCell(row.field), markdownEscapeTableCell(row.value))
	}
	builder.WriteString("\n## Expectations\n\n")
	builder.WriteString("| Field | Expected |\n")
	builder.WriteString("| --- | --- |\n")
	expectationRows := identityScenarioMatrixCaseExpectationRows(report.EffectiveCase.Expect)
	if len(expectationRows) == 0 {
		builder.WriteString("| `none` | `` |\n")
	} else {
		for _, row := range expectationRows {
			fmt.Fprintf(&builder, "| `%s` | `%s` |\n", markdownEscapeTableCell(row.field), markdownEscapeTableCell(row.value))
		}
	}
	builder.WriteString("\n## Sample Claims\n\n")
	builder.WriteString("```json\n")
	builder.WriteString(identityScenarioMarshalJSONForReport(report.Scenario.SampleClaims))
	builder.WriteString("\n```\n\n")
	builder.WriteString("## Expanded Scenario\n\n")
	builder.WriteString("```json\n")
	builder.WriteString(identityScenarioMarshalJSONForReport(report.Scenario))
	builder.WriteString("\n```\n")
	if len(report.NextCommands) > 0 {
		builder.WriteString("\n## Next Commands\n\n")
		builder.WriteString("```sh\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "%s\n", command)
		}
		builder.WriteString("```\n")
	}
	return builder.String()
}

func identityScenarioMatrixCaseExpectationRows(expect identityScenarioExpectations) []struct {
	field string
	value string
} {
	rows := make([]struct {
		field string
		value string
	}, 0, 12)
	add := func(field, value string) {
		if strings.TrimSpace(value) == "" {
			return
		}
		rows = append(rows, struct {
			field string
			value string
		}{field: field, value: value})
	}
	add("normalized_subject", expect.NormalizedSubject)
	add("compared_normalized_subject", expect.ComparedNormalizedSubject)
	add("ldap_bind_subject", expect.LDAPBindSubject)
	if len(expect.LDAPBindGroupsAll) > 0 {
		add("ldap_bind_groups_all", strings.Join(expect.LDAPBindGroupsAll, ", "))
	}
	if len(expect.LDAPBindRolesAll) > 0 {
		add("ldap_bind_roles_all", strings.Join(expect.LDAPBindRolesAll, ", "))
	}
	if expect.AuthorizationAllowed != nil {
		add("authorization_allowed", strconv.FormatBool(*expect.AuthorizationAllowed))
	}
	if expect.ComparedAuthorizationAllowed != nil {
		add("compared_authorization_allowed", strconv.FormatBool(*expect.ComparedAuthorizationAllowed))
	}
	if expect.RouteMatched != nil {
		add("route_matched", strconv.FormatBool(*expect.RouteMatched))
	}
	if expect.ComparedRouteMatched != nil {
		add("compared_route_matched", strconv.FormatBool(*expect.ComparedRouteMatched))
	}
	add("route_access_outcome", expect.RouteAccessOutcome)
	add("compared_route_access_outcome", expect.ComparedRouteAccessOutcome)
	if len(expect.ProjectedHeaders) > 0 {
		add("projected_headers", identityScenarioMarshalJSONForReport(expect.ProjectedHeaders))
	}
	if len(expect.ComparedProjectedHeaders) > 0 {
		add("compared_projected_headers", identityScenarioMarshalJSONForReport(expect.ComparedProjectedHeaders))
	}
	add("selected_backend_host", expect.SelectedBackendHost)
	add("compared_selected_backend_host", expect.ComparedSelectedBackendHost)
	return rows
}

func formatIdentityScenarioMatrixCaseExplainReport(report identityScenarioMatrixCaseExplainReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioMatrixCaseExplainText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioMatrixCaseExplainMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-matrix-case supports --format text, json, or markdown")
	}
}

func identityScenarioMarshalJSONForReport(value interface{}) string {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}

func renderIdentityScenarioSuiteSelectionText(report identityScenarioSuiteSelectionReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite selection: %s\n", report.Name)
	fmt.Fprintf(&builder, "suite_file: %s\n", report.SuiteFile)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "owner: %s\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "labels: %s\n", strings.Join(report.Labels, ", "))
	}
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d metadata_errors=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	builder.WriteString("\n")
	for _, scenario := range report.Scenarios {
		status := "SELECT"
		if len(scenario.MetadataErrors) > 0 {
			status = "ERROR"
		} else if !scenario.Selected {
			status = "SKIP"
		}
		metadata := ""
		if scenario.Owner != "" {
			metadata += " owner=" + scenario.Owner
		}
		if len(scenario.Labels) > 0 {
			metadata += " labels=" + strings.Join(scenario.Labels, ",")
		}
		if scenario.SkipReason != "" {
			metadata += " skip_reason=" + scenario.SkipReason
		}
		if len(scenario.MetadataErrors) > 0 {
			metadata += " metadata_errors=" + strings.Join(scenario.MetadataErrors, ",")
		}
		fmt.Fprintf(&builder, "%-6s %s (%s)%s\n", status, scenario.Name, scenario.ScenarioFile, metadata)
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Suite selection summary: %d selected scenarios, %d skipped, %d metadata errors\n", report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	return builder.String()
}

func renderIdentityScenarioSuiteSelectionMarkdown(report identityScenarioSuiteSelectionReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Suite Selection: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- suite_file: `%s`\n", report.SuiteFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "- owner: `%s`\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "- labels: `%s`\n", strings.Join(report.Labels, ", "))
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	}
	if len(report.Scenarios) > 0 {
		builder.WriteString("\n## Scenarios\n\n")
		builder.WriteString("| Status | Name | File | Owner | Labels | Skip Reason | Metadata Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, scenario := range report.Scenarios {
			status := "selected"
			if len(scenario.MetadataErrors) > 0 {
				status = "error"
			} else if !scenario.Selected {
				status = "skipped"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n", status, markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
		}
	}
	return builder.String()
}

func formatIdentityScenarioSuiteSelectionReport(report identityScenarioSuiteSelectionReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteSelectionText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioSuiteSelectionMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario list-suite supports --format text, json, or markdown")
	}
}

func renderIdentityScenarioSuiteSelectionExplainText(report identityScenarioSuiteSelectionExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite selection explanation: %s\n", report.Name)
	fmt.Fprintf(&builder, "suite_file: %s\n", report.SuiteFile)
	fmt.Fprintf(&builder, "selector: %s\n", report.Selector)
	fmt.Fprintf(&builder, "scenario: scenarios[%d] %s (%s)\n", report.ScenarioIndex, report.ScenarioName, report.ScenarioFile)
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	fmt.Fprintf(&builder, "selected: %t\n", report.Selected)
	if report.SkipReason != "" {
		fmt.Fprintf(&builder, "skip_reason: %s\n", report.SkipReason)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "owner: %s\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "labels: %s\n", strings.Join(report.Labels, ", "))
	}
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount)
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	if len(report.MetadataErrors) > 0 {
		fmt.Fprintf(&builder, "metadata_errors: %s\n", strings.Join(report.MetadataErrors, ", "))
	}
	if len(report.FilterExplanations) > 0 {
		builder.WriteString("\nFilters:\n")
		for _, filter := range report.FilterExplanations {
			fmt.Fprintf(&builder, "- %s configured=%t matched=%t", filter.Name, filter.Configured, filter.Matched)
			if len(filter.Values) > 0 {
				fmt.Fprintf(&builder, " values=%s", strings.Join(filter.Values, ","))
			}
			if filter.Detail != "" {
				fmt.Fprintf(&builder, " detail=%s", filter.Detail)
			}
			builder.WriteString("\n")
		}
	}
	return builder.String()
}

func renderIdentityScenarioSuiteSelectionExplainMarkdown(report identityScenarioSuiteSelectionExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Suite Selection Explanation: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- suite_file: `%s`\n", report.SuiteFile)
	fmt.Fprintf(&builder, "- selector: `%s`\n", report.Selector)
	fmt.Fprintf(&builder, "- scenario: `scenarios[%d]` `%s`\n", report.ScenarioIndex, report.ScenarioName)
	fmt.Fprintf(&builder, "- scenario_file: `%s`\n", report.ScenarioFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- selected: `%t`\n", report.Selected)
	if report.SkipReason != "" {
		fmt.Fprintf(&builder, "- skip_reason: `%s`\n", report.SkipReason)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "- owner: `%s`\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "- labels: `%s`\n", strings.Join(report.Labels, ", "))
	}
	fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	}
	if len(report.MetadataErrors) > 0 {
		fmt.Fprintf(&builder, "- metadata_errors: `%s`\n", strings.Join(report.MetadataErrors, ", "))
	}
	if len(report.FilterExplanations) > 0 {
		builder.WriteString("\n## Filters\n\n")
		builder.WriteString("| Filter | Configured | Matched | Values | Detail |\n")
		builder.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, filter := range report.FilterExplanations {
			fmt.Fprintf(&builder, "| `%s` | `%t` | `%t` | `%s` | %s |\n", markdownEscapeTableCell(filter.Name), filter.Configured, filter.Matched, markdownEscapeTableCell(strings.Join(filter.Values, ", ")), markdownEscapeTableCell(filter.Detail))
		}
	}
	return builder.String()
}

func formatIdentityScenarioSuiteSelectionExplainReport(report identityScenarioSuiteSelectionExplainReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteSelectionExplainText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioSuiteSelectionExplainMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-selection supports --format text, json, or markdown")
	}
}

func renderIdentityScenarioSuiteGateFailureExplainText(report identityScenarioSuiteGateFailureExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite gate failures: %s\n", report.Name)
	fmt.Fprintf(&builder, "suite_file: %s\n", report.SuiteFile)
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d metadata_errors=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("gate_failures: none\n")
	}
	for _, failure := range report.Failures {
		fmt.Fprintf(&builder, "\n%s: %s\n", failure.Gate, failure.Summary)
		if failure.Detail != "" {
			fmt.Fprintf(&builder, "detail: %s\n", failure.Detail)
		}
		fmt.Fprintf(&builder, "remediation: %s\n", failure.Remediation)
		for _, scenario := range failure.AffectedScenarios {
			metadata := ""
			if scenario.Owner != "" {
				metadata += " owner=" + scenario.Owner
			}
			if len(scenario.Labels) > 0 {
				metadata += " labels=" + strings.Join(scenario.Labels, ",")
			}
			if scenario.SkipReason != "" {
				metadata += " skip_reason=" + scenario.SkipReason
			}
			if len(scenario.MetadataErrors) > 0 {
				metadata += " metadata_errors=" + strings.Join(scenario.MetadataErrors, ",")
			}
			fmt.Fprintf(&builder, "- %s (%s)%s\n", scenario.Name, scenario.ScenarioFile, metadata)
		}
	}
	return builder.String()
}

func renderIdentityScenarioSuiteGateFailureExplainMarkdown(report identityScenarioSuiteGateFailureExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Suite Gate Failures: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- suite_file: `%s`\n", report.SuiteFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("- gate_failures: `none`\n")
	}
	if len(report.Failures) == 0 {
		builder.WriteString("\nNo gate failures.\n")
		return builder.String()
	}
	builder.WriteString("\n## Failures\n\n")
	for _, failure := range report.Failures {
		fmt.Fprintf(&builder, "### `%s`\n\n", failure.Gate)
		fmt.Fprintf(&builder, "%s\n\n", failure.Summary)
		if failure.Detail != "" {
			fmt.Fprintf(&builder, "- detail: %s\n", failure.Detail)
		}
		fmt.Fprintf(&builder, "- remediation: %s\n", failure.Remediation)
		if len(failure.AffectedScenarios) > 0 {
			builder.WriteString("\n| Scenario | File | Owner | Labels | Selected | Skip Reason | Metadata Errors |\n")
			builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
			for _, scenario := range failure.AffectedScenarios {
				fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` | `%s` | `%t` | `%s` | `%s` |\n", markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Selected, markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
			}
		}
		builder.WriteString("\n")
	}
	return builder.String()
}

func formatIdentityScenarioSuiteGateFailureExplainReport(report identityScenarioSuiteGateFailureExplainReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteGateFailureExplainText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioSuiteGateFailureExplainMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-gate-failures supports --format text, json, or markdown")
	}
}

func renderIdentityScenarioMatrixGateFailureExplainText(report identityScenarioMatrixGateFailureExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario matrix gate failures: %s\n", report.Name)
	fmt.Fprintf(&builder, "matrix_file: %s\n", report.MatrixFile)
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d metadata_errors=%d\n", report.TotalCases, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) == 0 {
		builder.WriteString("gate_failures: none\n")
		return builder.String()
	}
	fmt.Fprintf(&builder, "gate_failures: %s\n\n", strings.Join(report.GateFailures, ", "))
	for _, failure := range report.Failures {
		fmt.Fprintf(&builder, "%s: %s\n", failure.Gate, failure.Summary)
		if failure.Detail != "" {
			fmt.Fprintf(&builder, "detail: %s\n", failure.Detail)
		}
		fmt.Fprintf(&builder, "remediation: %s\n", failure.Remediation)
		for _, scenario := range failure.AffectedScenarios {
			fmt.Fprintf(&builder, "- %s (%s) owner=%s labels=%s selected=%t", scenario.Name, scenario.ScenarioFile, scenario.Owner, strings.Join(scenario.Labels, ","), scenario.Selected)
			if scenario.SkipReason != "" {
				fmt.Fprintf(&builder, " skip_reason=%s", scenario.SkipReason)
			}
			if len(scenario.MetadataErrors) > 0 {
				fmt.Fprintf(&builder, " metadata_errors=%s", strings.Join(scenario.MetadataErrors, ","))
			}
			builder.WriteString("\n")
		}
		builder.WriteString("\n")
	}
	return builder.String()
}

func renderIdentityScenarioMatrixGateFailureExplainMarkdown(report identityScenarioMatrixGateFailureExplainReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Matrix Gate Failures: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- matrix_file: `%s`\n", report.MatrixFile)
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	fmt.Fprintf(&builder, "- total_cases: %d\n", report.TotalCases)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("- gate_failures: `none`\n")
	}
	builder.WriteString("\n")
	if len(report.Failures) == 0 {
		builder.WriteString("No gate failures.\n")
		return builder.String()
	}
	for _, failure := range report.Failures {
		fmt.Fprintf(&builder, "## `%s`\n\n", failure.Gate)
		fmt.Fprintf(&builder, "%s\n\n", failure.Summary)
		if failure.Detail != "" {
			fmt.Fprintf(&builder, "- detail: %s\n", failure.Detail)
		}
		fmt.Fprintf(&builder, "- remediation: %s\n", failure.Remediation)
		if len(failure.AffectedScenarios) > 0 {
			builder.WriteString("\n| Case | Location | Owner | Labels | Selected | Skip Reason | Metadata Errors |\n")
			builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
			for _, scenario := range failure.AffectedScenarios {
				fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` | `%s` | `%t` | `%s` | `%s` |\n", markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Selected, markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
			}
		}
		builder.WriteString("\n")
	}
	return builder.String()
}

func formatIdentityScenarioMatrixGateFailureExplainReport(report identityScenarioMatrixGateFailureExplainReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioMatrixGateFailureExplainText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioMatrixGateFailureExplainMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-matrix-gate-failures supports --format text, json, or markdown")
	}
}

func renderIdentityScenarioSuitePlanText(report identityScenarioSuiteRunPlanReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite plan: %s\n", report.Name)
	fmt.Fprintf(&builder, "suite_file: %s\n", report.SuiteFile)
	fmt.Fprintf(&builder, "plan_status: %s\n", report.PlanStatus)
	fmt.Fprintf(&builder, "dry_run: true\n")
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	if report.SelectedSuiteOutput != "" {
		fmt.Fprintf(&builder, "selected_suite_output: %s\n", report.SelectedSuiteOutput)
	}
	if report.BaselinePath != "" {
		fmt.Fprintf(&builder, "baseline_path: %s\n", report.BaselinePath)
	}
	if report.ArtifactPrefix != "" {
		fmt.Fprintf(&builder, "artifact_prefix: %s\n", report.ArtifactPrefix)
	}
	if report.WithLiveSuite {
		fmt.Fprintf(&builder, "with_live_suite: true\n")
	}
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d metadata_errors=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("gate_failures: none\n")
	}
	if len(report.Notes) > 0 {
		builder.WriteString("\nNotes:\n")
		for _, note := range report.Notes {
			fmt.Fprintf(&builder, "- %s\n", note)
		}
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\nNext commands:\n")
		for i, command := range report.NextCommands {
			fmt.Fprintf(&builder, "%d. %s\n", i+1, command)
		}
	}
	if len(report.BaselineRefreshCommands) > 0 {
		builder.WriteString("\nBaseline refresh commands:\n")
		builder.WriteString("# Review live results before committing refreshed baselines.\n")
		for i, command := range report.BaselineRefreshCommands {
			fmt.Fprintf(&builder, "%d. %s\n", i+1, command)
		}
	}
	if len(report.GateExplanation.Failures) > 0 {
		builder.WriteString("\nGate failures:\n")
		for _, failure := range report.GateExplanation.Failures {
			fmt.Fprintf(&builder, "- %s: %s remediation=%s\n", failure.Gate, failure.Summary, failure.Remediation)
		}
	}
	if len(report.Selection.Scenarios) > 0 {
		builder.WriteString("\nScenarios:\n")
		for _, scenario := range report.Selection.Scenarios {
			status := "SELECT"
			if len(scenario.MetadataErrors) > 0 {
				status = "ERROR"
			} else if !scenario.Selected {
				status = "SKIP"
			}
			fmt.Fprintf(&builder, "%-6s %s (%s)", status, scenario.Name, scenario.ScenarioFile)
			if scenario.Owner != "" {
				fmt.Fprintf(&builder, " owner=%s", scenario.Owner)
			}
			if len(scenario.Labels) > 0 {
				fmt.Fprintf(&builder, " labels=%s", strings.Join(scenario.Labels, ","))
			}
			if scenario.SkipReason != "" {
				fmt.Fprintf(&builder, " skip_reason=%s", scenario.SkipReason)
			}
			if len(scenario.MetadataErrors) > 0 {
				fmt.Fprintf(&builder, " metadata_errors=%s", strings.Join(scenario.MetadataErrors, ","))
			}
			builder.WriteString("\n")
		}
	}
	return builder.String()
}

func renderIdentityScenarioSuitePlanMarkdown(report identityScenarioSuiteRunPlanReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Suite Plan: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- suite_file: `%s`\n", report.SuiteFile)
	fmt.Fprintf(&builder, "- plan_status: `%s`\n", report.PlanStatus)
	fmt.Fprintf(&builder, "- dry_run: `true`\n")
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	if report.SelectedSuiteOutput != "" {
		fmt.Fprintf(&builder, "- selected_suite_output: `%s`\n", report.SelectedSuiteOutput)
	}
	if report.BaselinePath != "" {
		fmt.Fprintf(&builder, "- baseline_path: `%s`\n", report.BaselinePath)
	}
	if report.ArtifactPrefix != "" {
		fmt.Fprintf(&builder, "- artifact_prefix: `%s`\n", report.ArtifactPrefix)
	}
	if report.WithLiveSuite {
		fmt.Fprintf(&builder, "- with_live_suite: `true`\n")
	}
	fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("- gate_failures: `none`\n")
	}
	if len(report.Notes) > 0 {
		builder.WriteString("\n## Notes\n\n")
		for _, note := range report.Notes {
			fmt.Fprintf(&builder, "- %s\n", note)
		}
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\n## Next Commands\n\n")
		builder.WriteString("```sh\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "%s\n", command)
		}
		builder.WriteString("```\n")
	}
	if len(report.BaselineRefreshCommands) > 0 {
		builder.WriteString("\n## Baseline Refresh Commands\n\n")
		builder.WriteString("Review live results before committing refreshed baselines.\n\n")
		builder.WriteString("```sh\n")
		for _, command := range report.BaselineRefreshCommands {
			fmt.Fprintf(&builder, "%s\n", command)
		}
		builder.WriteString("```\n")
	}
	builder.WriteString("\n## Gate Failures\n\n")
	if len(report.GateExplanation.Failures) == 0 {
		builder.WriteString("No gate failures.\n")
	} else {
		for _, failure := range report.GateExplanation.Failures {
			fmt.Fprintf(&builder, "### `%s`\n\n", failure.Gate)
			fmt.Fprintf(&builder, "%s\n\n", failure.Summary)
			if failure.Detail != "" {
				fmt.Fprintf(&builder, "- detail: %s\n", failure.Detail)
			}
			fmt.Fprintf(&builder, "- remediation: %s\n", failure.Remediation)
			if len(failure.AffectedScenarios) > 0 {
				builder.WriteString("\n| Scenario | File | Owner | Labels | Selected | Skip Reason | Metadata Errors |\n")
				builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
				for _, scenario := range failure.AffectedScenarios {
					fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` | `%s` | `%t` | `%s` | `%s` |\n", markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Selected, markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
				}
			}
			builder.WriteString("\n")
		}
	}
	if len(report.Selection.Scenarios) > 0 {
		builder.WriteString("\n## Selection\n\n")
		builder.WriteString("| Status | Name | File | Owner | Labels | Skip Reason | Metadata Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, scenario := range report.Selection.Scenarios {
			status := "selected"
			if len(scenario.MetadataErrors) > 0 {
				status = "error"
			} else if !scenario.Selected {
				status = "skipped"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n", status, markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
		}
	}
	return builder.String()
}

func renderIdentityScenarioMatrixPlanText(report identityScenarioMatrixRunPlanReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario matrix plan: %s\n", report.Name)
	fmt.Fprintf(&builder, "matrix_file: %s\n", report.MatrixFile)
	fmt.Fprintf(&builder, "plan_status: %s\n", report.PlanStatus)
	fmt.Fprintf(&builder, "dry_run: true\n")
	fmt.Fprintf(&builder, "valid: %t\n", report.Valid)
	if report.SelectedSuiteOutput != "" {
		fmt.Fprintf(&builder, "selected_suite_output: %s\n", report.SelectedSuiteOutput)
	}
	if report.BaselinePath != "" {
		fmt.Fprintf(&builder, "baseline_path: %s\n", report.BaselinePath)
	}
	if report.SelectedSuiteBaselinePath != "" {
		fmt.Fprintf(&builder, "selected_suite_baseline_path: %s\n", report.SelectedSuiteBaselinePath)
	}
	if report.ScenarioDir != "" {
		fmt.Fprintf(&builder, "scenario_dir: %s\n", report.ScenarioDir)
	}
	if report.ArtifactPrefix != "" {
		fmt.Fprintf(&builder, "artifact_prefix: %s\n", report.ArtifactPrefix)
	}
	if report.WithLiveMatrix {
		fmt.Fprintf(&builder, "with_live_matrix: true\n")
	}
	if report.WithLiveSelectedSuite {
		fmt.Fprintf(&builder, "with_live_selected_suite: true\n")
	}
	fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d metadata_errors=%d\n", report.TotalCases, report.SelectedCount, report.SkippedCount, report.MetadataErrorCount)
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("gate_failures: none\n")
	}
	if len(report.Notes) > 0 {
		builder.WriteString("\nNotes:\n")
		for _, note := range report.Notes {
			fmt.Fprintf(&builder, "- %s\n", note)
		}
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\nNext commands:\n")
		for i, command := range report.NextCommands {
			fmt.Fprintf(&builder, "%d. %s\n", i+1, command)
		}
	}
	if len(report.BaselineRefreshCommands) > 0 {
		builder.WriteString("\nBaseline refresh commands:\n")
		builder.WriteString("# Review live results before committing refreshed baselines.\n")
		for i, command := range report.BaselineRefreshCommands {
			fmt.Fprintf(&builder, "%d. %s\n", i+1, command)
		}
	}
	if len(report.GateExplanation.Failures) > 0 {
		builder.WriteString("\nGate failures:\n")
		for _, failure := range report.GateExplanation.Failures {
			fmt.Fprintf(&builder, "- %s: %s remediation=%s\n", failure.Gate, failure.Summary, failure.Remediation)
		}
	}
	if len(report.Selection.Cases) > 0 {
		builder.WriteString("\nCases:\n")
		for _, matrixCase := range report.Selection.Cases {
			status := "SELECT"
			if len(matrixCase.MetadataErrors) > 0 {
				status = "ERROR"
			} else if !matrixCase.Selected {
				status = "SKIP"
			}
			fmt.Fprintf(&builder, "%-6s %s (%s)", status, matrixCase.Name, matrixCase.Selector)
			if matrixCase.Owner != "" {
				fmt.Fprintf(&builder, " owner=%s", matrixCase.Owner)
			}
			if len(matrixCase.Labels) > 0 {
				fmt.Fprintf(&builder, " labels=%s", strings.Join(matrixCase.Labels, ","))
			}
			if matrixCase.SkipReason != "" {
				fmt.Fprintf(&builder, " skip_reason=%s", matrixCase.SkipReason)
			}
			if len(matrixCase.MetadataErrors) > 0 {
				fmt.Fprintf(&builder, " metadata_errors=%s", strings.Join(matrixCase.MetadataErrors, ","))
			}
			builder.WriteString("\n")
		}
	}
	return builder.String()
}

func renderIdentityScenarioMatrixPlanMarkdown(report identityScenarioMatrixRunPlanReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Matrix Plan: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- matrix_file: `%s`\n", report.MatrixFile)
	fmt.Fprintf(&builder, "- plan_status: `%s`\n", report.PlanStatus)
	fmt.Fprintf(&builder, "- dry_run: `true`\n")
	fmt.Fprintf(&builder, "- valid: `%t`\n", report.Valid)
	if report.SelectedSuiteOutput != "" {
		fmt.Fprintf(&builder, "- selected_suite_output: `%s`\n", report.SelectedSuiteOutput)
	}
	if report.BaselinePath != "" {
		fmt.Fprintf(&builder, "- baseline_path: `%s`\n", report.BaselinePath)
	}
	if report.SelectedSuiteBaselinePath != "" {
		fmt.Fprintf(&builder, "- selected_suite_baseline_path: `%s`\n", report.SelectedSuiteBaselinePath)
	}
	if report.ScenarioDir != "" {
		fmt.Fprintf(&builder, "- scenario_dir: `%s`\n", report.ScenarioDir)
	}
	if report.ArtifactPrefix != "" {
		fmt.Fprintf(&builder, "- artifact_prefix: `%s`\n", report.ArtifactPrefix)
	}
	if report.WithLiveMatrix {
		fmt.Fprintf(&builder, "- with_live_matrix: `true`\n")
	}
	if report.WithLiveSelectedSuite {
		fmt.Fprintf(&builder, "- with_live_selected_suite: `true`\n")
	}
	fmt.Fprintf(&builder, "- total_cases: %d\n", report.TotalCases)
	fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
	fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	if report.MetadataErrorCount > 0 {
		fmt.Fprintf(&builder, "- metadata_error_count: %d\n", report.MetadataErrorCount)
	}
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	} else {
		builder.WriteString("- gate_failures: `none`\n")
	}
	if len(report.Notes) > 0 {
		builder.WriteString("\n## Notes\n\n")
		for _, note := range report.Notes {
			fmt.Fprintf(&builder, "- %s\n", note)
		}
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\n## Next Commands\n\n")
		builder.WriteString("```sh\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "%s\n", command)
		}
		builder.WriteString("```\n")
	}
	if len(report.BaselineRefreshCommands) > 0 {
		builder.WriteString("\n## Baseline Refresh Commands\n\n")
		builder.WriteString("Review live results before committing refreshed baselines.\n\n")
		builder.WriteString("```sh\n")
		for _, command := range report.BaselineRefreshCommands {
			fmt.Fprintf(&builder, "%s\n", command)
		}
		builder.WriteString("```\n")
	}
	builder.WriteString("\n## Gate Failures\n\n")
	if len(report.GateExplanation.Failures) == 0 {
		builder.WriteString("No gate failures.\n")
	} else {
		for _, failure := range report.GateExplanation.Failures {
			fmt.Fprintf(&builder, "### `%s`\n\n", failure.Gate)
			fmt.Fprintf(&builder, "%s\n\n", failure.Summary)
			if failure.Detail != "" {
				fmt.Fprintf(&builder, "- detail: %s\n", failure.Detail)
			}
			fmt.Fprintf(&builder, "- remediation: %s\n", failure.Remediation)
			if len(failure.AffectedScenarios) > 0 {
				builder.WriteString("\n| Case | Location | Owner | Labels | Selected | Skip Reason | Metadata Errors |\n")
				builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
				for _, scenario := range failure.AffectedScenarios {
					fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` | `%s` | `%t` | `%s` | `%s` |\n", markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Selected, markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
				}
			}
			builder.WriteString("\n")
		}
	}
	if len(report.Selection.Cases) > 0 {
		builder.WriteString("\n## Selection\n\n")
		builder.WriteString("| Status | Selector | Name | Owner | Labels | Skip Reason | Metadata Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, matrixCase := range report.Selection.Cases {
			status := "selected"
			if len(matrixCase.MetadataErrors) > 0 {
				status = "error"
			} else if !matrixCase.Selected {
				status = "skipped"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n", status, markdownEscapeTableCell(matrixCase.Selector), markdownEscapeTableCell(matrixCase.Name), markdownEscapeTableCell(matrixCase.Owner), markdownEscapeTableCell(strings.Join(matrixCase.Labels, ", ")), markdownEscapeTableCell(matrixCase.SkipReason), markdownEscapeTableCell(strings.Join(matrixCase.MetadataErrors, ", ")))
		}
	}
	return builder.String()
}

func formatIdentityScenarioSuitePlanReport(report identityScenarioSuiteRunPlanReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuitePlanText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioSuitePlanMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario plan-suite supports --format text, json, or markdown")
	}
}

func formatIdentityScenarioMatrixPlanReport(report identityScenarioMatrixRunPlanReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioMatrixPlanText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown":
		return []byte(renderIdentityScenarioMatrixPlanMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario plan-matrix supports --format text, json, or markdown")
	}
}

func printIdentityScenarioSuiteSelectionReportFormatted(report identityScenarioSuiteSelectionReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteSelectionReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite selection"); err != nil {
		return err
	}
	if !report.Valid {
		return fmt.Errorf("identity-scenario suite selection failed")
	}
	return nil
}

func printIdentityScenarioMatrixSelectionReportFormatted(report identityScenarioMatrixSelectionReport, format, outputPath string) error {
	data, err := formatIdentityScenarioMatrixSelectionReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario matrix selection")
}

func printIdentityScenarioMatrixCaseExplainReportFormatted(report identityScenarioMatrixCaseExplainReport, format, outputPath string) error {
	data, err := formatIdentityScenarioMatrixCaseExplainReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario matrix case explanation")
}

func printIdentityScenarioSuiteSelectionExplainReportFormatted(report identityScenarioSuiteSelectionExplainReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteSelectionExplainReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite selection explanation"); err != nil {
		return err
	}
	if !report.Valid {
		return fmt.Errorf("identity-scenario suite selection explanation failed")
	}
	return nil
}

func printIdentityScenarioSuiteGateFailureExplainReportFormatted(report identityScenarioSuiteGateFailureExplainReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteGateFailureExplainReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite gate failure explanation")
}

func printIdentityScenarioMatrixGateFailureExplainReportFormatted(report identityScenarioMatrixGateFailureExplainReport, format, outputPath string) error {
	data, err := formatIdentityScenarioMatrixGateFailureExplainReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario matrix gate failure explanation")
}

func printIdentityScenarioSuitePlanReportFormatted(report identityScenarioSuiteRunPlanReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuitePlanReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite plan")
}

func printIdentityScenarioMatrixPlanReportFormatted(report identityScenarioMatrixRunPlanReport, format, outputPath string) error {
	data, err := formatIdentityScenarioMatrixPlanReport(report, format)
	if err != nil {
		return err
	}
	return writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario matrix plan")
}

func printIdentityScenarioValidationReport(report identityScenarioValidationReport) error {
	fmt.Print(renderIdentityScenarioValidationText(report))
	if !report.Valid {
		return fmt.Errorf("identity-scenario validation failed")
	}
	return nil
}

func printIdentityScenarioValidationReportFormatted(report identityScenarioValidationReport, format, outputPath string) error {
	data, err := formatIdentityScenarioValidationReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario validation"); err != nil {
		return err
	}
	if !report.Valid {
		return fmt.Errorf("identity-scenario validation failed")
	}
	return nil
}

func printIdentityScenarioSuiteValidationReport(report identityScenarioSuiteValidationReport) error {
	fmt.Print(renderIdentityScenarioSuiteValidationText(report))
	if !report.Valid {
		return fmt.Errorf("identity-scenario suite validation failed")
	}
	return nil
}

func printIdentityScenarioMatrixValidationReport(report identityScenarioSuiteValidationReport) error {
	report.Kind = "matrix"
	fmt.Print(renderIdentityScenarioSuiteValidationText(report))
	if !report.Valid {
		return fmt.Errorf("identity-scenario matrix validation failed")
	}
	return nil
}

func printIdentityScenarioSuiteValidationReportFormatted(report identityScenarioSuiteValidationReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteValidationReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite validation"); err != nil {
		return err
	}
	if !report.Valid {
		return fmt.Errorf("identity-scenario suite validation failed")
	}
	return nil
}

func printIdentityScenarioMatrixValidationReportFormatted(report identityScenarioSuiteValidationReport, format, outputPath string) error {
	report.Kind = "matrix"
	data, err := formatIdentityScenarioSuiteValidationReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario matrix validation"); err != nil {
		return err
	}
	if !report.Valid {
		return fmt.Errorf("identity-scenario matrix validation failed")
	}
	return nil
}

func identityScenarioSuiteNormalizeLabels(labels []string) []string {
	normalized := make([]string, 0, len(labels))
	seen := make(map[string]struct{}, len(labels))
	for _, label := range labels {
		trimmed := strings.TrimSpace(label)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, trimmed)
	}
	return normalized
}

func identityScenarioSuiteMergeLabels(values ...[]string) []string {
	var merged []string
	for _, labels := range values {
		merged = append(merged, labels...)
	}
	return identityScenarioSuiteNormalizeLabels(merged)
}

func loadIdentityScenarioSuiteSpec(path string) (identityScenarioSuiteSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSuiteSpec{}, fmt.Errorf("failed to read suite file: %w", err)
	}
	var spec identityScenarioSuiteSpec
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &spec); err != nil {
			return identityScenarioSuiteSpec{}, fmt.Errorf("failed to parse suite json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return identityScenarioSuiteSpec{}, fmt.Errorf("failed to parse suite file: %w", err)
		}
	}
	spec.Labels = identityScenarioSuiteNormalizeLabels(spec.Labels)
	for i, scenario := range spec.Scenarios {
		trimmed := strings.TrimSpace(scenario.Path)
		if trimmed == "" {
			continue
		}
		if !filepath.IsAbs(trimmed) {
			trimmed = filepath.Join(filepath.Dir(path), trimmed)
		}
		spec.Scenarios[i].Path = trimmed
		spec.Scenarios[i].Owner = strings.TrimSpace(scenario.Owner)
		spec.Scenarios[i].Labels = identityScenarioSuiteNormalizeLabels(scenario.Labels)
	}
	return spec, nil
}

func loadIdentityScenarioSuiteDiffPackSpec(path string) (identityScenarioSuiteDiffPackSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSuiteDiffPackSpec{}, fmt.Errorf("failed to read suite diff pack file: %w", err)
	}
	var spec identityScenarioSuiteDiffPackSpec
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &spec); err != nil {
			return identityScenarioSuiteDiffPackSpec{}, fmt.Errorf("failed to parse suite diff pack json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return identityScenarioSuiteDiffPackSpec{}, fmt.Errorf("failed to parse suite diff pack file: %w", err)
		}
	}
	resolve := func(value string) string {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || filepath.IsAbs(trimmed) {
			return trimmed
		}
		return filepath.Join(filepath.Dir(path), trimmed)
	}
	for i := range spec.Cases {
		spec.Cases[i].LeftSuite = resolve(spec.Cases[i].LeftSuite)
		spec.Cases[i].RightSuite = resolve(spec.Cases[i].RightSuite)
	}
	return spec, nil
}

func runIdentityScenario(spec identityScenarioSpec, scenarioFile string, timeout time.Duration) (identityScenarioRunReport, error) {
	if strings.TrimSpace(spec.Provider) == "" {
		return identityScenarioRunReport{}, fmt.Errorf("scenario provider is required")
	}
	cfg, source, err := loadConfigForIdentityProviderTest(spec.Config)
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	sampleClaims := spec.SampleClaims
	if sampleClaims == nil && strings.TrimSpace(spec.SampleClaimsFile) != "" {
		sampleClaims, err = loadSampleClaimsMap(spec.SampleClaimsFile)
		if err != nil {
			return identityScenarioRunReport{}, err
		}
	}
	compareSampleClaims := spec.CompareSampleClaims
	if compareSampleClaims == nil && strings.TrimSpace(spec.CompareSampleClaimsFile) != "" {
		compareSampleClaims, err = loadSampleClaimsMap(spec.CompareSampleClaimsFile)
		if err != nil {
			return identityScenarioRunReport{}, err
		}
	}
	bearerToken, err := readSampleBearerToken(simulatePrincipalInput{
		BearerToken:     spec.BearerToken,
		BearerTokenFile: spec.BearerTokenFile,
	})
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	compareBearerToken, err := readSampleBearerToken(simulatePrincipalInput{
		BearerToken:     spec.CompareBearerToken,
		BearerTokenFile: spec.CompareBearerTokenFile,
	})
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	if strings.TrimSpace(bearerToken) != "" && strings.TrimSpace(spec.Route.Path) == "" {
		return identityScenarioRunReport{}, fmt.Errorf("scenario bearer_token requires route.path")
	}
	if strings.TrimSpace(compareBearerToken) != "" && strings.TrimSpace(spec.Route.Path) == "" && strings.TrimSpace(spec.CompareRoute.Path) == "" {
		return identityScenarioRunReport{}, fmt.Errorf("scenario compare_bearer_token requires route.path or compareRoute.path")
	}
	routeHeaders, err := parseSimulateHeaders(spec.Route.Headers)
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	compareRouteHeaders, err := parseSimulateHeaders(spec.CompareRoute.Headers)
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	report, err := inspectIdentityProvider(
		cfg,
		spec.Provider,
		source,
		spec.ClaimMap,
		spec.SampleClaimsFile,
		sampleClaims,
		bearerToken,
		spec.LiveTokenIntrospection,
		spec.CompareClaimMap,
		spec.CompareSampleClaimsFile,
		compareSampleClaims,
		compareBearerToken,
		spec.CompareLiveTokenIntrospection,
		spec.AuthorizationPolicy,
		spec.Route.Path,
		spec.Route.Method,
		routeHeaders,
		spec.Route.BucketKey,
		spec.CompareRoute.Path,
		spec.CompareRoute.Method,
		compareRouteHeaders,
		spec.CompareRoute.BucketKey,
		spec.LDAPUsername,
		spec.LDAPPasswordRef,
		timeout,
	)
	if err != nil {
		return identityScenarioRunReport{}, err
	}
	results := evaluateIdentityScenarioExpectations(report, spec.Expect)
	runReport := identityScenarioRunReport{
		Name:               strings.TrimSpace(spec.Name),
		Description:        strings.TrimSpace(spec.Description),
		ScenarioFile:       scenarioFile,
		Config:             strings.TrimSpace(spec.Config),
		Owner:              strings.TrimSpace(spec.Owner),
		Labels:             identityScenarioSuiteNormalizeLabels(spec.Labels),
		Source:             source,
		Provider:           strings.TrimSpace(spec.Provider),
		ExpectationResults: results,
		Report:             report,
	}
	if runReport.Name == "" {
		runReport.Name = strings.TrimSuffix(filepath.Base(scenarioFile), filepath.Ext(scenarioFile))
	}
	runReport.Success = report.Success
	for _, result := range results {
		if result.Success {
			runReport.Passed++
			continue
		}
		runReport.Failed++
		runReport.Success = false
	}
	return runReport, nil
}

func runIdentityScenarioMatrix(spec identityScenarioMatrixSpec, matrixFile string, timeout time.Duration) (identityScenarioSuiteRunReport, error) {
	return runIdentityScenarioMatrixWithOptions(spec, matrixFile, timeout, identityScenarioMatrixRunOptions{})
}

func runIdentityScenarioMatrixWithOptions(spec identityScenarioMatrixSpec, matrixFile string, timeout time.Duration, options identityScenarioMatrixRunOptions) (identityScenarioSuiteRunReport, error) {
	if len(spec.Cases) == 0 {
		return identityScenarioSuiteRunReport{}, fmt.Errorf("identity scenario matrix cases are required")
	}
	selection, err := identityScenarioMatrixSelectionFromSpec(spec, matrixFile, identityScenarioMatrixSelectionOptions{
		CaseSelectors: options.CaseSelectors,
		Governance:    options.Governance,
	})
	if err != nil {
		return identityScenarioSuiteRunReport{}, err
	}
	report := identityScenarioSuiteRunReport{
		Name:                strings.TrimSpace(spec.Name),
		Description:         strings.TrimSpace(spec.Description),
		SuiteFile:           matrixFile,
		Owner:               strings.TrimSpace(spec.Defaults.Owner),
		Labels:              identityScenarioSuiteNormalizeLabels(spec.Defaults.Labels),
		Success:             selection.Valid,
		TotalScenarios:      len(spec.Cases),
		SelectedCount:       selection.SelectedCount,
		SkippedCount:        selection.SkippedCount,
		MinSelected:         selection.MinSelected,
		StrictCI:            selection.StrictCI,
		AdoptionCI:          selection.AdoptionCI,
		FailOnSkipped:       selection.FailOnSkipped,
		MaxSkipped:          selection.MaxSkipped,
		SkippedGateFailed:   selection.SkippedGateFailed,
		SkippedBudgetFailed: selection.SkippedBudgetFailed,
		RequireOwner:        selection.RequireOwner,
		OwnerFilters:        selection.OwnerFilters,
		IncludeLabels:       selection.IncludeLabels,
		ExcludeLabels:       selection.ExcludeLabels,
		GateFailures:        append([]string(nil), selection.GateFailures...),
		Scenarios:           make([]identityScenarioRunReport, 0, len(selection.Cases)),
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(matrixFile), filepath.Ext(matrixFile))
	}
	for index, matrixCase := range spec.Cases {
		selectionCase := selection.Cases[index]
		if !selectionCase.Selected {
			report.Scenarios = append(report.Scenarios, identityScenarioMatrixSkippedRunReport(selectionCase, matrixFile))
			continue
		}
		if len(selectionCase.MetadataErrors) > 0 {
			report.Failed++
			report.ScenarioCount++
			report.Success = false
			report.Scenarios = append(report.Scenarios, identityScenarioMatrixMetadataErrorRunReport(selectionCase, matrixFile))
			continue
		}
		scenario := identityScenarioScenarioFromMatrixCase(spec, matrixCase, index)
		scenarioReport, err := runIdentityScenario(scenario, identityScenarioMatrixCaseLocation(matrixFile, index), timeout)
		if err != nil {
			return identityScenarioSuiteRunReport{}, err
		}
		scenarioReport.Selected = true
		report.Scenarios = append(report.Scenarios, scenarioReport)
		report.ScenarioCount++
		if scenarioReport.Success {
			report.Passed++
			continue
		}
		report.Failed++
		report.Success = false
	}
	return report, nil
}

func identityScenarioMatrixSkippedRunReport(matrixCase identityScenarioMatrixSelectionCaseReport, matrixFile string) identityScenarioRunReport {
	return identityScenarioRunReport{
		Name:         matrixCase.Name,
		ScenarioFile: identityScenarioMatrixCaseLocation(matrixFile, matrixCase.Index),
		Owner:        matrixCase.Owner,
		Labels:       matrixCase.Labels,
		SkipReason:   matrixCase.SkipReason,
		Success:      true,
	}
}

func identityScenarioMatrixMetadataErrorRunReport(matrixCase identityScenarioMatrixSelectionCaseReport, matrixFile string) identityScenarioRunReport {
	return identityScenarioRunReport{
		Name:           matrixCase.Name,
		ScenarioFile:   identityScenarioMatrixCaseLocation(matrixFile, matrixCase.Index),
		Owner:          matrixCase.Owner,
		Labels:         matrixCase.Labels,
		Selected:       true,
		MetadataErrors: append([]string(nil), matrixCase.MetadataErrors...),
		Success:        false,
	}
}

func selectIdentityScenarioMatrixCases(spec identityScenarioMatrixSpec, selectors []string) (map[int]struct{}, error) {
	selected := make(map[int]struct{}, len(spec.Cases))
	if len(selectors) == 0 {
		for index := range spec.Cases {
			selected[index] = struct{}{}
		}
		return selected, nil
	}
	matchCounts := make(map[string]int, len(selectors))
	for index, matrixCase := range spec.Cases {
		effective := identityScenarioMatrixMergeCase(spec.Defaults, matrixCase)
		for _, selector := range selectors {
			if !identityScenarioMatrixCaseMatchesSelector(index, effective, selector) {
				continue
			}
			selected[index] = struct{}{}
			matchCounts[selector]++
		}
	}
	for _, selector := range selectors {
		switch matchCounts[selector] {
		case 0:
			return nil, fmt.Errorf("matrix case selector %q did not match any case", selector)
		case 1:
		default:
			return nil, fmt.Errorf("matrix case selector %q matched more than one case; use cases[index] or #index", selector)
		}
	}
	return selected, nil
}

func identityScenarioMatrixCaseMatchesSelector(index int, matrixCase identityScenarioMatrixCaseSpec, selector string) bool {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return false
	}
	if strings.EqualFold(selector, fmt.Sprintf("cases[%d]", index)) || strings.EqualFold(selector, fmt.Sprintf("#%d", index)) {
		return true
	}
	if parsed, err := strconv.Atoi(selector); err == nil && parsed == index {
		return true
	}
	effectiveName := identityScenarioMatrixCaseDisplayName(matrixCase, index)
	candidates := []string{
		effectiveName,
		strings.TrimSpace(matrixCase.Subject),
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if strings.EqualFold(selector, candidate) {
			return true
		}
	}
	return false
}

func identityScenarioMatrixCaseLocation(matrixFile string, index int) string {
	return fmt.Sprintf("%s#cases[%d]", matrixFile, index)
}

func identityScenarioScenarioFromMatrixCase(spec identityScenarioMatrixSpec, matrixCase identityScenarioMatrixCaseSpec, index int) identityScenarioSpec {
	effective := identityScenarioMatrixMergeCase(spec.Defaults, matrixCase)
	return identityScenarioSpec{
		Name:                identityScenarioMatrixCaseDisplayName(effective, index),
		Description:         strings.TrimSpace(effective.Description),
		Owner:               strings.TrimSpace(effective.Owner),
		Labels:              identityScenarioSuiteNormalizeLabels(effective.Labels),
		Config:              strings.TrimSpace(spec.Config),
		Provider:            strings.TrimSpace(spec.Provider),
		ClaimMap:            strings.TrimSpace(spec.ClaimMap),
		SampleClaims:        identityScenarioClaimsFromMatrixCase(effective),
		AuthorizationPolicy: strings.TrimSpace(spec.AuthorizationPolicy),
		Route:               spec.Route,
		Expect:              effective.Expect,
	}
}

func identityScenarioMatrixCaseDisplayName(matrixCase identityScenarioMatrixCaseSpec, index int) string {
	name := strings.TrimSpace(matrixCase.Name)
	if name == "" {
		name = fmt.Sprintf("case-%d", index+1)
	}
	return name
}

func identityScenarioMatrixMergeCase(defaults, matrixCase identityScenarioMatrixCaseSpec) identityScenarioMatrixCaseSpec {
	merged := defaults
	merged.Name = ""
	if strings.TrimSpace(matrixCase.Name) != "" {
		merged.Name = matrixCase.Name
	}
	if strings.TrimSpace(matrixCase.Description) != "" {
		merged.Description = matrixCase.Description
	}
	if strings.TrimSpace(matrixCase.Owner) != "" {
		merged.Owner = matrixCase.Owner
	}
	merged.Labels = identityScenarioSuiteMergeLabels(defaults.Labels, matrixCase.Labels)
	if strings.TrimSpace(matrixCase.Subject) != "" {
		merged.Subject = matrixCase.Subject
	}
	if strings.TrimSpace(matrixCase.UserID) != "" {
		merged.UserID = matrixCase.UserID
	}
	if strings.TrimSpace(matrixCase.Username) != "" {
		merged.Username = matrixCase.Username
	}
	if strings.TrimSpace(matrixCase.Email) != "" {
		merged.Email = matrixCase.Email
	}
	if strings.TrimSpace(matrixCase.ClientID) != "" {
		merged.ClientID = matrixCase.ClientID
	}
	if strings.TrimSpace(matrixCase.Issuer) != "" {
		merged.Issuer = matrixCase.Issuer
	}
	if strings.TrimSpace(matrixCase.Tenant) != "" {
		merged.Tenant = matrixCase.Tenant
	}
	if len(matrixCase.Audience) > 0 {
		merged.Audience = append([]string(nil), matrixCase.Audience...)
	}
	if len(matrixCase.Roles) > 0 {
		merged.Roles = append([]string(nil), matrixCase.Roles...)
	}
	if len(matrixCase.Groups) > 0 {
		merged.Groups = append([]string(nil), matrixCase.Groups...)
	}
	if len(matrixCase.Scopes) > 0 {
		merged.Scopes = append([]string(nil), matrixCase.Scopes...)
	}
	merged.Claims = mergeIdentityScenarioMatrixClaims(defaults.Claims, matrixCase.Claims)
	merged.Expect = mergeIdentityScenarioMatrixExpect(defaults.Expect, matrixCase.Expect)
	return merged
}

func mergeIdentityScenarioMatrixClaims(defaults, overrides map[string]interface{}) map[string]interface{} {
	merged := cloneIdentityScenarioClaims(defaults)
	for key, value := range overrides {
		merged[key] = value
	}
	return merged
}

func cloneIdentityScenarioClaims(values map[string]interface{}) map[string]interface{} {
	if len(values) == 0 {
		return map[string]interface{}{}
	}
	cloned := make(map[string]interface{}, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

func mergeIdentityScenarioMatrixExpect(defaults, overrides identityScenarioExpectations) identityScenarioExpectations {
	merged := defaults
	if strings.TrimSpace(overrides.NormalizedSubject) != "" {
		merged.NormalizedSubject = overrides.NormalizedSubject
	}
	if strings.TrimSpace(overrides.ComparedNormalizedSubject) != "" {
		merged.ComparedNormalizedSubject = overrides.ComparedNormalizedSubject
	}
	if strings.TrimSpace(overrides.LDAPBindSubject) != "" {
		merged.LDAPBindSubject = overrides.LDAPBindSubject
	}
	if len(overrides.LDAPBindGroupsAll) > 0 {
		merged.LDAPBindGroupsAll = append([]string(nil), overrides.LDAPBindGroupsAll...)
	}
	if len(overrides.LDAPBindRolesAll) > 0 {
		merged.LDAPBindRolesAll = append([]string(nil), overrides.LDAPBindRolesAll...)
	}
	if overrides.AuthorizationAllowed != nil {
		value := *overrides.AuthorizationAllowed
		merged.AuthorizationAllowed = &value
	}
	if overrides.ComparedAuthorizationAllowed != nil {
		value := *overrides.ComparedAuthorizationAllowed
		merged.ComparedAuthorizationAllowed = &value
	}
	if overrides.RouteMatched != nil {
		value := *overrides.RouteMatched
		merged.RouteMatched = &value
	}
	if overrides.ComparedRouteMatched != nil {
		value := *overrides.ComparedRouteMatched
		merged.ComparedRouteMatched = &value
	}
	if strings.TrimSpace(overrides.RouteAccessOutcome) != "" {
		merged.RouteAccessOutcome = overrides.RouteAccessOutcome
	}
	if strings.TrimSpace(overrides.ComparedRouteAccessOutcome) != "" {
		merged.ComparedRouteAccessOutcome = overrides.ComparedRouteAccessOutcome
	}
	if len(overrides.ProjectedHeaders) > 0 {
		merged.ProjectedHeaders = cloneStringMap(overrides.ProjectedHeaders)
	}
	if len(overrides.ComparedProjectedHeaders) > 0 {
		merged.ComparedProjectedHeaders = cloneStringMap(overrides.ComparedProjectedHeaders)
	}
	if strings.TrimSpace(overrides.SelectedBackendHost) != "" {
		merged.SelectedBackendHost = overrides.SelectedBackendHost
	}
	if strings.TrimSpace(overrides.ComparedSelectedBackendHost) != "" {
		merged.ComparedSelectedBackendHost = overrides.ComparedSelectedBackendHost
	}
	return merged
}

func identityScenarioClaimsFromMatrixCase(matrixCase identityScenarioMatrixCaseSpec) map[string]interface{} {
	claims := cloneIdentityScenarioClaims(matrixCase.Claims)
	setClaimIfNotEmpty(claims, "sub", matrixCase.Subject)
	setClaimIfNotEmpty(claims, "user_id", matrixCase.UserID)
	setClaimIfNotEmpty(claims, "username", matrixCase.Username)
	setClaimIfNotEmpty(claims, "email", matrixCase.Email)
	setClaimIfNotEmpty(claims, "client_id", matrixCase.ClientID)
	setClaimIfNotEmpty(claims, "iss", matrixCase.Issuer)
	if strings.TrimSpace(matrixCase.Tenant) != "" {
		claims["tenant"] = strings.TrimSpace(matrixCase.Tenant)
		claims["tenant_id"] = strings.TrimSpace(matrixCase.Tenant)
	}
	if len(matrixCase.Audience) > 0 {
		claims["aud"] = append([]string(nil), matrixCase.Audience...)
	}
	if len(matrixCase.Roles) > 0 {
		roles := append([]string(nil), matrixCase.Roles...)
		claims["roles"] = roles
		if _, exists := claims["realm_access"]; !exists {
			claims["realm_access"] = map[string]interface{}{"roles": roles}
		}
	}
	if len(matrixCase.Groups) > 0 {
		claims["groups"] = append([]string(nil), matrixCase.Groups...)
	}
	if len(matrixCase.Scopes) > 0 {
		scopes := append([]string(nil), matrixCase.Scopes...)
		claims["scopes"] = scopes
		claims["scope"] = strings.Join(scopes, " ")
	}
	return claims
}

func setClaimIfNotEmpty(claims map[string]interface{}, key, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	claims[key] = strings.TrimSpace(value)
}

func runIdentityScenarioSuite(spec identityScenarioSuiteSpec, suiteFile string, timeout time.Duration) (identityScenarioSuiteRunReport, error) {
	return runIdentityScenarioSuiteWithOptions(spec, suiteFile, timeout, identityScenarioSuiteValidationGovernanceOptions{})
}

func runIdentityScenarioSuiteWithOptions(spec identityScenarioSuiteSpec, suiteFile string, timeout time.Duration, options identityScenarioSuiteValidationGovernanceOptions) (identityScenarioSuiteRunReport, error) {
	if len(spec.Scenarios) == 0 {
		return identityScenarioSuiteRunReport{}, fmt.Errorf("suite scenarios are required")
	}
	options.Owners = identityScenarioSuiteNormalizeLabels(options.Owners)
	options.IncludeLabels = identityScenarioSuiteNormalizeLabels(options.IncludeLabels)
	options.ExcludeLabels = identityScenarioSuiteNormalizeLabels(options.ExcludeLabels)
	report := identityScenarioSuiteRunReport{
		Name:           strings.TrimSpace(spec.Name),
		Description:    strings.TrimSpace(spec.Description),
		SuiteFile:      suiteFile,
		Owner:          strings.TrimSpace(spec.Owner),
		Labels:         identityScenarioSuiteNormalizeLabels(spec.Labels),
		Success:        true,
		TotalScenarios: len(spec.Scenarios),
		RequireOwner:   options.RequireOwner,
		StrictCI:       options.StrictCI,
		AdoptionCI:     options.AdoptionCI,
		FailOnSkipped:  options.FailOnSkipped,
		OwnerFilters:   options.Owners,
		IncludeLabels:  options.IncludeLabels,
		ExcludeLabels:  options.ExcludeLabels,
		Scenarios:      make([]identityScenarioRunReport, 0, len(spec.Scenarios)),
	}
	if options.MinSelected > 0 {
		report.MinSelected = options.MinSelected
	}
	if options.MaxSkipped != nil {
		maxSkipped := *options.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(suiteFile), filepath.Ext(suiteFile))
	}
	for _, scenario := range spec.Scenarios {
		trimmed := strings.TrimSpace(scenario.Path)
		if trimmed == "" {
			continue
		}
		owner := strings.TrimSpace(scenario.Owner)
		if owner == "" {
			owner = report.Owner
		}
		labels := identityScenarioSuiteMergeLabels(report.Labels, scenario.Labels)
		selected, skipReason := shouldValidateIdentityScenarioSuiteScenario(owner, labels, options)
		if !selected {
			report.SkippedCount++
			report.Scenarios = append(report.Scenarios, identityScenarioSkippedRunReport(scenario, trimmed, owner, labels, skipReason))
			continue
		}
		report.SelectedCount++
		if options.RequireOwner && strings.TrimSpace(owner) == "" {
			report.Success = false
			report.Failed++
			report.ScenarioCount++
			report.Scenarios = append(report.Scenarios, identityScenarioMetadataErrorRunReport(scenario, trimmed, owner, labels, "owner_required"))
			continue
		}
		scenarioSpec, err := loadIdentityScenarioSpec(trimmed)
		if err != nil {
			return identityScenarioSuiteRunReport{}, err
		}
		scenarioReport, err := runIdentityScenario(scenarioSpec, trimmed, timeout)
		if err != nil {
			return identityScenarioSuiteRunReport{}, err
		}
		scenarioReport.Owner = owner
		scenarioReport.Labels = labels
		scenarioReport.Selected = true
		report.Scenarios = append(report.Scenarios, scenarioReport)
		report.ScenarioCount++
		if scenarioReport.Success {
			report.Passed++
		} else {
			report.Failed++
			report.Success = false
		}
	}
	if options.MinSelected > 0 && report.SelectedCount < options.MinSelected {
		report.Success = false
		report.GateFailures = append(report.GateFailures, "min_selected")
	}
	if options.FailOnSkipped && report.SkippedCount > 0 {
		report.Success = false
		report.SkippedGateFailed = true
		report.GateFailures = append(report.GateFailures, "fail_on_skipped")
	}
	if options.MaxSkipped != nil && report.SkippedCount > *options.MaxSkipped {
		report.Success = false
		report.SkippedBudgetFailed = true
		report.GateFailures = append(report.GateFailures, "max_skipped")
	}
	return report, nil
}

func identityScenarioSkippedRunReport(scenario identityScenarioSuiteScenarioSpec, scenarioPath, owner string, labels []string, skipReason string) identityScenarioRunReport {
	return identityScenarioRunReport{
		Name:         identityScenarioSuiteScenarioDisplayName(scenario, scenarioPath),
		ScenarioFile: scenarioPath,
		Owner:        owner,
		Labels:       labels,
		SkipReason:   skipReason,
		Success:      true,
	}
}

func identityScenarioMetadataErrorRunReport(scenario identityScenarioSuiteScenarioSpec, scenarioPath, owner string, labels []string, metadataError string) identityScenarioRunReport {
	return identityScenarioRunReport{
		Name:           identityScenarioSuiteScenarioDisplayName(scenario, scenarioPath),
		ScenarioFile:   scenarioPath,
		Owner:          owner,
		Labels:         labels,
		Selected:       true,
		MetadataErrors: []string{metadataError},
		Success:        false,
	}
}

func identityScenarioSuiteScenarioDisplayName(scenario identityScenarioSuiteScenarioSpec, scenarioPath string) string {
	name := strings.TrimSpace(scenario.Name)
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(scenarioPath), filepath.Ext(scenarioPath))
	}
	return name
}

func loadIdentityScenarioSuiteBaseline(path string) (identityScenarioSuiteBaseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSuiteBaseline{}, fmt.Errorf("failed to read suite baseline file: %w", err)
	}
	var baseline identityScenarioSuiteBaseline
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteBaseline{}, fmt.Errorf("failed to parse suite baseline json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteBaseline{}, fmt.Errorf("failed to parse suite baseline file: %w", err)
		}
	}
	return baseline, nil
}

func writeIdentityScenarioSuiteBaseline(path string, report identityScenarioSuiteRunReport) error {
	baseline := identityScenarioSuiteBaseline{
		Name:      report.Name,
		SuiteFile: report.SuiteFile,
		Scenarios: append([]identityScenarioRunReport(nil), report.Scenarios...),
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		data, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0644)
	}
	data, err := yaml.Marshal(baseline)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func loadIdentityScenarioMatrixBaseline(path string) (identityScenarioSuiteBaseline, error) {
	return loadIdentityScenarioSuiteBaseline(path)
}

func writeIdentityScenarioMatrixBaseline(path string, report identityScenarioSuiteRunReport) error {
	return writeIdentityScenarioSuiteBaseline(path, identityScenarioMatrixSelectedRunReport(report))
}

func diffIdentityScenarioMatrixBaseline(report identityScenarioSuiteRunReport, baseline identityScenarioSuiteBaseline) []identityScenarioDiffEntry {
	ignoreMissingExpected := report.TotalScenarios > 0 && report.SelectedCount > 0 && report.SelectedCount < report.TotalScenarios
	return diffIdentityScenarioSuiteBaselineWithOptions(identityScenarioMatrixSelectedRunReport(report), baseline, ignoreMissingExpected)
}

func identityScenarioMatrixSelectedRunReport(report identityScenarioSuiteRunReport) identityScenarioSuiteRunReport {
	filtered := report
	filtered.Scenarios = make([]identityScenarioRunReport, 0, len(report.Scenarios))
	for _, scenario := range report.Scenarios {
		if scenario.Selected || strings.TrimSpace(scenario.SkipReason) == "" {
			filtered.Scenarios = append(filtered.Scenarios, scenario)
		}
	}
	return filtered
}

func diffIdentityScenarioSuiteBaseline(report identityScenarioSuiteRunReport, baseline identityScenarioSuiteBaseline) []identityScenarioDiffEntry {
	return diffIdentityScenarioSuiteBaselineWithOptions(report, baseline, false)
}

func diffIdentityScenarioSuiteBaselineWithOptions(report identityScenarioSuiteRunReport, baseline identityScenarioSuiteBaseline, ignoreMissingExpected bool) []identityScenarioDiffEntry {
	currentByName := make(map[string]identityScenarioRunReport, len(report.Scenarios))
	for _, scenario := range report.Scenarios {
		currentByName[scenario.Name] = scenario
	}
	baselineByName := make(map[string]identityScenarioRunReport, len(baseline.Scenarios))
	for _, scenario := range baseline.Scenarios {
		baselineByName[scenario.Name] = scenario
	}
	mismatches := make([]identityScenarioDiffEntry, 0)
	seen := make(map[string]struct{}, len(currentByName)+len(baselineByName))
	for name := range currentByName {
		seen[name] = struct{}{}
	}
	for name := range baselineByName {
		seen[name] = struct{}{}
	}
	for name := range seen {
		current, hasCurrent := currentByName[name]
		expected, hasExpected := baselineByName[name]
		switch {
		case hasCurrent && hasExpected:
			if current.Success != expected.Success {
				mismatches = append(mismatches, identityScenarioDiffEntry{
					Field: "scenario." + name + ".success",
					Left:  fmt.Sprintf("expected %t", expected.Success),
					Right: fmt.Sprintf("actual %t", current.Success),
				})
			}
			if current.Passed != expected.Passed || current.Failed != expected.Failed {
				mismatches = append(mismatches, identityScenarioDiffEntry{
					Field: "scenario." + name + ".summary",
					Left:  fmt.Sprintf("expected passed=%d failed=%d", expected.Passed, expected.Failed),
					Right: fmt.Sprintf("actual passed=%d failed=%d", current.Passed, current.Failed),
				})
			}
			for _, diff := range diffIdentityScenarioRunReports(expected, current) {
				mismatches = append(mismatches, identityScenarioDiffEntry{
					Field: "scenario." + name + "." + diff.Field,
					Left:  fmt.Sprintf("expected %q", diff.Left),
					Right: fmt.Sprintf("actual %q", diff.Right),
				})
			}
		case hasExpected:
			if ignoreMissingExpected {
				continue
			}
			mismatches = append(mismatches, identityScenarioDiffEntry{
				Field: "scenario." + name,
				Left:  "expected present",
				Right: "actual missing",
			})
		case hasCurrent:
			mismatches = append(mismatches, identityScenarioDiffEntry{
				Field: "scenario." + name,
				Left:  "expected missing",
				Right: "actual present",
			})
		}
	}
	return mismatches
}

func runIdentityScenarioDiff(leftSpec identityScenarioSpec, leftScenarioFile string, rightSpec identityScenarioSpec, rightScenarioFile string, timeout time.Duration) (identityScenarioDiffReport, error) {
	leftReport, err := runIdentityScenario(leftSpec, leftScenarioFile, timeout)
	if err != nil {
		return identityScenarioDiffReport{}, err
	}
	rightReport, err := runIdentityScenario(rightSpec, rightScenarioFile, timeout)
	if err != nil {
		return identityScenarioDiffReport{}, err
	}
	differences := diffIdentityScenarioRunReports(leftReport, rightReport)
	return identityScenarioDiffReport{
		LeftScenario:    leftScenarioFile,
		RightScenario:   rightScenarioFile,
		Success:         leftReport.Success && rightReport.Success,
		DifferenceCount: len(differences),
		Differences:     differences,
		Left:            leftReport,
		Right:           rightReport,
	}, nil
}

func runIdentityScenarioSuiteDiff(leftSpec identityScenarioSuiteSpec, leftSuiteFile string, rightSpec identityScenarioSuiteSpec, rightSuiteFile string, timeout time.Duration) (identityScenarioSuiteDiffReport, error) {
	leftReport, err := runIdentityScenarioSuite(leftSpec, leftSuiteFile, timeout)
	if err != nil {
		return identityScenarioSuiteDiffReport{}, err
	}
	rightReport, err := runIdentityScenarioSuite(rightSpec, rightSuiteFile, timeout)
	if err != nil {
		return identityScenarioSuiteDiffReport{}, err
	}
	differences := diffIdentityScenarioSuiteRunReports(leftReport, rightReport)
	return identityScenarioSuiteDiffReport{
		LeftSuite:       leftSuiteFile,
		RightSuite:      rightSuiteFile,
		Success:         leftReport.Success && rightReport.Success,
		DifferenceCount: len(differences),
		Differences:     differences,
		Left:            leftReport,
		Right:           rightReport,
	}, nil
}

func applyIdentityScenarioSuiteDiffPackCaseDefaults(defaults identityScenarioSuiteDiffPackDefaults, caseSpec identityScenarioSuiteDiffCaseSpec) identityScenarioSuiteDiffCaseSpec {
	merged := caseSpec
	if strings.TrimSpace(merged.Owner) == "" {
		merged.Owner = strings.TrimSpace(defaults.Owner)
	} else {
		merged.Owner = strings.TrimSpace(merged.Owner)
	}
	merged.Labels = mergeIdentityScenarioSuiteDiffPackLabels(defaults.Labels, merged.Labels)
	if strings.TrimSpace(merged.Severity) == "" {
		merged.Severity = strings.TrimSpace(defaults.Severity)
	} else {
		merged.Severity = strings.TrimSpace(merged.Severity)
	}
	if merged.ExpectDifferences == nil && defaults.ExpectDifferences != nil {
		expectDifferences := *defaults.ExpectDifferences
		merged.ExpectDifferences = &expectDifferences
	}
	merged.Waiver = mergeIdentityScenarioSuiteDiffPackWaiver(defaults.Waiver, merged.Waiver)
	if strings.TrimSpace(merged.WaiverUntil) == "" {
		merged.WaiverUntil = strings.TrimSpace(defaults.WaiverUntil)
	}
	if strings.TrimSpace(merged.WaiverReason) == "" {
		merged.WaiverReason = strings.TrimSpace(defaults.WaiverReason)
	}
	return merged
}

func mergeIdentityScenarioSuiteDiffPackWaiver(defaults, override identityScenarioSuiteDiffPackWaiver) identityScenarioSuiteDiffPackWaiver {
	merged := defaults
	if strings.TrimSpace(override.Until) != "" {
		merged.Until = strings.TrimSpace(override.Until)
	}
	if strings.TrimSpace(override.Reason) != "" {
		merged.Reason = strings.TrimSpace(override.Reason)
	}
	return merged
}

func (caseSpec identityScenarioSuiteDiffCaseSpec) effectiveWaiver() identityScenarioSuiteDiffPackWaiver {
	waiver := caseSpec.Waiver
	if strings.TrimSpace(caseSpec.WaiverUntil) != "" {
		waiver.Until = strings.TrimSpace(caseSpec.WaiverUntil)
	}
	if strings.TrimSpace(caseSpec.WaiverReason) != "" {
		waiver.Reason = strings.TrimSpace(caseSpec.WaiverReason)
	}
	return waiver
}

func mergeIdentityScenarioSuiteDiffPackLabels(defaultLabels, caseLabels []string) []string {
	labels := make([]string, 0, len(defaultLabels)+len(caseLabels))
	seen := make(map[string]struct{}, len(defaultLabels)+len(caseLabels))
	appendLabel := func(label string) {
		trimmed := strings.TrimSpace(label)
		if trimmed == "" {
			return
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		labels = append(labels, trimmed)
	}
	for _, label := range defaultLabels {
		appendLabel(label)
	}
	for _, label := range caseLabels {
		appendLabel(label)
	}
	return labels
}

func applyIdentityScenarioSuiteDiffPackRunGates(report *identityScenarioSuiteDiffPackRunReport) {
	if report == nil {
		return
	}
	if report.MinSelected > 0 && report.SelectedCount < report.MinSelected {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "min_selected")
	}
	if report.FailOnWarning && report.Warnings > 0 {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "fail_on_warning")
	}
	if report.MaxWarnings != nil && report.Warnings > *report.MaxWarnings {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "max_warnings")
	}
	if report.FailOnExpiredWaiver && report.ExpiredWaivers > 0 {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "expired_waiver")
	}
	if strings.TrimSpace(report.FailOnWaiverExpiringWithin) != "" && report.ExpiringWaivers > 0 {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "waiver_expiring")
	}
	if identityScenarioSuiteDiffPackWaiverBudgetGateFailed(*report) {
		report.Success = false
		report.Status = "failed"
		report.GateFailures = append(report.GateFailures, "max_waivers")
	}
}

type identityScenarioSuiteDiffPackRunOptions struct {
	IncludeLabels                   []string
	ExcludeLabels                   []string
	Owners                          []string
	ValidateOnly                    bool
	MinSelected                     int
	RequireOwner                    bool
	FailOnWarning                   bool
	MaxWarnings                     *int
	FailOnExpiredWaiver             bool
	MaxWaivers                      *int
	FailOnWaiverExpiringWithin      time.Duration
	FailOnWaiverExpiringWithinLabel string
	Now                             time.Time
}

func runIdentityScenarioSuiteDiffPack(spec identityScenarioSuiteDiffPackSpec, packFile string, timeout time.Duration, options identityScenarioSuiteDiffPackRunOptions) (identityScenarioSuiteDiffPackRunReport, error) {
	if len(spec.Cases) == 0 {
		return identityScenarioSuiteDiffPackRunReport{}, fmt.Errorf("suite diff pack cases are required")
	}
	now := options.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report := identityScenarioSuiteDiffPackRunReport{
		Name:                strings.TrimSpace(spec.Name),
		Description:         strings.TrimSpace(spec.Description),
		PackFile:            packFile,
		Report:              spec.Report,
		ValidationOnly:      options.ValidateOnly,
		Validated:           options.ValidateOnly,
		Success:             true,
		Status:              "passed",
		MinSelected:         options.MinSelected,
		FailOnWarning:       options.FailOnWarning,
		FailOnExpiredWaiver: options.FailOnExpiredWaiver,
		OutcomeCounts: map[string]int{
			"passed":  0,
			"warning": 0,
			"failed":  0,
			"skipped": 0,
			"waived":  0,
		},
		Cases: make([]identityScenarioSuiteDiffCaseReport, 0, len(spec.Cases)),
	}
	if options.MaxWarnings != nil {
		maxWarnings := *options.MaxWarnings
		report.MaxWarnings = &maxWarnings
	}
	if options.MaxWaivers != nil {
		maxWaivers := *options.MaxWaivers
		report.MaxWaivers = &maxWaivers
	}
	if options.FailOnWaiverExpiringWithin > 0 {
		report.FailOnWaiverExpiringWithin = strings.TrimSpace(options.FailOnWaiverExpiringWithinLabel)
		if report.FailOnWaiverExpiringWithin == "" {
			report.FailOnWaiverExpiringWithin = options.FailOnWaiverExpiringWithin.String()
		}
	}
	if report.Name == "" {
		report.Name = strings.TrimSuffix(filepath.Base(packFile), filepath.Ext(packFile))
	}
	for i, rawCaseSpec := range spec.Cases {
		caseSpec := applyIdentityScenarioSuiteDiffPackCaseDefaults(spec.Defaults, rawCaseSpec)
		selected, skipReason := shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec, options.IncludeLabels, options.ExcludeLabels, options.Owners)
		caseName := strings.TrimSpace(caseSpec.Name)
		if caseName == "" {
			caseName = fmt.Sprintf("%s -> %s", filepath.Base(caseSpec.LeftSuite), filepath.Base(caseSpec.RightSuite))
		}
		if !selected {
			report.Cases = append(report.Cases, identityScenarioSuiteDiffCaseReport{
				Name:              caseName,
				Description:       strings.TrimSpace(caseSpec.Description),
				Owner:             strings.TrimSpace(caseSpec.Owner),
				Labels:            append([]string(nil), caseSpec.Labels...),
				Selected:          false,
				SkipReason:        skipReason,
				Severity:          strings.TrimSpace(caseSpec.Severity),
				ExpectDifferences: caseSpec.ExpectDifferences,
				Outcome:           "skipped",
				Success:           true,
			})
			report.CaseCount++
			report.SkippedCount++
			report.OutcomeCounts["skipped"]++
			continue
		}
		waiverReport, waiverExpired, waiverExpiring, waiverErr := identityScenarioSuiteDiffPackCaseWaiverReport(caseSpec, now, options.FailOnWaiverExpiringWithin)
		metadataErrors := identityScenarioSuiteDiffPackCaseMetadataErrors(caseSpec, options.RequireOwner)
		if options.ValidateOnly {
			metadataErrors = append(metadataErrors, identityScenarioSuiteDiffPackCaseValidationErrors(caseSpec)...)
		}
		if waiverErr != nil {
			metadataErrors = append(metadataErrors, waiverErr.Error())
		}
		if len(metadataErrors) > 0 {
			report.Cases = append(report.Cases, identityScenarioSuiteDiffCaseReport{
				Name:              caseName,
				Description:       strings.TrimSpace(caseSpec.Description),
				Owner:             strings.TrimSpace(caseSpec.Owner),
				Labels:            append([]string(nil), caseSpec.Labels...),
				Selected:          true,
				Success:           false,
				Severity:          strings.TrimSpace(caseSpec.Severity),
				ExpectDifferences: caseSpec.ExpectDifferences,
				Waiver:            waiverReport,
				WaiverExpired:     waiverExpired,
				WaiverExpiring:    waiverExpiring,
				Outcome:           "failed",
				Message:           strings.Join(metadataErrors, ", "),
				MetadataErrors:    metadataErrors,
			})
			report.CaseCount++
			report.SelectedCount++
			report.MetadataErrors += len(metadataErrors)
			report.Failed++
			report.Success = false
			report.Status = "failed"
			report.OutcomeCounts["failed"]++
			if waiverReport != nil && !waiverExpired {
				report.ActiveWaivers++
			}
			if waiverExpired {
				report.ExpiredWaivers++
			}
			if waiverExpiring {
				report.ExpiringWaivers++
			}
			continue
		}
		if options.ValidateOnly {
			report.Cases = append(report.Cases, identityScenarioSuiteDiffCaseReport{
				Name:              caseName,
				Description:       strings.TrimSpace(caseSpec.Description),
				Owner:             strings.TrimSpace(caseSpec.Owner),
				Labels:            append([]string(nil), caseSpec.Labels...),
				Selected:          true,
				Success:           true,
				Severity:          normalizeIdentityScenarioSuiteDiffCaseSeverity(caseSpec.Severity),
				ExpectDifferences: caseSpec.ExpectDifferences,
				Waiver:            waiverReport,
				WaiverExpired:     waiverExpired,
				WaiverExpiring:    waiverExpiring,
				Outcome:           "passed",
				Message:           "metadata validated",
				Diff: identityScenarioSuiteDiffReport{
					LeftSuite:  caseSpec.LeftSuite,
					RightSuite: caseSpec.RightSuite,
					Success:    true,
				},
			})
			report.CaseCount++
			report.SelectedCount++
			report.Passed++
			report.OutcomeCounts["passed"]++
			if waiverReport != nil && !waiverExpired {
				report.ActiveWaivers++
			}
			if waiverExpired {
				report.ExpiredWaivers++
			}
			if waiverExpiring {
				report.ExpiringWaivers++
			}
			continue
		}
		if strings.TrimSpace(caseSpec.LeftSuite) == "" || strings.TrimSpace(caseSpec.RightSuite) == "" {
			return identityScenarioSuiteDiffPackRunReport{}, fmt.Errorf("suite diff pack case %d requires leftSuite and rightSuite", i+1)
		}
		leftSpec, err := loadIdentityScenarioSuiteSpec(caseSpec.LeftSuite)
		if err != nil {
			return identityScenarioSuiteDiffPackRunReport{}, err
		}
		rightSpec, err := loadIdentityScenarioSuiteSpec(caseSpec.RightSuite)
		if err != nil {
			return identityScenarioSuiteDiffPackRunReport{}, err
		}
		diffReport, err := runIdentityScenarioSuiteDiff(leftSpec, caseSpec.LeftSuite, rightSpec, caseSpec.RightSuite, timeout)
		if err != nil {
			return identityScenarioSuiteDiffPackRunReport{}, err
		}
		caseReport := identityScenarioSuiteDiffCaseReport{
			Name:              caseName,
			Description:       strings.TrimSpace(caseSpec.Description),
			Owner:             strings.TrimSpace(caseSpec.Owner),
			Labels:            append([]string(nil), caseSpec.Labels...),
			Selected:          true,
			Success:           diffReport.Success,
			Severity:          normalizeIdentityScenarioSuiteDiffCaseSeverity(caseSpec.Severity),
			ExpectDifferences: caseSpec.ExpectDifferences,
			Waiver:            waiverReport,
			WaiverExpired:     waiverExpired,
			WaiverExpiring:    waiverExpiring,
			Diff:              diffReport,
		}
		caseReport.Outcome, caseReport.Message, caseReport.Success = evaluateIdentityScenarioSuiteDiffCaseOutcome(caseReport)
		caseReport = applyIdentityScenarioSuiteDiffPackWaiver(caseReport)
		report.Cases = append(report.Cases, caseReport)
		report.CaseCount++
		report.SelectedCount++
		report.OutcomeCounts[caseReport.Outcome]++
		if caseReport.Waiver != nil && !caseReport.WaiverExpired {
			report.ActiveWaivers++
		}
		if caseReport.WaiverExpired {
			report.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			report.ExpiringWaivers++
		}
		switch caseReport.Outcome {
		case "warning":
			report.Warnings++
			report.Passed++
			if report.Status == "passed" {
				report.Status = "warning"
			}
		case "waived":
			report.Waived++
			if report.Status == "passed" {
				report.Status = "warning"
			}
		case "passed":
			report.Passed++
		default:
			report.Failed++
			report.Success = false
			report.Status = "failed"
		}
	}
	report.OwnerSummary = buildIdentityScenarioSuiteDiffPackOwnerSummary(report.Cases)
	applyIdentityScenarioSuiteDiffPackRunGates(&report)
	return report, nil
}

func buildIdentityScenarioSuiteDiffPackOwnerSummary(cases []identityScenarioSuiteDiffCaseReport) []identityScenarioSuiteDiffPackOwnerSummary {
	if len(cases) == 0 {
		return nil
	}
	const unowned = "(unowned)"
	byOwner := map[string]*identityScenarioSuiteDiffPackOwnerSummary{}
	for _, caseReport := range cases {
		owner := strings.TrimSpace(caseReport.Owner)
		if owner == "" {
			owner = unowned
		}
		summary := byOwner[owner]
		if summary == nil {
			summary = &identityScenarioSuiteDiffPackOwnerSummary{Owner: owner}
			byOwner[owner] = summary
		}
		summary.Cases++
		if caseReport.Selected {
			summary.Selected++
		} else {
			summary.Skipped++
		}
		switch caseReport.Outcome {
		case "passed":
			summary.Passed++
		case "warning":
			summary.Warnings++
		case "waived":
			summary.Waived++
		case "failed":
			summary.Failed++
		case "skipped":
			if caseReport.Selected {
				summary.Skipped++
			}
		}
		summary.MetadataErrors += len(caseReport.MetadataErrors)
	}
	owners := make([]string, 0, len(byOwner))
	for owner := range byOwner {
		owners = append(owners, owner)
	}
	sort.Slice(owners, func(i, j int) bool {
		if owners[i] == unowned {
			return false
		}
		if owners[j] == unowned {
			return true
		}
		left := strings.ToLower(owners[i])
		right := strings.ToLower(owners[j])
		if left == right {
			return owners[i] < owners[j]
		}
		return left < right
	})
	summaries := make([]identityScenarioSuiteDiffPackOwnerSummary, 0, len(owners))
	for _, owner := range owners {
		summaries = append(summaries, *byOwner[owner])
	}
	return summaries
}

func shouldRunIdentityScenarioSuiteDiffPackCase(caseSpec identityScenarioSuiteDiffCaseSpec, includeLabels, excludeLabels, owners []string) (bool, string) {
	labels := make([]string, 0, len(caseSpec.Labels)+len(includeLabels)+len(excludeLabels))
	for _, label := range caseSpec.Labels {
		trimmed := strings.TrimSpace(label)
		if trimmed != "" {
			labels = append(labels, trimmed)
		}
	}
	if len(includeLabels) > 0 && !identityScenarioSuiteDiffPackHasAnyLabel(labels, includeLabels) {
		return false, "excluded_by_include_label_filter"
	}
	if len(excludeLabels) > 0 && identityScenarioSuiteDiffPackHasAnyLabel(labels, excludeLabels) {
		return false, "excluded_by_exclude_label_filter"
	}
	if len(owners) > 0 && !identityScenarioSuiteDiffPackMatchesOwner(caseSpec.Owner, owners) {
		return false, "excluded_by_owner_filter"
	}
	return true, ""
}

func identityScenarioSuiteDiffPackHasAnyLabel(caseLabels, filters []string) bool {
	if len(caseLabels) == 0 || len(filters) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(caseLabels))
	for _, label := range caseLabels {
		set[strings.ToLower(strings.TrimSpace(label))] = struct{}{}
	}
	for _, filter := range filters {
		if _, ok := set[strings.ToLower(strings.TrimSpace(filter))]; ok {
			return true
		}
	}
	return false
}

func identityScenarioSuiteDiffPackMatchesOwner(owner string, filters []string) bool {
	trimmedOwner := strings.ToLower(strings.TrimSpace(owner))
	if trimmedOwner == "" || len(filters) == 0 {
		return false
	}
	for _, filter := range filters {
		if trimmedOwner == strings.ToLower(strings.TrimSpace(filter)) {
			return true
		}
	}
	return false
}

func identityScenarioSuiteDiffPackCaseMetadataErrors(caseSpec identityScenarioSuiteDiffCaseSpec, requireOwner bool) []string {
	var errors []string
	if requireOwner && strings.TrimSpace(caseSpec.Owner) == "" {
		errors = append(errors, "owner_required")
	}
	return errors
}

func identityScenarioSuiteDiffPackCaseValidationErrors(caseSpec identityScenarioSuiteDiffCaseSpec) []string {
	var errors []string
	if strings.TrimSpace(caseSpec.LeftSuite) == "" {
		errors = append(errors, "left_suite_required")
	} else if _, err := os.Stat(caseSpec.LeftSuite); err != nil {
		if os.IsNotExist(err) {
			errors = append(errors, "left_suite_not_found")
		} else {
			errors = append(errors, "left_suite_unreadable")
		}
	}
	if strings.TrimSpace(caseSpec.RightSuite) == "" {
		errors = append(errors, "right_suite_required")
	} else if _, err := os.Stat(caseSpec.RightSuite); err != nil {
		if os.IsNotExist(err) {
			errors = append(errors, "right_suite_not_found")
		} else {
			errors = append(errors, "right_suite_unreadable")
		}
	}
	if !identityScenarioSuiteDiffCaseSeverityIsValid(caseSpec.Severity) {
		errors = append(errors, "severity_invalid")
	}
	return errors
}

func identityScenarioSuiteDiffPackCaseWaiverReport(caseSpec identityScenarioSuiteDiffCaseSpec, now time.Time, expiringWithin time.Duration) (*identityScenarioSuiteDiffPackWaiverReport, bool, bool, error) {
	waiver := caseSpec.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) == "" {
		return nil, false, false, nil
	}
	if strings.TrimSpace(waiver.Reason) == "" {
		return nil, false, false, fmt.Errorf("waiver_reason_required")
	}
	expiresAt, err := parseIdentityScenarioSuiteDiffPackWaiverUntil(waiver.Until)
	if err != nil {
		return nil, false, false, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expired := !now.Before(expiresAt)
	expiring := !expired && expiringWithin > 0 && expiresAt.Sub(now) <= expiringWithin
	return &identityScenarioSuiteDiffPackWaiverReport{
		Until:     strings.TrimSpace(waiver.Until),
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
		Reason:    strings.TrimSpace(waiver.Reason),
	}, expired, expiring, nil
}

func parseIdentityScenarioSuiteDiffPackWaiverUntil(value string) (time.Time, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("waiver_until_required")
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed, nil
	}
	if parsed, err := time.Parse("2006-01-02", trimmed); err == nil {
		return parsed, nil
	}
	return time.Time{}, fmt.Errorf("waiver_until_invalid")
}

func parseIdentityScenarioSuiteDiffPackWaiverExpiringWithin(value string) (time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, nil
	}
	if strings.HasSuffix(trimmed, "d") {
		daysText := strings.TrimSuffix(trimmed, "d")
		days, err := time.ParseDuration(daysText + "h")
		if err != nil {
			return 0, fmt.Errorf("--fail-on-waiver-expiring-within must be a duration like 168h or 7d")
		}
		return days * 24, nil
	}
	duration, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("--fail-on-waiver-expiring-within must be a duration like 168h or 7d")
	}
	return duration, nil
}

func applyIdentityScenarioSuiteDiffPackWaiver(caseReport identityScenarioSuiteDiffCaseReport) identityScenarioSuiteDiffCaseReport {
	if caseReport.Waiver == nil || caseReport.WaiverExpired {
		return caseReport
	}
	if caseReport.Outcome != "failed" && caseReport.Outcome != "warning" {
		return caseReport
	}
	caseReport.WaivedOutcome = caseReport.Outcome
	caseReport.Outcome = "waived"
	caseReport.Success = true
	if strings.TrimSpace(caseReport.Message) != "" {
		caseReport.Message += "; waived until " + caseReport.Waiver.Until
	} else {
		caseReport.Message = "waived until " + caseReport.Waiver.Until
	}
	if strings.TrimSpace(caseReport.Waiver.Reason) != "" {
		caseReport.Message += ": " + strings.TrimSpace(caseReport.Waiver.Reason)
	}
	return caseReport
}

func normalizeIdentityScenarioSuiteDiffCaseSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "block":
		return "block"
	case "warn", "warning":
		return "warn"
	default:
		return "block"
	}
}

func identityScenarioSuiteDiffCaseSeverityIsValid(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "block", "warn", "warning":
		return true
	default:
		return false
	}
}

func evaluateIdentityScenarioSuiteDiffCaseOutcome(caseReport identityScenarioSuiteDiffCaseReport) (string, string, bool) {
	if !caseReport.Diff.Success {
		return "failed", "suite diff execution failed", false
	}
	if caseReport.ExpectDifferences == nil {
		return "passed", "no drift expectation configured", true
	}
	didChange := caseReport.Diff.DifferenceCount > 0
	expectedChange := *caseReport.ExpectDifferences
	if didChange == expectedChange {
		if expectedChange {
			return "passed", "expected drift observed", true
		}
		return "passed", "expected stability preserved", true
	}
	if caseReport.Severity == "warn" {
		if expectedChange {
			return "warning", "expected drift was not observed", true
		}
		return "warning", "unexpected drift observed", true
	}
	if expectedChange {
		return "failed", "expected drift was not observed", false
	}
	return "failed", "unexpected drift observed", false
}

func loadIdentityScenarioDiffBaseline(path string) (identityScenarioDiffBaseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioDiffBaseline{}, fmt.Errorf("failed to read diff baseline file: %w", err)
	}
	var baseline identityScenarioDiffBaseline
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &baseline); err != nil {
			return identityScenarioDiffBaseline{}, fmt.Errorf("failed to parse diff baseline json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &baseline); err != nil {
			return identityScenarioDiffBaseline{}, fmt.Errorf("failed to parse diff baseline file: %w", err)
		}
	}
	return baseline, nil
}

func writeIdentityScenarioDiffBaseline(path string, report identityScenarioDiffReport) error {
	baseline := identityScenarioDiffBaseline{
		LeftScenario:  report.LeftScenario,
		RightScenario: report.RightScenario,
		Differences:   append([]identityScenarioDiffEntry(nil), report.Differences...),
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		data, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0644)
	}
	data, err := yaml.Marshal(baseline)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func diffIdentityScenarioBaseline(report identityScenarioDiffReport, baseline identityScenarioDiffBaseline) []identityScenarioDiffEntry {
	currentByField := make(map[string]identityScenarioDiffEntry, len(report.Differences))
	for _, entry := range report.Differences {
		currentByField[entry.Field] = entry
	}
	baselineByField := make(map[string]identityScenarioDiffEntry, len(baseline.Differences))
	for _, entry := range baseline.Differences {
		baselineByField[entry.Field] = entry
	}
	deltas := make([]identityScenarioDiffEntry, 0)
	seen := make(map[string]struct{}, len(currentByField)+len(baselineByField))
	for field := range currentByField {
		seen[field] = struct{}{}
	}
	for field := range baselineByField {
		seen[field] = struct{}{}
	}
	for field := range seen {
		current, hasCurrent := currentByField[field]
		expected, hasExpected := baselineByField[field]
		switch {
		case hasCurrent && hasExpected:
			if current.Left != expected.Left || current.Right != expected.Right {
				deltas = append(deltas, identityScenarioDiffEntry{
					Field: field,
					Left:  fmt.Sprintf("expected %q -> %q", expected.Left, expected.Right),
					Right: fmt.Sprintf("actual %q -> %q", current.Left, current.Right),
				})
			}
		case hasExpected:
			deltas = append(deltas, identityScenarioDiffEntry{
				Field: field,
				Left:  fmt.Sprintf("expected %q -> %q", expected.Left, expected.Right),
				Right: "actual <missing>",
			})
		case hasCurrent:
			deltas = append(deltas, identityScenarioDiffEntry{
				Field: field,
				Left:  "expected <missing>",
				Right: fmt.Sprintf("actual %q -> %q", current.Left, current.Right),
			})
		}
	}
	return deltas
}

func loadIdentityScenarioSuiteDiffBaseline(path string) (identityScenarioSuiteDiffBaseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSuiteDiffBaseline{}, fmt.Errorf("failed to read suite diff baseline file: %w", err)
	}
	var baseline identityScenarioSuiteDiffBaseline
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteDiffBaseline{}, fmt.Errorf("failed to parse suite diff baseline json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteDiffBaseline{}, fmt.Errorf("failed to parse suite diff baseline file: %w", err)
		}
	}
	return baseline, nil
}

func writeIdentityScenarioSuiteDiffBaseline(path string, report identityScenarioSuiteDiffReport) error {
	baseline := identityScenarioSuiteDiffBaseline{
		LeftSuite:   report.LeftSuite,
		RightSuite:  report.RightSuite,
		Differences: append([]identityScenarioDiffEntry(nil), report.Differences...),
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		data, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0644)
	}
	data, err := yaml.Marshal(baseline)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func diffIdentityScenarioSuiteDiffBaseline(report identityScenarioSuiteDiffReport, baseline identityScenarioSuiteDiffBaseline) []identityScenarioDiffEntry {
	currentByField := make(map[string]identityScenarioDiffEntry, len(report.Differences))
	for _, entry := range report.Differences {
		currentByField[entry.Field] = entry
	}
	baselineByField := make(map[string]identityScenarioDiffEntry, len(baseline.Differences))
	for _, entry := range baseline.Differences {
		baselineByField[entry.Field] = entry
	}
	deltas := make([]identityScenarioDiffEntry, 0)
	seen := make(map[string]struct{}, len(currentByField)+len(baselineByField))
	for field := range currentByField {
		seen[field] = struct{}{}
	}
	for field := range baselineByField {
		seen[field] = struct{}{}
	}
	for field := range seen {
		current, hasCurrent := currentByField[field]
		expected, hasExpected := baselineByField[field]
		switch {
		case hasCurrent && hasExpected:
			if current.Left != expected.Left || current.Right != expected.Right {
				deltas = append(deltas, identityScenarioDiffEntry{
					Field: field,
					Left:  fmt.Sprintf("expected %q -> %q", expected.Left, expected.Right),
					Right: fmt.Sprintf("actual %q -> %q", current.Left, current.Right),
				})
			}
		case hasExpected:
			deltas = append(deltas, identityScenarioDiffEntry{
				Field: field,
				Left:  fmt.Sprintf("expected %q -> %q", expected.Left, expected.Right),
				Right: "actual <missing>",
			})
		case hasCurrent:
			deltas = append(deltas, identityScenarioDiffEntry{
				Field: field,
				Left:  "expected <missing>",
				Right: fmt.Sprintf("actual %q -> %q", current.Left, current.Right),
			})
		}
	}
	return deltas
}

func loadIdentityScenarioSuiteDiffPackBaseline(path string) (identityScenarioSuiteDiffPackBaseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return identityScenarioSuiteDiffPackBaseline{}, fmt.Errorf("failed to read suite diff pack baseline file: %w", err)
	}
	var baseline identityScenarioSuiteDiffPackBaseline
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteDiffPackBaseline{}, fmt.Errorf("failed to parse suite diff pack baseline json: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &baseline); err != nil {
			return identityScenarioSuiteDiffPackBaseline{}, fmt.Errorf("failed to parse suite diff pack baseline file: %w", err)
		}
	}
	return baseline, nil
}

func writeIdentityScenarioSuiteDiffPackBaseline(path string, report identityScenarioSuiteDiffPackRunReport) error {
	baseline := identityScenarioSuiteDiffPackBaseline{
		Name:     report.Name,
		PackFile: report.PackFile,
		Cases:    make([]identityScenarioSuiteDiffPackBaselineCase, 0, len(report.Cases)),
	}
	for _, caseReport := range report.Cases {
		baseline.Cases = append(baseline.Cases, identityScenarioSuiteDiffPackBaselineCase{
			Name:        caseReport.Name,
			LeftSuite:   caseReport.Diff.LeftSuite,
			RightSuite:  caseReport.Diff.RightSuite,
			Differences: append([]identityScenarioDiffEntry(nil), caseReport.Diff.Differences...),
		})
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		data, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0644)
	}
	data, err := yaml.Marshal(baseline)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func diffIdentityScenarioSuiteDiffPackBaseline(report identityScenarioSuiteDiffPackRunReport, baseline identityScenarioSuiteDiffPackBaseline) []identityScenarioDiffEntry {
	currentByName := make(map[string]identityScenarioSuiteDiffCaseReport, len(report.Cases))
	for _, caseReport := range report.Cases {
		currentByName[caseReport.Name] = caseReport
	}
	baselineByName := make(map[string]identityScenarioSuiteDiffPackBaselineCase, len(baseline.Cases))
	for _, baselineCase := range baseline.Cases {
		baselineByName[baselineCase.Name] = baselineCase
	}
	mismatches := make([]identityScenarioDiffEntry, 0)
	seen := make(map[string]struct{}, len(currentByName)+len(baselineByName))
	for name := range currentByName {
		seen[name] = struct{}{}
	}
	for name := range baselineByName {
		seen[name] = struct{}{}
	}
	for name := range seen {
		current, hasCurrent := currentByName[name]
		expected, hasExpected := baselineByName[name]
		switch {
		case hasCurrent && hasExpected:
			currentBaseline := identityScenarioSuiteDiffBaseline{
				LeftSuite:   expected.LeftSuite,
				RightSuite:  expected.RightSuite,
				Differences: expected.Differences,
			}
			for _, diff := range diffIdentityScenarioSuiteDiffBaseline(current.Diff, currentBaseline) {
				mismatches = append(mismatches, identityScenarioDiffEntry{
					Field: "case." + name + "." + diff.Field,
					Left:  diff.Left,
					Right: diff.Right,
				})
			}
		case hasExpected:
			mismatches = append(mismatches, identityScenarioDiffEntry{
				Field: "case." + name,
				Left:  "expected present",
				Right: "actual missing",
			})
		case hasCurrent:
			mismatches = append(mismatches, identityScenarioDiffEntry{
				Field: "case." + name,
				Left:  "expected missing",
				Right: "actual present",
			})
		}
	}
	return mismatches
}

func evaluateIdentityScenarioExpectations(report identityProviderTestReport, expect identityScenarioExpectations) []identityScenarioExpectationResult {
	results := make([]identityScenarioExpectationResult, 0)
	appendResult := func(field, expected, actual string) {
		results = append(results, identityScenarioExpectationResult{
			Field:    field,
			Expected: expected,
			Actual:   actual,
			Success:  strings.TrimSpace(expected) == strings.TrimSpace(actual),
		})
	}
	if trimmed := strings.TrimSpace(expect.NormalizedSubject); trimmed != "" {
		actual := ""
		if report.NormalizedPrincipal != nil {
			actual = report.NormalizedPrincipal.Subject
		}
		appendResult("normalized_subject", trimmed, actual)
	}
	if trimmed := strings.TrimSpace(expect.ComparedNormalizedSubject); trimmed != "" {
		actual := ""
		if report.ComparedNormalizedPrincipal != nil {
			actual = report.ComparedNormalizedPrincipal.Subject
		}
		appendResult("compared_normalized_subject", trimmed, actual)
	}
	if trimmed := strings.TrimSpace(expect.LDAPBindSubject); trimmed != "" {
		actual := ""
		if report.LDAPBindPrincipal != nil {
			actual = report.LDAPBindPrincipal.Subject
		}
		appendResult("ldap_bind_subject", trimmed, actual)
	}
	appendPrincipalContainsAllResult := func(field string, expected []string, actual []string) {
		expected = trimStringSlice(expected)
		if len(expected) == 0 {
			return
		}
		actual = trimStringSlice(actual)
		actualSet := make(map[string]struct{}, len(actual))
		for _, value := range actual {
			actualSet[value] = struct{}{}
		}
		success := true
		for _, value := range expected {
			if _, ok := actualSet[value]; !ok {
				success = false
				break
			}
		}
		results = append(results, identityScenarioExpectationResult{
			Field:    field,
			Expected: strings.Join(expected, ","),
			Actual:   strings.Join(actual, ","),
			Success:  success,
		})
	}
	if len(expect.LDAPBindGroupsAll) > 0 {
		var actual []string
		if report.LDAPBindPrincipal != nil {
			actual = report.LDAPBindPrincipal.Groups
		}
		appendPrincipalContainsAllResult("ldap_bind_groups_all", expect.LDAPBindGroupsAll, actual)
	}
	if len(expect.LDAPBindRolesAll) > 0 {
		var actual []string
		if report.LDAPBindPrincipal != nil {
			actual = report.LDAPBindPrincipal.Roles
		}
		appendPrincipalContainsAllResult("ldap_bind_roles_all", expect.LDAPBindRolesAll, actual)
	}
	if expect.AuthorizationAllowed != nil {
		actual := "<nil>"
		if report.AuthorizationAllowed != nil {
			actual = fmt.Sprintf("%t", *report.AuthorizationAllowed)
		}
		appendResult("authorization_allowed", fmt.Sprintf("%t", *expect.AuthorizationAllowed), actual)
	}
	if expect.ComparedAuthorizationAllowed != nil {
		actual := "<nil>"
		if report.ComparedAuthorizationAllowed != nil {
			actual = fmt.Sprintf("%t", *report.ComparedAuthorizationAllowed)
		}
		appendResult("compared_authorization_allowed", fmt.Sprintf("%t", *expect.ComparedAuthorizationAllowed), actual)
	}
	if expect.RouteMatched != nil {
		actual := "<nil>"
		if report.RouteMatched != nil {
			actual = fmt.Sprintf("%t", *report.RouteMatched)
		}
		appendResult("route_matched", fmt.Sprintf("%t", *expect.RouteMatched), actual)
	}
	if expect.ComparedRouteMatched != nil {
		actual := "<nil>"
		if report.ComparedRouteMatched != nil {
			actual = fmt.Sprintf("%t", *report.ComparedRouteMatched)
		}
		appendResult("compared_route_matched", fmt.Sprintf("%t", *expect.ComparedRouteMatched), actual)
	}
	if trimmed := strings.TrimSpace(expect.RouteAccessOutcome); trimmed != "" {
		appendResult("route_access_outcome", trimmed, report.RouteAccessOutcome)
	}
	if trimmed := strings.TrimSpace(expect.ComparedRouteAccessOutcome); trimmed != "" {
		appendResult("compared_route_access_outcome", trimmed, report.ComparedRouteAccessOutcome)
	}
	for key, expected := range expect.ProjectedHeaders {
		actual := ""
		if values := report.ProjectedHeaders[key]; len(values) > 0 {
			actual = strings.Join(values, ",")
		}
		appendResult("projected_headers."+key, expected, actual)
	}
	for key, expected := range expect.ComparedProjectedHeaders {
		actual := ""
		if values := report.ComparedProjectedHeaders[key]; len(values) > 0 {
			actual = strings.Join(values, ",")
		}
		appendResult("compared_projected_headers."+key, expected, actual)
	}
	if trimmed := strings.TrimSpace(expect.SelectedBackendHost); trimmed != "" {
		actual := ""
		if report.SelectedBackend != nil {
			actual = report.SelectedBackend.EffectiveHost
		}
		appendResult("selected_backend_host", trimmed, actual)
	}
	if trimmed := strings.TrimSpace(expect.ComparedSelectedBackendHost); trimmed != "" {
		actual := ""
		if report.ComparedSelectedBackend != nil {
			actual = report.ComparedSelectedBackend.EffectiveHost
		}
		appendResult("compared_selected_backend_host", trimmed, actual)
	}
	return results
}

func diffIdentityScenarioRunReports(left, right identityScenarioRunReport) []identityScenarioDiffEntry {
	diffs := make([]identityScenarioDiffEntry, 0)
	appendIfChanged := func(field, leftValue, rightValue string) {
		if strings.TrimSpace(leftValue) == strings.TrimSpace(rightValue) {
			return
		}
		diffs = append(diffs, identityScenarioDiffEntry{
			Field: field,
			Left:  leftValue,
			Right: rightValue,
		})
	}
	leftSubject := ""
	if left.Report.NormalizedPrincipal != nil {
		leftSubject = left.Report.NormalizedPrincipal.Subject
	}
	rightSubject := ""
	if right.Report.NormalizedPrincipal != nil {
		rightSubject = right.Report.NormalizedPrincipal.Subject
	}
	appendIfChanged("normalized_subject", leftSubject, rightSubject)

	leftComparedSubject := ""
	if left.Report.ComparedNormalizedPrincipal != nil {
		leftComparedSubject = left.Report.ComparedNormalizedPrincipal.Subject
	}
	rightComparedSubject := ""
	if right.Report.ComparedNormalizedPrincipal != nil {
		rightComparedSubject = right.Report.ComparedNormalizedPrincipal.Subject
	}
	appendIfChanged("compared_normalized_subject", leftComparedSubject, rightComparedSubject)
	appendIfChanged("authorization_allowed", boolPtrString(left.Report.AuthorizationAllowed), boolPtrString(right.Report.AuthorizationAllowed))
	appendIfChanged("compared_authorization_allowed", boolPtrString(left.Report.ComparedAuthorizationAllowed), boolPtrString(right.Report.ComparedAuthorizationAllowed))
	appendIfChanged("route_matched", boolPtrString(left.Report.RouteMatched), boolPtrString(right.Report.RouteMatched))
	appendIfChanged("compared_route_matched", boolPtrString(left.Report.ComparedRouteMatched), boolPtrString(right.Report.ComparedRouteMatched))
	appendIfChanged("route_access_outcome", left.Report.RouteAccessOutcome, right.Report.RouteAccessOutcome)
	appendIfChanged("compared_route_access_outcome", left.Report.ComparedRouteAccessOutcome, right.Report.ComparedRouteAccessOutcome)
	appendIfChanged("projected_headers", formatSimulationHeaders(left.Report.ProjectedHeaders), formatSimulationHeaders(right.Report.ProjectedHeaders))
	appendIfChanged("compared_projected_headers", formatSimulationHeaders(left.Report.ComparedProjectedHeaders), formatSimulationHeaders(right.Report.ComparedProjectedHeaders))
	appendIfChanged("selected_backend_host", selectedBackendHost(left.Report.SelectedBackend), selectedBackendHost(right.Report.SelectedBackend))
	appendIfChanged("compared_selected_backend_host", selectedBackendHost(left.Report.ComparedSelectedBackend), selectedBackendHost(right.Report.ComparedSelectedBackend))
	appendIfChanged("route_path", left.Report.RoutePath, right.Report.RoutePath)
	appendIfChanged("compare_route_path", left.Report.CompareRoutePath, right.Report.CompareRoutePath)
	return diffs
}

func diffIdentityScenarioSuiteRunReports(left, right identityScenarioSuiteRunReport) []identityScenarioDiffEntry {
	diffs := make([]identityScenarioDiffEntry, 0)
	appendIfChanged := func(field, leftValue, rightValue string) {
		if strings.TrimSpace(leftValue) == strings.TrimSpace(rightValue) {
			return
		}
		diffs = append(diffs, identityScenarioDiffEntry{
			Field: field,
			Left:  leftValue,
			Right: rightValue,
		})
	}

	appendIfChanged("suite_name", left.Name, right.Name)
	appendIfChanged("scenario_count", fmt.Sprintf("%d", left.ScenarioCount), fmt.Sprintf("%d", right.ScenarioCount))
	appendIfChanged("suite_summary", fmt.Sprintf("passed=%d failed=%d", left.Passed, left.Failed), fmt.Sprintf("passed=%d failed=%d", right.Passed, right.Failed))

	leftByName := make(map[string]identityScenarioRunReport, len(left.Scenarios))
	for _, scenario := range left.Scenarios {
		leftByName[scenario.Name] = scenario
	}
	rightByName := make(map[string]identityScenarioRunReport, len(right.Scenarios))
	for _, scenario := range right.Scenarios {
		rightByName[scenario.Name] = scenario
	}
	seen := make(map[string]struct{}, len(leftByName)+len(rightByName))
	for name := range leftByName {
		seen[name] = struct{}{}
	}
	for name := range rightByName {
		seen[name] = struct{}{}
	}
	for name := range seen {
		leftScenario, hasLeft := leftByName[name]
		rightScenario, hasRight := rightByName[name]
		switch {
		case hasLeft && hasRight:
			appendIfChanged("scenario."+name+".summary", fmt.Sprintf("passed=%d failed=%d", leftScenario.Passed, leftScenario.Failed), fmt.Sprintf("passed=%d failed=%d", rightScenario.Passed, rightScenario.Failed))
			for _, diff := range diffIdentityScenarioRunReports(leftScenario, rightScenario) {
				diffs = append(diffs, identityScenarioDiffEntry{
					Field: "scenario." + name + "." + diff.Field,
					Left:  diff.Left,
					Right: diff.Right,
				})
			}
		case hasLeft:
			diffs = append(diffs, identityScenarioDiffEntry{
				Field: "scenario." + name,
				Left:  "present",
				Right: "missing",
			})
		case hasRight:
			diffs = append(diffs, identityScenarioDiffEntry{
				Field: "scenario." + name,
				Left:  "missing",
				Right: "present",
			})
		}
	}
	return diffs
}

func boolPtrString(value *bool) string {
	if value == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%t", *value)
}

func selectedBackendHost(candidate *simulateBackendCandidate) string {
	if candidate == nil {
		return ""
	}
	return candidate.EffectiveHost
}

func renderIdentityScenarioRunText(report identityScenarioRunReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario: %s\n", report.Name)
	fmt.Fprintf(&builder, "scenario_file: %s\n", report.ScenarioFile)
	fmt.Fprintf(&builder, "provider: %s\n", report.Provider)
	fmt.Fprintf(&builder, "source: %s\n", report.Source)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "config: %s\n", report.Config)
	}
	builder.WriteString("\n")
	if len(report.ExpectationResults) > 0 {
		builder.WriteString("Expectation results:\n")
		for _, result := range report.ExpectationResults {
			status := "OK"
			if !result.Success {
				status = "FAIL"
			}
			fmt.Fprintf(&builder, "%-5s %s expected=%q actual=%q\n", status, result.Field, result.Expected, result.Actual)
		}
		builder.WriteString("\n")
	}
	identityScenarioWriteRouteAccessAuditText(&builder, report.Report)
	fmt.Fprintf(&builder, "Provider check summary: %d ok, %d warnings, %d failures\n", report.Report.OK, report.Report.Warnings, report.Report.Failures)
	fmt.Fprintf(&builder, "Scenario summary: %d passed, %d failed\n", report.Passed, report.Failed)
	return builder.String()
}

func identityScenarioWriteRouteAccessAuditText(builder *strings.Builder, report identityProviderTestReport) {
	writeAudit := func(prefix string, audit *gateway.RouteAccessDecisionAudit) {
		if audit == nil {
			return
		}
		fmt.Fprintf(builder, "%s_authenticated: %t\n", prefix, audit.Authenticated)
		if principal := formatRouteAccessAuditPrincipal(audit.Principal); principal != "" {
			fmt.Fprintf(builder, "%s_principal: %s\n", prefix, principal)
		}
		if controls := identityScenarioRouteAccessAuditControlsText(audit); controls != "" {
			fmt.Fprintf(builder, "%s_controls: %s\n", prefix, controls)
		}
		if len(audit.Requirements) > 0 {
			fmt.Fprintf(builder, "%s_requirements: %s\n", prefix, strings.Join(audit.Requirements, " | "))
		}
		if len(audit.Notes) > 0 {
			fmt.Fprintf(builder, "%s_notes: %s\n", prefix, strings.Join(audit.Notes, " | "))
		}
	}
	if report.RouteAccessAudit == nil && report.ComparedRouteAccessAudit == nil {
		return
	}
	builder.WriteString("Route access audit:\n")
	writeAudit("route_access", report.RouteAccessAudit)
	writeAudit("compared_route_access", report.ComparedRouteAccessAudit)
	builder.WriteString("\n")
}

func identityScenarioRouteAccessAuditControlsText(audit *gateway.RouteAccessDecisionAudit) string {
	if audit == nil || audit.Controls == nil {
		return ""
	}
	parts := make([]string, 0)
	if audit.Controls.AuthPlugin != "" {
		parts = append(parts, "auth_plugin="+audit.Controls.AuthPlugin)
	}
	if audit.Controls.StrategyName != "" {
		if audit.Controls.StrategyType != "" {
			parts = append(parts, "strategy="+audit.Controls.StrategyName+"("+audit.Controls.StrategyType+")")
		} else {
			parts = append(parts, "strategy="+audit.Controls.StrategyName)
		}
	}
	if audit.Controls.AuthorizationPolicy != "" {
		parts = append(parts, "authorization_policy="+audit.Controls.AuthorizationPolicy)
	}
	return strings.Join(parts, " ")
}

func printIdentityScenarioRunReport(report identityScenarioRunReport) error {
	fmt.Print(renderIdentityScenarioRunText(report))
	if !report.Success {
		return fmt.Errorf("identity-scenario failed")
	}
	return nil
}

func renderIdentityScenarioDiffText(report identityScenarioDiffReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario diff\n")
	fmt.Fprintf(&builder, "left_scenario: %s\n", report.LeftScenario)
	fmt.Fprintf(&builder, "right_scenario: %s\n", report.RightScenario)
	builder.WriteString("\n")
	for _, diff := range report.Differences {
		fmt.Fprintf(&builder, "%s: %q -> %q\n", diff.Field, diff.Left, diff.Right)
	}
	if len(report.Differences) == 0 {
		builder.WriteString("No differences.\n")
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Diff summary: %d differences\n", report.DifferenceCount)
	return builder.String()
}

func printIdentityScenarioDiffReport(report identityScenarioDiffReport) error {
	fmt.Print(renderIdentityScenarioDiffText(report))
	if !report.Success {
		return fmt.Errorf("identity-scenario diff includes failed scenario execution")
	}
	return nil
}

func renderIdentityScenarioSuiteDiffText(report identityScenarioSuiteDiffReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite diff\n")
	fmt.Fprintf(&builder, "left_suite: %s\n", report.LeftSuite)
	fmt.Fprintf(&builder, "right_suite: %s\n", report.RightSuite)
	builder.WriteString("\n")
	for _, diff := range report.Differences {
		fmt.Fprintf(&builder, "%s: %q -> %q\n", diff.Field, diff.Left, diff.Right)
	}
	if len(report.Differences) == 0 {
		builder.WriteString("No differences.\n")
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Diff summary: %d differences\n", report.DifferenceCount)
	return builder.String()
}

func printIdentityScenarioSuiteDiffReport(report identityScenarioSuiteDiffReport) error {
	fmt.Print(renderIdentityScenarioSuiteDiffText(report))
	if !report.Success {
		return fmt.Errorf("identity-scenario suite diff includes failed suite execution")
	}
	return nil
}

func newIdentityScenarioBaselineVerificationReport(kind, title, baselinePath string, mismatches []identityScenarioDiffEntry, report any) identityScenarioBaselineVerificationReport {
	return identityScenarioBaselineVerificationReport{
		Kind:          kind,
		Title:         title,
		BaselineFile:  baselinePath,
		Matches:       len(mismatches) == 0,
		MismatchCount: len(mismatches),
		Mismatches:    mismatches,
		Report:        report,
	}
}

func identityScenarioBaselineMatchMessage(kind string) string {
	switch kind {
	case "identity-scenario-matrix":
		return "Baseline matches current matrix."
	case "identity-scenario-suite":
		return "Baseline matches current suite."
	case "identity-scenario-diff":
		return "Baseline matches current diff."
	case "identity-scenario-suite-diff":
		return "Baseline matches current suite diff."
	case "identity-scenario-suite-diff-pack":
		return "Baseline matches current suite diff pack."
	default:
		return "Baseline matches current report."
	}
}

func renderIdentityScenarioBaselineVerificationText(report identityScenarioBaselineVerificationReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "%s\n", report.Title)
	fmt.Fprintf(&builder, "baseline_file: %s\n", report.BaselineFile)
	builder.WriteString("\n")
	for _, mismatch := range report.Mismatches {
		fmt.Fprintf(&builder, "%s: %s | %s\n", mismatch.Field, mismatch.Left, mismatch.Right)
	}
	if report.Matches {
		fmt.Fprintf(&builder, "%s\n", identityScenarioBaselineMatchMessage(report.Kind))
		return builder.String()
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Baseline summary: %d mismatch(es)\n", report.MismatchCount)
	return builder.String()
}

func renderIdentityScenarioBaselineVerificationMarkdown(report identityScenarioBaselineVerificationReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# %s\n\n", report.Title)
	fmt.Fprintf(&builder, "- baseline_file: `%s`\n", report.BaselineFile)
	fmt.Fprintf(&builder, "- matches: `%t`\n", report.Matches)
	fmt.Fprintf(&builder, "- mismatches: %d\n", report.MismatchCount)
	if report.Matches {
		fmt.Fprintf(&builder, "\n%s\n", identityScenarioBaselineMatchMessage(report.Kind))
		return builder.String()
	}
	builder.WriteString("\n## Mismatches\n\n")
	builder.WriteString("| Field | Expected | Actual |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, mismatch := range report.Mismatches {
		fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` |\n", markdownEscapeTableCell(mismatch.Field), markdownEscapeTableCell(mismatch.Left), markdownEscapeTableCell(mismatch.Right))
	}
	return builder.String()
}

func renderIdentityScenarioBaselineVerificationJUnit(report identityScenarioBaselineVerificationReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Mismatches))
	for _, mismatch := range report.Mismatches {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      mismatch.Field,
			ClassName: report.Kind + ".baseline",
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "baseline mismatch",
				Body:    fmt.Sprintf("%s expected=%q actual=%q", mismatch.Field, mismatch.Left, mismatch.Right),
			},
		})
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "baseline_matches",
			ClassName: report.Kind + ".baseline",
			SystemOut: identityScenarioBaselineMatchMessage(report.Kind),
		})
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      report.Title,
		Tests:     len(testCases),
		Failures:  report.MismatchCount,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func formatIdentityScenarioBaselineVerificationReport(report identityScenarioBaselineVerificationReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioBaselineVerificationText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioBaselineVerificationJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioBaselineVerificationMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario baseline verification report format %q", format)
	}
}

func printIdentityScenarioBaselineVerificationReport(report identityScenarioBaselineVerificationReport, failureMessage string) error {
	fmt.Print(renderIdentityScenarioBaselineVerificationText(report))
	if !report.Matches {
		return fmt.Errorf("%s", failureMessage)
	}
	return nil
}

func printIdentityScenarioBaselineVerificationReportFormatted(report identityScenarioBaselineVerificationReport, format, outputPath, failureMessage string) error {
	data, err := formatIdentityScenarioBaselineVerificationReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, report.Kind+" baseline verification"); err != nil {
		return err
	}
	if !report.Matches {
		return fmt.Errorf("%s", failureMessage)
	}
	return nil
}

func printIdentityScenarioDiffBaselineVerification(baselinePath string, mismatches []identityScenarioDiffEntry) error {
	report := newIdentityScenarioBaselineVerificationReport("identity-scenario-diff", "Identity scenario diff baseline verification", baselinePath, mismatches, nil)
	return printIdentityScenarioBaselineVerificationReport(report, "identity-scenario diff does not match baseline")
}

func printIdentityScenarioSuiteDiffBaselineVerification(baselinePath string, mismatches []identityScenarioDiffEntry) error {
	report := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite-diff", "Identity scenario suite diff baseline verification", baselinePath, mismatches, nil)
	return printIdentityScenarioBaselineVerificationReport(report, "identity-scenario suite diff does not match baseline")
}

func printIdentityScenarioSuiteDiffPackRunReport(report identityScenarioSuiteDiffPackRunReport) error {
	fmt.Printf("Identity scenario suite diff pack: %s\n", report.Name)
	fmt.Printf("pack_file: %s\n", report.PackFile)
	fmt.Printf("status: %s\n", report.Status)
	if report.ValidationOnly {
		fmt.Println("validation_only: true")
	}
	if report.Description != "" {
		fmt.Printf("description: %s\n", report.Description)
	}
	fmt.Println()
	for _, caseReport := range report.Cases {
		status := "OK"
		if caseReport.Outcome == "skipped" {
			status = "SKIP"
		} else if caseReport.Outcome == "waived" {
			status = "WAIVE"
		} else if caseReport.Outcome == "warning" {
			status = "WARN"
		} else if !caseReport.Success {
			status = "FAIL"
		}
		fmt.Printf("%-5s %s (%s -> %s) differences=%d", status, caseReport.Name, caseReport.Diff.LeftSuite, caseReport.Diff.RightSuite, caseReport.Diff.DifferenceCount)
		if len(caseReport.MetadataErrors) > 0 {
			fmt.Printf(" metadata_errors=%q", strings.Join(caseReport.MetadataErrors, ", "))
		} else if strings.TrimSpace(caseReport.SkipReason) != "" {
			fmt.Printf(" skip=%q", caseReport.SkipReason)
		} else if strings.TrimSpace(caseReport.Message) != "" {
			fmt.Printf(" message=%q", caseReport.Message)
		}
		if caseReport.Waiver != nil {
			fmt.Printf(" waiver_until=%q", caseReport.Waiver.Until)
			if caseReport.WaiverExpired {
				fmt.Printf(" waiver_expired=true")
			}
			if caseReport.WaiverExpiring {
				fmt.Printf(" waiver_expiring=true")
			}
		}
		fmt.Println()
	}
	fmt.Println()
	fmt.Printf("Pack summary: %d cases, %d selected, %d skipped, %d passed, %d warnings, %d waived, %d failed", report.CaseCount, report.SelectedCount, report.SkippedCount, report.Passed, report.Warnings, report.Waived, report.Failed)
	if report.ActiveWaivers > 0 {
		fmt.Printf(", %d active waivers", report.ActiveWaivers)
	}
	if report.ExpiredWaivers > 0 || report.ExpiringWaivers > 0 {
		fmt.Printf(", %d expired waivers, %d expiring waivers", report.ExpiredWaivers, report.ExpiringWaivers)
	}
	if report.MetadataErrors > 0 {
		fmt.Printf(", %d metadata errors", report.MetadataErrors)
	}
	if len(report.GateFailures) > 0 {
		fmt.Printf(", gate failures=%s", strings.Join(report.GateFailures, ","))
	}
	fmt.Println()
	if len(report.OwnerSummary) > 0 {
		fmt.Println("Owner summary:")
		for _, owner := range report.OwnerSummary {
			fmt.Printf("  %s: %d selected, %d skipped, %d passed, %d warnings, %d waived, %d failed", owner.Owner, owner.Selected, owner.Skipped, owner.Passed, owner.Warnings, owner.Waived, owner.Failed)
			if owner.MetadataErrors > 0 {
				fmt.Printf(", %d metadata errors", owner.MetadataErrors)
			}
			fmt.Println()
		}
	}
	if report.MinSelected > 0 && report.SelectedCount < report.MinSelected {
		return fmt.Errorf("identity-scenario suite diff pack selected %d case(s), below min-selected %d", report.SelectedCount, report.MinSelected)
	}
	if len(report.GateFailures) > 0 {
		return fmt.Errorf("identity-scenario suite diff pack gate(s) failed: %s", strings.Join(report.GateFailures, ", "))
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario suite diff pack failed")
	}
	return nil
}

func printIdentityScenarioSuiteDiffPackBaselineVerification(baselinePath string, mismatches []identityScenarioDiffEntry) error {
	report := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite-diff-pack", "Identity scenario suite diff pack baseline verification", baselinePath, mismatches, nil)
	return printIdentityScenarioBaselineVerificationReport(report, "identity-scenario suite diff pack does not match baseline")
}

func normalizeIdentityScenarioReportFormat(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "text", "plain":
		return "text", nil
	case "json":
		return "json", nil
	case "junit", "junit-xml", "xml":
		return "junit", nil
	case "markdown", "md":
		return "markdown", nil
	default:
		return "", fmt.Errorf("unsupported identity-scenario report format %q; choose text, json, junit, or markdown", value)
	}
}

func formatIdentityScenarioSuiteCIPresetExplain(explain identityScenarioSuiteCIPresetExplain, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md":
		return []byte(renderIdentityScenarioSuiteCIPresetExplainMarkdown(explain)), nil
	case "json":
		data, err := json.MarshalIndent(explain, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-ci-preset supports --format json or markdown")
	}
}

func renderIdentityScenarioSuiteCIPresetExplainMarkdown(explain identityScenarioSuiteCIPresetExplain) string {
	name := strings.TrimSpace(explain.Name)
	if name == "" {
		name = "ci-preset"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario CI Preset: %s\n\n", name)
	fmt.Fprintf(&builder, "- description: %s\n", explain.Description)
	fmt.Fprintf(&builder, "- honors_explicit_overrides: %t\n", explain.HonorsExplicitOverrides)
	if len(explain.MutuallyExclusive) > 0 {
		fmt.Fprintf(&builder, "- mutually_exclusive: %s\n", strings.Join(explain.MutuallyExclusive, ", "))
	}
	builder.WriteString("\n## Defaults\n\n")
	builder.WriteString("| flag | value | description |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, setting := range explain.Defaults {
		fmt.Fprintf(&builder, "| %s | %s | %s |\n", setting.Flag, identityScenarioSuiteCIPresetValueText(setting.Value), markdownEscapeTableCell(setting.Description))
	}
	if len(explain.UnsetByDefault) > 0 {
		builder.WriteString("\n## Unset By Default\n\n")
		for _, flag := range explain.UnsetByDefault {
			fmt.Fprintf(&builder, "- %s\n", flag)
		}
	}
	return builder.String()
}

func identityScenarioSuiteCIPresetValueText(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return markdownEscapeTableCell(typed)
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func explainIdentityScenarioCIFailures(paths []string, options identityScenarioCIFailureOptions) (identityScenarioCIFailureReport, error) {
	sarifRunID, err := identityScenarioCIWorkflowNormalizeSingleLineValue(options.SARIFRunID, "--sarif-run-id")
	if err != nil {
		return identityScenarioCIFailureReport{}, err
	}
	report := identityScenarioCIFailureReport{
		ArtifactCount: len(paths),
		Success:       true,
		Status:        "passed",
		SARIFRunID:    sarifRunID,
	}
	seenCommands := make(map[string]struct{})
	seenPlanCommands := make(map[string]struct{})
	seenRefreshCommands := make(map[string]struct{})
	seenSelectionSummaries := make(map[string]int)
	for _, rawPath := range paths {
		path := strings.TrimSpace(rawPath)
		if path == "" {
			continue
		}
		artifactSummary := identityScenarioCIFailureArtifactSummary{
			Artifact: path,
			Status:   "pending",
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if options.IgnoreMissing && os.IsNotExist(err) {
				report.MissingArtifacts = append(report.MissingArtifacts, path)
				artifactSummary.Source = "missing"
				artifactSummary.Status = "missing"
				report.ArtifactSummaries = append(report.ArtifactSummaries, artifactSummary)
				continue
			}
			return report, fmt.Errorf("failed to read CI failure artifact %q: %w", path, err)
		}
		if summary, ok := identityScenarioCIFailureSelectionSummaryFromArtifact(path, data); ok {
			artifactSummary.SelectionSummary = true
			key := identityScenarioCIFailureSelectionSummaryKey(summary)
			if index, exists := seenSelectionSummaries[key]; exists {
				if identityScenarioCIFailureSelectionSummaryRicher(summary, report.SelectionSummaries[index]) {
					report.SelectionSummaries[index] = summary
				}
			} else {
				report.SelectionSummaries = append(report.SelectionSummaries, summary)
				seenSelectionSummaries[key] = len(report.SelectionSummaries) - 1
			}
		}
		planCommands := identityScenarioCIFailurePlanCommandsFromArtifact(path, data)
		artifactSummary.PlanCommandCount = len(planCommands)
		for _, command := range planCommands {
			if _, exists := seenPlanCommands[command]; exists {
				continue
			}
			report.PlanCommands = append(report.PlanCommands, command)
			seenPlanCommands[command] = struct{}{}
		}
		refreshCommands := identityScenarioCIFailureBaselineRefreshCommandsFromArtifact(path, data)
		artifactSummary.BaselineRefreshCommandCount = len(refreshCommands)
		for _, command := range refreshCommands {
			if _, exists := seenRefreshCommands[command]; exists {
				continue
			}
			report.BaselineRefreshCommands = append(report.BaselineRefreshCommands, command)
			seenRefreshCommands[command] = struct{}{}
		}
		findings, source, err := identityScenarioCIFailureFindingsFromArtifact(path, data)
		artifactSummary.Source = source
		artifactSummary.FindingCount = len(findings)
		if err != nil {
			artifactSummary.Status = "warning"
			artifactSummary.Warning = err.Error()
			report.ParseWarnings = append(report.ParseWarnings, err.Error())
			report.ArtifactSummaries = append(report.ArtifactSummaries, artifactSummary)
			if source == "" {
				continue
			}
		} else {
			artifactSummary.Status = "parsed"
			report.ArtifactSummaries = append(report.ArtifactSummaries, artifactSummary)
		}
		report.ParsedArtifacts++
		for _, finding := range findings {
			finding.ReproduceCommand = identityScenarioCIFailureReproduceCommand(finding)
			finding.Fingerprint = identityScenarioCIFailureFindingFingerprint(finding)
			if finding.ReproduceCommand != "" {
				if _, exists := seenCommands[finding.ReproduceCommand]; !exists {
					report.NextCommands = append(report.NextCommands, finding.ReproduceCommand)
					seenCommands[finding.ReproduceCommand] = struct{}{}
				}
			}
			report.Findings = append(report.Findings, finding)
		}
	}
	fingerprintFilters := identityScenarioCIFailureNormalizeFingerprintFilters(options.Fingerprints)
	if len(fingerprintFilters) > 0 {
		report.FingerprintFilters = fingerprintFilters
		identityScenarioCIFailureApplyFingerprintFilter(&report, fingerprintFilters)
	}
	targetFilters := identityScenarioCIFailureNormalizeTargetFilters(options.Targets)
	if len(targetFilters) > 0 {
		report.TargetFilters = identityScenarioCIFailureFormatTargetFilters(targetFilters)
		identityScenarioCIFailureApplyTargetFilter(&report, targetFilters)
	}
	severityFilters := identityScenarioCIFailureNormalizeSeverityFilters(options.Severities)
	if len(severityFilters) > 0 {
		report.SeverityFilters = severityFilters
		identityScenarioCIFailureApplySeverityFilter(&report, severityFilters)
	}
	auditFilters := identityScenarioCIFailureNormalizeTextFilters(options.Audits)
	if len(auditFilters) > 0 {
		report.AuditFilters = auditFilters
		identityScenarioCIFailureApplyAuditFilter(&report, auditFilters)
	}
	identityScenarioCIFailureFinalizeReport(&report)
	return report, nil
}

func identityScenarioCIFailureFinalizeReport(report *identityScenarioCIFailureReport) {
	identityScenarioCIFailureFinalizeArtifactSummaries(report)
	report.FailureCount = len(report.Findings)
	report.Success = report.FailureCount == 0
	report.Status = "passed"
	if report.FailureCount > 0 {
		report.Status = "failed"
	}
	report.ArtifactStatusSummaries = identityScenarioCIFailureBuildArtifactStatusSummaries(report.ArtifactSummaries)
	report.SeveritySummaries = identityScenarioCIFailureBuildSeveritySummaries(report.Findings)
	report.FindingSummaries = identityScenarioCIFailureBuildFindingSummaries(report.Findings)
	selectionSummariesForRollups := report.SelectionSummaries
	if identityScenarioCIFailureReportHasFindingFilters(*report) {
		selectionSummariesForRollups = nil
	}
	report.GateSummaries = identityScenarioCIFailureBuildGateSummaries(report.Findings, selectionSummariesForRollups)
	report.CommandSummaries = identityScenarioCIFailureBuildCommandSummaries(report)
	report.TargetSummaries = identityScenarioCIFailureBuildTargetSummaries(report.Findings, selectionSummariesForRollups)
}

func identityScenarioCIFailureFinalizeArtifactSummaries(report *identityScenarioCIFailureReport) {
	missingArtifacts := make([]string, 0)
	parseWarnings := make([]string, 0)
	for index := range report.ArtifactSummaries {
		summary := &report.ArtifactSummaries[index]
		summary.Fingerprint = identityScenarioCIFailureArtifactHealthFingerprintValue(*summary)
		switch strings.ToLower(strings.TrimSpace(summary.Status)) {
		case "missing":
			missingArtifacts = identityScenarioCIFailureAppendUnique(missingArtifacts, summary.Artifact)
		case "warning":
			warning := identityScenarioCIFailureFirstNonEmpty(summary.Warning, summary.Artifact)
			parseWarnings = identityScenarioCIFailureAppendUnique(parseWarnings, warning)
		}
	}
	report.MissingArtifacts = missingArtifacts
	report.ParseWarnings = parseWarnings
}

func identityScenarioCIFailureReportHasFindingFilters(report identityScenarioCIFailureReport) bool {
	return len(report.FingerprintFilters) > 0 || len(report.TargetFilters) > 0 || len(report.SeverityFilters) > 0 || len(report.AuditFilters) > 0
}

func identityScenarioCIFailureNormalizeFingerprintFilters(values []string) []string {
	filters := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			value := strings.ToLower(strings.TrimSpace(part))
			if value == "" {
				continue
			}
			if _, exists := seen[value]; exists {
				continue
			}
			filters = append(filters, value)
			seen[value] = struct{}{}
		}
	}
	return filters
}

func identityScenarioCIFailureApplyFingerprintFilter(report *identityScenarioCIFailureReport, filters []string) {
	filterSet := make(map[string]struct{}, len(filters))
	for _, filter := range filters {
		filterSet[strings.ToLower(strings.TrimSpace(filter))] = struct{}{}
	}
	findingCountsByArtifact := identityScenarioCIFailureApplyFindingFilter(report, func(finding identityScenarioCIFailureFinding) bool {
		fingerprint := strings.ToLower(strings.TrimSpace(identityScenarioCIFailureFindingFingerprintValue(finding)))
		_, matches := filterSet[fingerprint]
		return matches
	})
	if identityScenarioCIFailureHasArtifactHealthFingerprintFilter(filters) {
		identityScenarioCIFailureApplyArtifactHealthFingerprintFilter(report, filterSet, findingCountsByArtifact)
	}
}

func identityScenarioCIFailureHasArtifactHealthFingerprintFilter(filters []string) bool {
	for _, filter := range filters {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(filter)), "iah-") {
			return true
		}
	}
	return false
}

func identityScenarioCIFailureApplyArtifactHealthFingerprintFilter(report *identityScenarioCIFailureReport, filterSet map[string]struct{}, findingCountsByArtifact map[string]int) {
	filteredSummaries := make([]identityScenarioCIFailureArtifactSummary, 0, len(report.ArtifactSummaries))
	for _, summary := range report.ArtifactSummaries {
		fingerprint := strings.ToLower(strings.TrimSpace(identityScenarioCIFailureArtifactHealthFingerprintValue(summary)))
		_, matchesArtifactHealth := filterSet[fingerprint]
		if matchesArtifactHealth || findingCountsByArtifact[summary.Artifact] > 0 {
			filteredSummaries = append(filteredSummaries, summary)
		}
	}
	report.ArtifactSummaries = filteredSummaries
}

func identityScenarioCIFailureApplyFindingFilter(report *identityScenarioCIFailureReport, matches func(identityScenarioCIFailureFinding) bool) map[string]int {
	filteredFindings := make([]identityScenarioCIFailureFinding, 0, len(report.Findings))
	findingCountsByArtifact := make(map[string]int)
	for _, finding := range report.Findings {
		if !matches(finding) {
			continue
		}
		filteredFindings = append(filteredFindings, finding)
		findingCountsByArtifact[finding.Artifact]++
	}
	report.Findings = filteredFindings
	report.NextCommands = identityScenarioCIFailureNextCommandsFromFindings(filteredFindings)
	for index := range report.ArtifactSummaries {
		report.ArtifactSummaries[index].FindingCount = findingCountsByArtifact[report.ArtifactSummaries[index].Artifact]
	}
	return findingCountsByArtifact
}

func identityScenarioCIFailureNormalizeTargetFilters(values []string) []identityScenarioCIFailureTargetFilter {
	filters := make([]identityScenarioCIFailureTargetFilter, 0, len(values))
	seen := make(map[string]struct{})
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			filter := identityScenarioCIFailureParseTargetFilter(part)
			if filter.Target == "" {
				continue
			}
			key := filter.Kind + "\x00" + filter.Target
			if _, exists := seen[key]; exists {
				continue
			}
			filters = append(filters, filter)
			seen[key] = struct{}{}
		}
	}
	return filters
}

func identityScenarioCIFailureParseTargetFilter(value string) identityScenarioCIFailureTargetFilter {
	value = strings.TrimSpace(value)
	if value == "" {
		return identityScenarioCIFailureTargetFilter{}
	}
	if before, after, ok := strings.Cut(value, ":"); ok {
		kind := strings.ToLower(strings.TrimSpace(before))
		target := strings.TrimSpace(after)
		switch kind {
		case "artifact", "baseline", "matrix", "scenario", "suite":
			return identityScenarioCIFailureTargetFilter{Kind: kind, Target: target}
		}
	}
	return identityScenarioCIFailureTargetFilter{Target: value}
}

func identityScenarioCIFailureFormatTargetFilters(filters []identityScenarioCIFailureTargetFilter) []string {
	values := make([]string, 0, len(filters))
	for _, filter := range filters {
		if filter.Target == "" {
			continue
		}
		if filter.Kind != "" {
			values = append(values, filter.Kind+":"+filter.Target)
			continue
		}
		values = append(values, filter.Target)
	}
	return values
}

func identityScenarioCIFailureApplyTargetFilter(report *identityScenarioCIFailureReport, filters []identityScenarioCIFailureTargetFilter) {
	findingCountsByArtifact := identityScenarioCIFailureApplyFindingFilter(report, func(finding identityScenarioCIFailureFinding) bool {
		return identityScenarioCIFailureFindingMatchesTargetFilters(finding, filters)
	})
	if identityScenarioCIFailureHasArtifactTargetFilter(*report, filters) {
		identityScenarioCIFailureApplyArtifactTargetFilter(report, filters, findingCountsByArtifact)
	}
}

func identityScenarioCIFailureHasArtifactTargetFilter(report identityScenarioCIFailureReport, filters []identityScenarioCIFailureTargetFilter) bool {
	artifacts := make(map[string]struct{}, len(report.ArtifactSummaries))
	for _, summary := range report.ArtifactSummaries {
		if artifact := strings.TrimSpace(summary.Artifact); artifact != "" {
			artifacts[artifact] = struct{}{}
		}
	}
	for _, filter := range filters {
		if strings.TrimSpace(filter.Target) == "" {
			continue
		}
		if filter.Kind == "artifact" {
			return true
		}
		if filter.Kind == "" {
			if _, exists := artifacts[filter.Target]; exists {
				return true
			}
		}
	}
	return false
}

func identityScenarioCIFailureApplyArtifactTargetFilter(report *identityScenarioCIFailureReport, filters []identityScenarioCIFailureTargetFilter, findingCountsByArtifact map[string]int) {
	filteredSummaries := make([]identityScenarioCIFailureArtifactSummary, 0, len(report.ArtifactSummaries))
	for _, summary := range report.ArtifactSummaries {
		if identityScenarioCIFailureArtifactSummaryMatchesTargetFilters(summary, filters) || findingCountsByArtifact[summary.Artifact] > 0 {
			filteredSummaries = append(filteredSummaries, summary)
		}
	}
	report.ArtifactSummaries = filteredSummaries
}

func identityScenarioCIFailureArtifactSummaryMatchesTargetFilters(summary identityScenarioCIFailureArtifactSummary, filters []identityScenarioCIFailureTargetFilter) bool {
	artifact := strings.TrimSpace(summary.Artifact)
	if artifact == "" {
		return false
	}
	for _, filter := range filters {
		if filter.Target == "" {
			continue
		}
		if filter.Kind != "" && filter.Kind != "artifact" {
			continue
		}
		if filter.Target == artifact {
			return true
		}
	}
	return false
}

func identityScenarioCIFailureFindingMatchesTargetFilters(finding identityScenarioCIFailureFinding, filters []identityScenarioCIFailureTargetFilter) bool {
	if len(filters) == 0 {
		return true
	}
	kind, target := identityScenarioCIFailureFindingTarget(finding)
	for _, filter := range filters {
		if filter.Target == "" {
			continue
		}
		if filter.Kind != "" && filter.Kind != kind {
			continue
		}
		if filter.Target == target {
			return true
		}
	}
	return false
}

func identityScenarioCIFailureNormalizeSeverityFilters(values []string) []string {
	filters := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			value := identityScenarioCIFailureCanonicalSeverity(part)
			if _, exists := seen[value]; exists {
				continue
			}
			filters = append(filters, value)
			seen[value] = struct{}{}
		}
	}
	return filters
}

func identityScenarioCIFailureApplySeverityFilter(report *identityScenarioCIFailureReport, filters []string) {
	filterSet := make(map[string]struct{}, len(filters))
	for _, filter := range filters {
		filterSet[identityScenarioCIFailureCanonicalSeverity(filter)] = struct{}{}
	}
	identityScenarioCIFailureApplyFindingFilter(report, func(finding identityScenarioCIFailureFinding) bool {
		_, matches := filterSet[identityScenarioCIFailureCanonicalSeverity(finding.Severity)]
		return matches
	})
}

func identityScenarioCIFailureNormalizeTextFilters(values []string) []string {
	filters := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			value := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(part)), " "))
			if value == "" {
				continue
			}
			if _, exists := seen[value]; exists {
				continue
			}
			filters = append(filters, value)
			seen[value] = struct{}{}
		}
	}
	return filters
}

func identityScenarioCIFailureApplyAuditFilter(report *identityScenarioCIFailureReport, filters []string) {
	identityScenarioCIFailureApplyFindingFilter(report, func(finding identityScenarioCIFailureFinding) bool {
		audit := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(finding.AuditSummary)), " "))
		if audit == "" {
			return false
		}
		for _, filter := range filters {
			if strings.Contains(audit, filter) {
				return true
			}
		}
		return false
	})
}

func identityScenarioCIFailureNextCommandsFromFindings(findings []identityScenarioCIFailureFinding) []string {
	commands := make([]string, 0)
	seen := make(map[string]struct{})
	for _, finding := range findings {
		command := strings.TrimSpace(finding.ReproduceCommand)
		if command == "" {
			continue
		}
		if _, exists := seen[command]; exists {
			continue
		}
		commands = append(commands, command)
		seen[command] = struct{}{}
	}
	return commands
}

func identityScenarioCIFailureBuildArtifactStatusSummaries(summaries []identityScenarioCIFailureArtifactSummary) []identityScenarioCIFailureArtifactStatusSummary {
	if len(summaries) == 0 {
		return nil
	}
	groups := make(map[string]*identityScenarioCIFailureArtifactStatusSummary)
	for _, summary := range summaries {
		status := identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown")
		source := identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown")
		key := status + "\x00" + source
		group := groups[key]
		if group == nil {
			group = &identityScenarioCIFailureArtifactStatusSummary{
				Status: status,
				Source: source,
			}
			groups[key] = group
		}
		group.Count++
		group.Artifacts = identityScenarioCIFailureAppendUnique(group.Artifacts, summary.Artifact)
	}
	rollups := make([]identityScenarioCIFailureArtifactStatusSummary, 0, len(groups))
	for _, group := range groups {
		rollups = append(rollups, *group)
	}
	sort.Slice(rollups, func(i, j int) bool {
		leftRank := identityScenarioCIFailureArtifactStatusRank(rollups[i].Status)
		rightRank := identityScenarioCIFailureArtifactStatusRank(rollups[j].Status)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		if rollups[i].Status != rollups[j].Status {
			return rollups[i].Status < rollups[j].Status
		}
		return rollups[i].Source < rollups[j].Source
	})
	return rollups
}

func identityScenarioCIFailureArtifactStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "missing":
		return 0
	case "warning":
		return 1
	case "parsed":
		return 2
	default:
		return 3
	}
}

func identityScenarioCIFailureBuildSeveritySummaries(findings []identityScenarioCIFailureFinding) []identityScenarioCIFailureSeveritySummary {
	if len(findings) == 0 {
		return nil
	}
	groups := make(map[string]*identityScenarioCIFailureSeveritySummary)
	for _, finding := range findings {
		severity := identityScenarioCIFailureCanonicalSeverity(finding.Severity)
		level := identityScenarioCIFailureFindingAnnotationLevel(finding)
		key := severity + "\x00" + level
		summary := groups[key]
		if summary == nil {
			summary = &identityScenarioCIFailureSeveritySummary{
				Severity:        severity,
				AnnotationLevel: level,
			}
			groups[key] = summary
		}
		summary.Count++
		summary.Artifacts = identityScenarioCIFailureAppendUnique(summary.Artifacts, finding.Artifact)
		summary.Findings = identityScenarioCIFailureAppendUnique(summary.Findings, identityScenarioCIFailureFindingSummaryName(finding, identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures)))
	}
	summaries := make([]identityScenarioCIFailureSeveritySummary, 0, len(groups))
	for _, summary := range groups {
		sort.Strings(summary.Findings)
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		left := summaries[i]
		right := summaries[j]
		leftRank := identityScenarioCIFailureAnnotationLevelRank(left.AnnotationLevel)
		rightRank := identityScenarioCIFailureAnnotationLevelRank(right.AnnotationLevel)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		if left.Count != right.Count {
			return left.Count > right.Count
		}
		return left.Severity < right.Severity
	})
	return summaries
}

func identityScenarioCIFailureCanonicalSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "failed", "failure", "error", "blocked", "block":
		return "failure"
	case "warning", "warn":
		return "warning"
	case "notice", "info", "informational":
		return "notice"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func identityScenarioCIFailureAnnotationLevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return 0
	case "warning":
		return 1
	case "notice":
		return 2
	default:
		return 3
	}
}

func identityScenarioCIFailureBuildFindingSummaries(findings []identityScenarioCIFailureFinding) []identityScenarioCIFailureFindingSummary {
	if len(findings) == 0 {
		return nil
	}
	groups := make(map[string]*identityScenarioCIFailureFindingSummary)
	artifactSeen := make(map[string]map[string]struct{})
	for _, finding := range findings {
		gates := identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures)
		source := identityScenarioCIFailureFirstNonEmpty(finding.Source, "unknown")
		severity := identityScenarioCIFailureFirstNonEmpty(finding.Severity, "failure")
		name := identityScenarioCIFailureFindingSummaryName(finding, gates)
		message := identityScenarioCIFailureFirstNonEmpty(finding.Message, finding.Detail)
		fingerprint := identityScenarioCIFailureFindingFingerprintValue(finding)
		key := strings.Join([]string{source, severity, name, message, strings.Join(gates, ",")}, "\x00")
		summary := groups[key]
		if summary == nil {
			summary = &identityScenarioCIFailureFindingSummary{
				Source:           source,
				Severity:         severity,
				Finding:          name,
				Message:          message,
				GateFailures:     gates,
				ReproduceCommand: finding.ReproduceCommand,
			}
			groups[key] = summary
			artifactSeen[key] = make(map[string]struct{})
		}
		summary.Count++
		summary.Fingerprints = identityScenarioCIFailureAppendUnique(summary.Fingerprints, fingerprint)
		summary.AuditSummaries = identityScenarioCIFailureAppendUnique(summary.AuditSummaries, finding.AuditSummary)
		if finding.Artifact != "" {
			if _, exists := artifactSeen[key][finding.Artifact]; !exists {
				artifactSeen[key][finding.Artifact] = struct{}{}
				summary.Artifacts = append(summary.Artifacts, finding.Artifact)
			}
		}
		if summary.ReproduceCommand == "" {
			summary.ReproduceCommand = finding.ReproduceCommand
		}
	}
	summaries := make([]identityScenarioCIFailureFindingSummary, 0, len(groups))
	for _, summary := range groups {
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		left := summaries[i]
		right := summaries[j]
		if left.Count != right.Count {
			return left.Count > right.Count
		}
		leftSeverityRank := identityScenarioCIFailureAnnotationLevelRank(identityScenarioCIFailureAnnotationLevelForSeverity(left.Severity))
		rightSeverityRank := identityScenarioCIFailureAnnotationLevelRank(identityScenarioCIFailureAnnotationLevelForSeverity(right.Severity))
		if leftSeverityRank != rightSeverityRank {
			return leftSeverityRank < rightSeverityRank
		}
		if left.Severity != right.Severity {
			return left.Severity < right.Severity
		}
		if left.Source != right.Source {
			return left.Source < right.Source
		}
		if left.Finding != right.Finding {
			return left.Finding < right.Finding
		}
		return left.Message < right.Message
	})
	return summaries
}

func identityScenarioCIFailureFindingSummaryName(finding identityScenarioCIFailureFinding, gates []string) string {
	if len(gates) > 0 {
		return "gate_failures"
	}
	return identityScenarioCIFailureFirstNonEmpty(finding.Name, finding.ClassName, "failure")
}

func identityScenarioCIFailureFindingFingerprintValue(finding identityScenarioCIFailureFinding) string {
	if fingerprint := strings.TrimSpace(finding.Fingerprint); fingerprint != "" {
		return fingerprint
	}
	return identityScenarioCIFailureFindingFingerprint(finding)
}

func identityScenarioCIFailureFindingFingerprint(finding identityScenarioCIFailureFinding) string {
	gates := identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures)
	sort.Strings(gates)
	targetKind, target := identityScenarioCIFailureFindingTarget(finding)
	parts := []string{
		identityScenarioCIFailureFingerprintPart(finding.Source),
		identityScenarioCIFailureCanonicalSeverity(finding.Severity),
		identityScenarioCIFailureFingerprintPart(identityScenarioCIFailureFindingSummaryName(finding, gates)),
		identityScenarioCIFailureFingerprintPart(targetKind),
		identityScenarioCIFailureFingerprintPart(target),
		identityScenarioCIFailureFingerprintPart(strings.Join(gates, ",")),
		identityScenarioCIFailureFingerprintPart(identityScenarioCIFailureFirstNonEmpty(finding.Message, finding.Detail)),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("isf-%x", sum[:8])
}

func identityScenarioCIFailureFingerprintPart(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func identityScenarioCIFailureBuildGateSummaries(findings []identityScenarioCIFailureFinding, selections []identityScenarioCIFailureSelectionSummary) []identityScenarioCIFailureGateSummary {
	groups := make(map[string]*identityScenarioCIFailureGateSummary)
	seenMentions := make(map[string]struct{})
	addMention := func(gate, artifact, target, command string) {
		gate = strings.TrimSpace(gate)
		if gate == "" {
			return
		}
		target = strings.TrimSpace(target)
		artifact = strings.TrimSpace(artifact)
		mentionKey := strings.Join([]string{gate, artifact, target}, "\x00")
		if _, exists := seenMentions[mentionKey]; exists {
			return
		}
		seenMentions[mentionKey] = struct{}{}
		summary := groups[gate]
		if summary == nil {
			summary = &identityScenarioCIFailureGateSummary{Gate: gate}
			groups[gate] = summary
		}
		summary.Mentions++
		summary.Artifacts = identityScenarioCIFailureAppendUnique(summary.Artifacts, artifact)
		summary.Targets = identityScenarioCIFailureAppendUnique(summary.Targets, target)
		if summary.ReproduceCommand == "" {
			summary.ReproduceCommand = strings.TrimSpace(command)
		}
	}
	for _, finding := range findings {
		target := identityScenarioCIFailureFirstNonEmpty(finding.MatrixFile, finding.SuiteFile, finding.ScenarioFile, finding.BaselineFile)
		for _, gate := range identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures) {
			addMention(gate, finding.Artifact, target, finding.ReproduceCommand)
		}
	}
	for _, selection := range selections {
		for _, gate := range identityScenarioCIFailureNormalizeGateFailures(selection.GateFailures) {
			addMention(gate, selection.Artifact, selection.File, "")
		}
	}
	if len(groups) == 0 {
		return nil
	}
	summaries := make([]identityScenarioCIFailureGateSummary, 0, len(groups))
	for _, summary := range groups {
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		left := summaries[i]
		right := summaries[j]
		if left.Mentions != right.Mentions {
			return left.Mentions > right.Mentions
		}
		return left.Gate < right.Gate
	})
	return summaries
}

func identityScenarioCIFailureAppendUnique(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func identityScenarioCIFailureBuildCommandSummaries(report *identityScenarioCIFailureReport) []identityScenarioCIFailureCommandSummary {
	if report == nil {
		return nil
	}
	summaries := make([]identityScenarioCIFailureCommandSummary, 0, 3)
	add := func(category string, commands []string) {
		if len(commands) == 0 {
			return
		}
		summary := identityScenarioCIFailureCommandSummary{
			Category: category,
			Count:    len(commands),
		}
		if len(commands) > 0 {
			summary.FirstCommand = commands[0]
		}
		summaries = append(summaries, summary)
	}
	add("reproduce", report.NextCommands)
	add("plan", report.PlanCommands)
	add("baseline_refresh", report.BaselineRefreshCommands)
	return summaries
}

func identityScenarioCIFailureBuildTargetSummaries(findings []identityScenarioCIFailureFinding, selections []identityScenarioCIFailureSelectionSummary) []identityScenarioCIFailureTargetSummary {
	groups := make(map[string]*identityScenarioCIFailureTargetSummary)
	targetFor := func(kind, target string) *identityScenarioCIFailureTargetSummary {
		kind = identityScenarioCIFailureFirstNonEmpty(kind, "artifact")
		target = strings.TrimSpace(target)
		if target == "" {
			return nil
		}
		key := kind + "\x00" + target
		summary := groups[key]
		if summary == nil {
			summary = &identityScenarioCIFailureTargetSummary{Kind: kind, Target: target}
			groups[key] = summary
		}
		return summary
	}
	for _, finding := range findings {
		kind, target := identityScenarioCIFailureFindingTarget(finding)
		summary := targetFor(kind, target)
		if summary == nil {
			continue
		}
		summary.FindingCount++
		summary.Artifacts = identityScenarioCIFailureAppendUnique(summary.Artifacts, finding.Artifact)
		summary.Fingerprints = identityScenarioCIFailureAppendUnique(summary.Fingerprints, identityScenarioCIFailureFindingFingerprintValue(finding))
		for _, gate := range identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures) {
			summary.GateFailures = identityScenarioCIFailureAppendUnique(summary.GateFailures, gate)
		}
		if summary.ReproduceCommand == "" {
			summary.ReproduceCommand = finding.ReproduceCommand
		}
	}
	for _, selection := range selections {
		if len(selection.GateFailures) == 0 {
			continue
		}
		kind := identityScenarioCIFailureFirstNonEmpty(selection.Kind, "selection")
		summary := targetFor(kind, selection.File)
		if summary == nil {
			continue
		}
		summary.Artifacts = identityScenarioCIFailureAppendUnique(summary.Artifacts, selection.Artifact)
		for _, gate := range identityScenarioCIFailureNormalizeGateFailures(selection.GateFailures) {
			summary.GateFailures = identityScenarioCIFailureAppendUnique(summary.GateFailures, gate)
		}
		if summary.ReproduceCommand == "" {
			summary.ReproduceCommand = identityScenarioCIFailureTargetGateCommand(kind, selection.File)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	summaries := make([]identityScenarioCIFailureTargetSummary, 0, len(groups))
	for _, summary := range groups {
		if summary.ReproduceCommand == "" && len(summary.GateFailures) > 0 {
			summary.ReproduceCommand = identityScenarioCIFailureTargetGateCommand(summary.Kind, summary.Target)
		}
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		left := summaries[i]
		right := summaries[j]
		if left.FindingCount != right.FindingCount {
			return left.FindingCount > right.FindingCount
		}
		if len(left.GateFailures) != len(right.GateFailures) {
			return len(left.GateFailures) > len(right.GateFailures)
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		return left.Target < right.Target
	})
	return summaries
}

func identityScenarioCIFailureFindingTarget(finding identityScenarioCIFailureFinding) (string, string) {
	if finding.ScenarioFile != "" {
		return "scenario", finding.ScenarioFile
	}
	if finding.MatrixFile != "" {
		return "matrix", finding.MatrixFile
	}
	if finding.SuiteFile != "" {
		return "suite", finding.SuiteFile
	}
	if finding.BaselineFile != "" {
		return "baseline", finding.BaselineFile
	}
	if finding.Artifact != "" {
		return "artifact", finding.Artifact
	}
	return "", ""
}

func identityScenarioCIFailureTargetGateCommand(kind, target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "matrix":
		return "iket gateway identity-scenario explain-matrix-gate-failures " + identityScenarioCIWorkflowShellQuote(target) + " --format markdown"
	case "suite", "selection":
		return "iket gateway identity-scenario explain-gate-failures " + identityScenarioCIWorkflowShellQuote(target) + " --format markdown"
	default:
		return ""
	}
}

func identityScenarioCIFailureSelectionSummaryFromArtifact(path string, data []byte) (identityScenarioCIFailureSelectionSummary, bool) {
	trimmed := strings.TrimSpace(string(data))
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".xml") || strings.HasPrefix(trimmed, "<") {
		return identityScenarioCIFailureSelectionSummary{}, false
	}
	if strings.HasSuffix(lowerPath, ".json") || strings.HasPrefix(trimmed, "{") {
		var payload map[string]interface{}
		if err := json.Unmarshal(data, &payload); err != nil {
			return identityScenarioCIFailureSelectionSummary{}, false
		}
		summary := identityScenarioCIFailureSelectionSummaryFromJSON(path, payload)
		return summary, identityScenarioCIFailureSelectionSummaryUseful(summary)
	}
	summary := identityScenarioCIFailureSelectionSummaryFromText(path, trimmed)
	return summary, identityScenarioCIFailureSelectionSummaryUseful(summary)
}

func identityScenarioCIFailureSelectionSummaryFromJSON(path string, payload map[string]interface{}) identityScenarioCIFailureSelectionSummary {
	summary := identityScenarioCIFailureSelectionSummary{
		Artifact:           path,
		Total:              identityScenarioCIJSONInt(payload, "total_cases"),
		Selected:           identityScenarioCIJSONInt(payload, "selected_count"),
		Skipped:            identityScenarioCIJSONInt(payload, "skipped_count"),
		MetadataErrorCount: identityScenarioCIJSONInt(payload, "metadata_error_count"),
		GateFailures:       identityScenarioCIFailureNormalizeGateFailures(identityScenarioCIJSONStringSlice(payload, "gate_failures")),
	}
	if matrixFile := identityScenarioCIJSONString(payload, "matrix_file"); matrixFile != "" {
		summary.Kind = "matrix"
		summary.File = matrixFile
	} else if suiteFile := identityScenarioCIJSONString(payload, "suite_file"); suiteFile != "" {
		summary.Kind = "suite"
		summary.File = suiteFile
		if summary.Total == 0 {
			summary.Total = identityScenarioCIJSONInt(payload, "total_scenarios")
		}
	} else {
		summary.Total = identityScenarioCIFailureFirstNonZero(summary.Total, identityScenarioCIJSONInt(payload, "total_scenarios"))
	}
	if summary.Kind == "" && summary.Total > 0 {
		if identityScenarioCIJSONInt(payload, "total_cases") > 0 {
			summary.Kind = "matrix"
		} else {
			summary.Kind = "suite"
		}
	}
	identityScenarioCIFailureAddSelectionRollupsFromPayload(&summary, payload)
	return summary
}

func identityScenarioCIFailureSelectionSummaryFromText(path, text string) identityScenarioCIFailureSelectionSummary {
	context := identityScenarioCIFailureContextFromText(text)
	summary := identityScenarioCIFailureSelectionSummary{
		Artifact:     path,
		GateFailures: identityScenarioCIFailureGateFailuresFromText(text),
	}
	if context.MatrixFile != "" {
		summary.Kind = "matrix"
		summary.File = context.MatrixFile
	} else if context.SuiteFile != "" {
		summary.Kind = "suite"
		summary.File = context.SuiteFile
	}
	for _, line := range strings.Split(text, "\n") {
		if value, ok := identityScenarioCIFailureIntFieldFromLine(line, "total_cases"); ok {
			summary.Kind = identityScenarioCIFailureFirstNonEmpty(summary.Kind, "matrix")
			summary.Total = value
		}
		if value, ok := identityScenarioCIFailureIntFieldFromLine(line, "total_scenarios"); ok {
			summary.Kind = identityScenarioCIFailureFirstNonEmpty(summary.Kind, "suite")
			summary.Total = value
		}
		if value, ok := identityScenarioCIFailureIntFieldFromLine(line, "selected_count"); ok {
			summary.Selected = value
		}
		if value, ok := identityScenarioCIFailureIntFieldFromLine(line, "skipped_count"); ok {
			summary.Skipped = value
		}
		if value, ok := identityScenarioCIFailureIntFieldFromLine(line, "metadata_error_count"); ok {
			summary.MetadataErrorCount = value
		}
		identityScenarioCIFailureApplySelectionLine(&summary, line)
	}
	identityScenarioCIFailureAddSelectionRollupsFromMarkdown(&summary, text)
	if summary.Kind == "" && strings.Contains(strings.ToLower(path), "matrix") {
		summary.Kind = "matrix"
	}
	return summary
}

func identityScenarioCIFailureSelectionSummaryUseful(summary identityScenarioCIFailureSelectionSummary) bool {
	return summary.File != "" || summary.Total > 0 || summary.Selected > 0 || summary.Skipped > 0 || summary.MetadataErrorCount > 0 || len(summary.GateFailures) > 0 || len(summary.OwnerSummary) > 0 || len(summary.LabelSummary) > 0
}

func identityScenarioCIFailureSelectionSummaryKey(summary identityScenarioCIFailureSelectionSummary) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d|%s", summary.Kind, summary.File, summary.Total, summary.Selected, summary.Skipped, summary.MetadataErrorCount, strings.Join(summary.GateFailures, ","))
}

func identityScenarioCIFailureSelectionSummaryRicher(candidate, current identityScenarioCIFailureSelectionSummary) bool {
	candidateRollups := len(candidate.OwnerSummary) + len(candidate.LabelSummary)
	currentRollups := len(current.OwnerSummary) + len(current.LabelSummary)
	if candidateRollups != currentRollups {
		return candidateRollups > currentRollups
	}
	return len(candidate.Artifact) > len(current.Artifact)
}

func identityScenarioCIFailureFirstNonZero(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func identityScenarioCIFailureIntFieldFromLine(line, key string) (int, bool) {
	value := identityScenarioCIFailureFieldFromLine(line, key)
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.Atoi(strings.Trim(value, "`'\" ,"))
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func identityScenarioCIFailureApplySelectionLine(summary *identityScenarioCIFailureSelectionSummary, line string) {
	if summary == nil {
		return
	}
	lower := strings.ToLower(line)
	index := strings.Index(lower, "selection:")
	if index < 0 {
		return
	}
	remainder := strings.TrimSpace(line[index+len("selection:"):])
	for _, part := range strings.Fields(remainder) {
		key, value, ok := strings.Cut(strings.Trim(part, ", "), "=")
		if !ok {
			continue
		}
		parsed, err := strconv.Atoi(strings.Trim(value, "`'\" ,"))
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "total":
			summary.Total = parsed
		case "selected":
			summary.Selected = parsed
		case "skipped":
			summary.Skipped = parsed
		case "metadata_errors":
			summary.MetadataErrorCount = parsed
		}
	}
}

func identityScenarioCIFailureAddSelectionRollupsFromPayload(summary *identityScenarioCIFailureSelectionSummary, payload map[string]interface{}) {
	if summary == nil || payload == nil {
		return
	}
	added := false
	for _, key := range []string{"scenarios", "cases"} {
		if identityScenarioCIFailureAddSelectionRollupsFromJSONItems(summary, identityScenarioCIFailureJSONObjects(payload, key)) {
			added = true
		}
	}
	if added {
		return
	}
	selection, ok := payload["selection"].(map[string]interface{})
	if !ok {
		return
	}
	for _, key := range []string{"scenarios", "cases"} {
		identityScenarioCIFailureAddSelectionRollupsFromJSONItems(summary, identityScenarioCIFailureJSONObjects(selection, key))
	}
}

func identityScenarioCIFailureJSONObjects(payload map[string]interface{}, key string) []map[string]interface{} {
	raw, ok := payload[key]
	if !ok || raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case []map[string]interface{}:
		return typed
	case []interface{}:
		result := make([]map[string]interface{}, 0, len(typed))
		for _, item := range typed {
			if object, ok := item.(map[string]interface{}); ok {
				result = append(result, object)
			}
		}
		return result
	default:
		return nil
	}
}

func identityScenarioCIFailureAddSelectionRollupsFromJSONItems(summary *identityScenarioCIFailureSelectionSummary, items []map[string]interface{}) bool {
	if summary == nil || len(items) == 0 {
		return false
	}
	ownerBuckets := identityScenarioCIFailureSelectionBucketMap(summary.OwnerSummary)
	labelBuckets := identityScenarioCIFailureSelectionBucketMap(summary.LabelSummary)
	added := false
	for _, item := range items {
		if !identityScenarioCIFailureJSONLooksLikeSelectionItem(item) {
			continue
		}
		selected := identityScenarioCIJSONBool(item, "selected")
		skipped := !selected && len(identityScenarioCIJSONStringSlice(item, "metadata_errors")) == 0
		metadataErrorCount := len(identityScenarioCIJSONStringSlice(item, "metadata_errors"))
		owner := identityScenarioCIFailureRollupName(identityScenarioCIJSONString(item, "owner"), "(unowned)")
		labels := identityScenarioCIFailureLabelsFromJSON(item)
		identityScenarioCIFailureIncrementSelectionBucket(ownerBuckets, owner, selected, skipped, metadataErrorCount)
		if len(labels) == 0 {
			labels = []string{"(unlabeled)"}
		}
		for _, label := range labels {
			identityScenarioCIFailureIncrementSelectionBucket(labelBuckets, identityScenarioCIFailureRollupName(label, "(unlabeled)"), selected, skipped, metadataErrorCount)
		}
		added = true
	}
	if !added {
		return false
	}
	summary.OwnerSummary = identityScenarioCIFailureSelectionBucketsFromMap(ownerBuckets)
	summary.LabelSummary = identityScenarioCIFailureSelectionBucketsFromMap(labelBuckets)
	return true
}

func identityScenarioCIFailureJSONLooksLikeSelectionItem(item map[string]interface{}) bool {
	if item == nil {
		return false
	}
	for _, key := range []string{"selected", "skip_reason", "metadata_errors"} {
		if _, ok := item[key]; ok {
			return true
		}
	}
	return false
}

func identityScenarioCIFailureLabelsFromJSON(item map[string]interface{}) []string {
	labels := make([]string, 0)
	for _, label := range identityScenarioCIJSONStringSlice(item, "labels") {
		labels = append(labels, identityScenarioCIFailureSplitLabels(label)...)
	}
	return identityScenarioCIFailureUniqueNonEmpty(labels)
}

func identityScenarioCIFailureAddSelectionRollupsFromMarkdown(summary *identityScenarioCIFailureSelectionSummary, text string) {
	if summary == nil || strings.TrimSpace(text) == "" {
		return
	}
	ownerBuckets := identityScenarioCIFailureSelectionBucketMap(summary.OwnerSummary)
	labelBuckets := identityScenarioCIFailureSelectionBucketMap(summary.LabelSummary)
	added := false
	for _, line := range strings.Split(text, "\n") {
		cells := identityScenarioCIFailureMarkdownTableCells(line)
		if len(cells) < 5 {
			continue
		}
		status := strings.ToLower(identityScenarioCIFailureCleanMarkdownCell(cells[0]))
		if status == "status" || strings.HasPrefix(status, "---") {
			continue
		}
		selected := status == "selected"
		skipped := status == "skipped"
		metadataErrorCount := 0
		if status == "error" || status == "metadata_error" || status == "metadata errors" {
			metadataErrorCount = 1
		}
		if !selected && !skipped && metadataErrorCount == 0 {
			continue
		}
		owner := identityScenarioCIFailureRollupName(identityScenarioCIFailureCleanMarkdownCell(cells[3]), "(unowned)")
		labels := identityScenarioCIFailureSplitLabels(identityScenarioCIFailureCleanMarkdownCell(cells[4]))
		if len(cells) > 6 {
			metadataErrors := identityScenarioCIFailureSplitLabels(identityScenarioCIFailureCleanMarkdownCell(cells[len(cells)-1]))
			if len(metadataErrors) > 0 {
				metadataErrorCount = len(metadataErrors)
			}
		}
		identityScenarioCIFailureIncrementSelectionBucket(ownerBuckets, owner, selected, skipped, metadataErrorCount)
		if len(labels) == 0 {
			labels = []string{"(unlabeled)"}
		}
		for _, label := range labels {
			identityScenarioCIFailureIncrementSelectionBucket(labelBuckets, identityScenarioCIFailureRollupName(label, "(unlabeled)"), selected, skipped, metadataErrorCount)
		}
		added = true
	}
	if added {
		summary.OwnerSummary = identityScenarioCIFailureSelectionBucketsFromMap(ownerBuckets)
		summary.LabelSummary = identityScenarioCIFailureSelectionBucketsFromMap(labelBuckets)
	}
}

func identityScenarioCIFailureMarkdownTableCells(line string) []string {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "|") || !strings.HasSuffix(trimmed, "|") {
		return nil
	}
	trimmed = strings.Trim(trimmed, "|")
	parts := strings.Split(trimmed, "|")
	cells := make([]string, 0, len(parts))
	for _, part := range parts {
		cells = append(cells, strings.TrimSpace(part))
	}
	return cells
}

func identityScenarioCIFailureCleanMarkdownCell(cell string) string {
	cell = strings.TrimSpace(cell)
	cell = strings.ReplaceAll(cell, `\|`, "|")
	cell = strings.Trim(cell, "`")
	cell = strings.TrimSpace(cell)
	if cell == "``" || strings.EqualFold(cell, "none") {
		return ""
	}
	return cell
}

func identityScenarioCIFailureSelectionBucketMap(buckets []identityScenarioCIFailureSelectionBucket) map[string]identityScenarioCIFailureSelectionBucket {
	result := make(map[string]identityScenarioCIFailureSelectionBucket)
	for _, bucket := range buckets {
		name := strings.TrimSpace(bucket.Name)
		if name == "" {
			continue
		}
		result[name] = bucket
	}
	return result
}

func identityScenarioCIFailureIncrementSelectionBucket(buckets map[string]identityScenarioCIFailureSelectionBucket, name string, selected, skipped bool, metadataErrorCount int) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	bucket := buckets[name]
	bucket.Name = name
	if selected {
		bucket.Selected++
	}
	if skipped {
		bucket.Skipped++
	}
	if metadataErrorCount > 0 {
		bucket.MetadataErrorCount += metadataErrorCount
	}
	buckets[name] = bucket
}

func identityScenarioCIFailureSelectionBucketsFromMap(buckets map[string]identityScenarioCIFailureSelectionBucket) []identityScenarioCIFailureSelectionBucket {
	result := make([]identityScenarioCIFailureSelectionBucket, 0, len(buckets))
	for _, bucket := range buckets {
		result = append(result, bucket)
	}
	sort.Slice(result, func(i, j int) bool {
		left := result[i]
		right := result[j]
		if left.Selected != right.Selected {
			return left.Selected > right.Selected
		}
		if left.MetadataErrorCount != right.MetadataErrorCount {
			return left.MetadataErrorCount > right.MetadataErrorCount
		}
		if left.Skipped != right.Skipped {
			return left.Skipped > right.Skipped
		}
		return left.Name < right.Name
	})
	return result
}

func identityScenarioCIFailureRollupName(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func identityScenarioCIFailureSplitLabels(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "none") {
		return nil
	}
	parts := strings.Split(value, ",")
	labels := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(strings.Trim(part, "`"))
		if part != "" && !strings.EqualFold(part, "none") {
			labels = append(labels, part)
		}
	}
	return identityScenarioCIFailureUniqueNonEmpty(labels)
}

func identityScenarioCIFailureUniqueNonEmpty(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func identityScenarioCIFailurePlanCommandsFromArtifact(path string, data []byte) []string {
	trimmed := strings.TrimSpace(string(data))
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".xml") || strings.HasPrefix(trimmed, "<") {
		return nil
	}
	if strings.HasSuffix(lowerPath, ".json") || strings.HasPrefix(trimmed, "{") {
		var payload map[string]interface{}
		if err := json.Unmarshal(data, &payload); err != nil {
			return nil
		}
		return identityScenarioCIFailureNormalizeCommandSlice(identityScenarioCIJSONStringSlice(payload, "next_commands"))
	}
	return identityScenarioCIFailureCommandsFromTextSection(trimmed, "Next Commands", "Next commands")
}

func identityScenarioCIFailureBaselineRefreshCommandsFromArtifact(path string, data []byte) []string {
	trimmed := strings.TrimSpace(string(data))
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".xml") || strings.HasPrefix(trimmed, "<") {
		return nil
	}
	if strings.HasSuffix(lowerPath, ".json") || strings.HasPrefix(trimmed, "{") {
		var payload map[string]interface{}
		if err := json.Unmarshal(data, &payload); err != nil {
			return nil
		}
		return identityScenarioCIFailureNormalizeCommandSlice(identityScenarioCIJSONStringSlice(payload, "baseline_refresh_commands"))
	}
	return identityScenarioCIFailureCommandsFromTextSection(trimmed, "Baseline Refresh Commands", "Baseline refresh commands")
}

func identityScenarioCIFailureCommandsFromTextSection(text string, sectionNames ...string) []string {
	lines := strings.Split(text, "\n")
	commands := make([]string, 0)
	seen := make(map[string]struct{})
	inSection := false
	inFence := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inSection {
			heading := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			if identityScenarioCIFailureSectionMatches(heading, sectionNames...) || identityScenarioCIFailureSectionMatches(strings.TrimSuffix(heading, ":"), sectionNames...) {
				inSection = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if !inFence && (strings.HasPrefix(trimmed, "#") || (strings.HasSuffix(trimmed, ":") && !identityScenarioCIFailureSectionMatches(strings.TrimSuffix(trimmed, ":"), sectionNames...))) {
			break
		}
		command := identityScenarioCIFailureNormalizeRefreshCommand(trimmed)
		if command == "" {
			continue
		}
		if _, exists := seen[command]; exists {
			continue
		}
		commands = append(commands, command)
		seen[command] = struct{}{}
	}
	return commands
}

func identityScenarioCIFailureSectionMatches(value string, sectionNames ...string) bool {
	normalized := strings.TrimSpace(value)
	for _, sectionName := range sectionNames {
		if strings.EqualFold(normalized, strings.TrimSpace(sectionName)) {
			return true
		}
	}
	return false
}

func identityScenarioCIFailureNormalizeCommandSlice(values []string) []string {
	commands := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		command := identityScenarioCIFailureNormalizeRefreshCommand(value)
		if command == "" {
			continue
		}
		if _, exists := seen[command]; exists {
			continue
		}
		commands = append(commands, command)
		seen[command] = struct{}{}
	}
	return commands
}

func identityScenarioCIFailureNormalizeRefreshCommand(value string) string {
	command := strings.TrimSpace(value)
	if command == "" {
		return ""
	}
	if strings.HasPrefix(command, "#") || strings.HasPrefix(strings.ToLower(command), "review live results") {
		return ""
	}
	command = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(command, "- "), "* "))
	if index := strings.Index(command, ". "); index > 0 {
		prefix := command[:index]
		if _, err := strconv.Atoi(strings.TrimSpace(prefix)); err == nil {
			command = strings.TrimSpace(command[index+2:])
		}
	}
	command = strings.Trim(command, "` ")
	if !strings.HasPrefix(command, "iket ") {
		return ""
	}
	return command
}

func identityScenarioCIFailureFindingsFromArtifact(path string, data []byte) ([]identityScenarioCIFailureFinding, string, error) {
	trimmed := strings.TrimSpace(string(data))
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".xml") || strings.HasPrefix(trimmed, "<") {
		findings, err := identityScenarioCIFailureFindingsFromJUnit(path, data)
		return findings, "junit", err
	}
	if strings.HasSuffix(lowerPath, ".json") || strings.HasPrefix(trimmed, "{") {
		findings, err := identityScenarioCIFailureFindingsFromJSON(path, data)
		return findings, "json", err
	}
	findings := identityScenarioCIFailureFindingsFromMarkdown(path, string(data))
	return findings, "markdown", nil
}

func identityScenarioCIFailureFindingsFromJUnit(path string, data []byte) ([]identityScenarioCIFailureFinding, error) {
	var suites identityScenarioSuiteDiffPackJUnitSuites
	if err := xml.Unmarshal(data, &suites); err != nil {
		var suite identityScenarioSuiteDiffPackJUnitSuite
		if suiteErr := xml.Unmarshal(data, &suite); suiteErr != nil {
			return nil, fmt.Errorf("failed to parse JUnit artifact %q: %w", path, err)
		}
		suites.TestSuites = []identityScenarioSuiteDiffPackJUnitSuite{suite}
	}
	findings := make([]identityScenarioCIFailureFinding, 0)
	for _, suite := range suites.TestSuites {
		for _, testCase := range suite.TestCases {
			if testCase.Failure == nil {
				continue
			}
			message := strings.TrimSpace(testCase.Failure.Message)
			detail := strings.TrimSpace(testCase.Failure.Body)
			if message == "" {
				message = detail
			}
			finding := identityScenarioCIFailureFinding{
				Artifact:     path,
				Source:       "junit",
				Severity:     "failure",
				Name:         strings.TrimSpace(testCase.Name),
				ClassName:    strings.TrimSpace(testCase.ClassName),
				Message:      message,
				Detail:       detail,
				GateFailures: identityScenarioCIFailureGateFailuresFromText(detail + "\n" + testCase.SystemOut),
			}
			identityScenarioCIFailureApplyContext(&finding, identityScenarioCIFailureContextFromText(detail+"\n"+testCase.SystemOut))
			findings = append(findings, finding)
		}
		if suite.Failures > 0 && len(suite.TestCases) == 0 {
			findings = append(findings, identityScenarioCIFailureFinding{
				Artifact: path,
				Source:   "junit",
				Severity: "failure",
				Name:     strings.TrimSpace(suite.Name),
				Message:  fmt.Sprintf("JUnit suite reported %d failure(s)", suite.Failures),
			})
		}
	}
	return findings, nil
}

func identityScenarioCIFailureFindingsFromJSON(path string, data []byte) ([]identityScenarioCIFailureFinding, error) {
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("failed to parse JSON artifact %q: %w", path, err)
	}
	context := identityScenarioCIFailureFinding{
		Artifact:     path,
		Source:       "json",
		Severity:     "failure",
		Name:         identityScenarioCIJSONString(payload, "name"),
		SuiteFile:    identityScenarioCIJSONString(payload, "suite_file"),
		MatrixFile:   identityScenarioCIJSONString(payload, "matrix_file"),
		ScenarioFile: identityScenarioCIJSONString(payload, "scenario_file"),
		BaselineFile: identityScenarioCIJSONString(payload, "baseline_file"),
	}
	findings := make([]identityScenarioCIFailureFinding, 0)
	gates := identityScenarioCIFailureNormalizeGateFailures(identityScenarioCIJSONStringSlice(payload, "gate_failures"))
	if len(gates) > 0 {
		finding := context
		finding.Name = identityScenarioCIFailureFirstNonEmpty(finding.Name, "gate_failures")
		finding.Message = "gate failures: " + strings.Join(gates, ", ")
		finding.GateFailures = gates
		findings = append(findings, finding)
	}
	if failures, ok := payload["failures"].([]interface{}); ok {
		for _, rawFailure := range failures {
			failure, ok := rawFailure.(map[string]interface{})
			if !ok {
				continue
			}
			finding := context
			finding.Name = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(failure, "gate"), identityScenarioCIJSONString(failure, "name"), finding.Name)
			finding.Message = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(failure, "summary"), identityScenarioCIJSONString(failure, "message"), "gate failure")
			finding.Detail = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(failure, "remediation"), identityScenarioCIJSONString(failure, "detail"))
			findings = append(findings, finding)
		}
	}
	findings = append(findings, identityScenarioCIFailureFindingsFromExpectationResults(path, payload, context)...)
	if scenarios, ok := payload["scenarios"].([]interface{}); ok {
		for _, rawScenario := range scenarios {
			scenario, ok := rawScenario.(map[string]interface{})
			if !ok {
				continue
			}
			scenarioContext := context
			scenarioContext.Name = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(scenario, "name"), scenarioContext.Name)
			scenarioContext.ScenarioFile = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(scenario, "scenario_file"), scenarioContext.ScenarioFile)
			scenarioContext.MatrixFile = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(scenario, "matrix_file"), scenarioContext.MatrixFile)
			scenarioContext.GateFailures = identityScenarioCIFailureNormalizeGateFailures(identityScenarioCIJSONStringSlice(scenario, "gate_failures"))
			if identityScenarioCIJSONFailed(scenario) {
				if len(scenarioContext.GateFailures) > 0 {
					finding := scenarioContext
					finding.Message = "gate failures: " + strings.Join(scenarioContext.GateFailures, ", ")
					findings = append(findings, finding)
				}
				findings = append(findings, identityScenarioCIFailureFindingsFromExpectationResults(path, scenario, scenarioContext)...)
				if !identityScenarioCIJSONHasExpectationFailures(scenario) && len(scenarioContext.GateFailures) == 0 {
					finding := scenarioContext
					finding.Message = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(scenario, "message"), "scenario failed")
					findings = append(findings, finding)
				}
			}
		}
	}
	if mismatches, ok := payload["mismatches"].([]interface{}); ok {
		for _, rawMismatch := range mismatches {
			mismatch, ok := rawMismatch.(map[string]interface{})
			if !ok {
				continue
			}
			finding := context
			finding.Name = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(mismatch, "field"), "baseline_mismatch")
			finding.Message = "baseline mismatch"
			finding.Detail = identityScenarioCIDiffDetail(mismatch)
			findings = append(findings, finding)
		}
	}
	if differences, ok := payload["differences"].([]interface{}); ok && identityScenarioCIJSONFailed(payload) {
		for _, rawDifference := range differences {
			difference, ok := rawDifference.(map[string]interface{})
			if !ok {
				continue
			}
			finding := context
			finding.Name = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(difference, "field"), "difference")
			finding.Message = "identity scenario drift"
			finding.Detail = identityScenarioCIDiffDetail(difference)
			findings = append(findings, finding)
		}
	}
	if cases, ok := payload["cases"].([]interface{}); ok {
		for _, rawCase := range cases {
			caseReport, ok := rawCase.(map[string]interface{})
			if !ok {
				continue
			}
			outcome := strings.ToLower(strings.TrimSpace(identityScenarioCIJSONString(caseReport, "outcome")))
			if outcome != "failed" && outcome != "warning" {
				continue
			}
			finding := context
			finding.Name = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(caseReport, "name"), finding.Name)
			finding.Message = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(caseReport, "message"), "suite diff case "+outcome)
			finding.Severity = outcome
			findings = append(findings, finding)
		}
	}
	if len(findings) == 0 && identityScenarioCIJSONFailed(payload) {
		finding := context
		finding.Message = identityScenarioCIFailureFirstNonEmpty(identityScenarioCIJSONString(payload, "message"), "identity scenario report failed")
		findings = append(findings, finding)
	}
	return findings, nil
}

func identityScenarioCIFailureFindingsFromExpectationResults(path string, payload map[string]interface{}, context identityScenarioCIFailureFinding) []identityScenarioCIFailureFinding {
	results, ok := payload["expectation_results"].([]interface{})
	if !ok {
		return nil
	}
	findings := make([]identityScenarioCIFailureFinding, 0)
	for _, rawResult := range results {
		result, ok := rawResult.(map[string]interface{})
		if !ok {
			continue
		}
		if success, ok := result["success"].(bool); ok && success {
			continue
		}
		field := identityScenarioCIJSONString(result, "field")
		expected := identityScenarioCIJSONString(result, "expected")
		actual := identityScenarioCIJSONString(result, "actual")
		finding := context
		finding.Artifact = path
		finding.Name = identityScenarioCIFailureFirstNonEmpty(field, finding.Name)
		finding.Message = "expectation failed"
		if field != "" {
			finding.Message = field + " expectation failed"
		}
		if expected != "" || actual != "" {
			finding.Detail = fmt.Sprintf("expected=%q actual=%q", expected, actual)
		}
		if auditSummary := identityScenarioCIFailureRouteAccessAuditSummaryForField(payload, field); auditSummary != "" {
			finding.AuditSummary = auditSummary
		}
		findings = append(findings, finding)
	}
	return findings
}

func identityScenarioCIFailureRouteAccessAuditSummaryForField(payload map[string]interface{}, field string) string {
	auditKey := ""
	switch strings.TrimSpace(field) {
	case "route_access_outcome":
		auditKey = "route_access_audit"
	case "compared_route_access_outcome":
		auditKey = "compared_route_access_audit"
	default:
		return ""
	}
	report := identityScenarioCIJSONMap(payload, "report")
	audit := identityScenarioCIJSONMap(report, auditKey)
	if len(audit) == 0 {
		audit = identityScenarioCIJSONMap(payload, auditKey)
	}
	return identityScenarioCIFailureRouteAccessAuditSummary(audit)
}

func identityScenarioCIFailureRouteAccessAuditSummary(audit map[string]interface{}) string {
	if len(audit) == 0 {
		return ""
	}
	parts := make([]string, 0)
	if outcome := identityScenarioCIJSONString(audit, "outcome"); outcome != "" {
		parts = append(parts, "outcome="+outcome)
	}
	if reason := identityScenarioCIJSONString(audit, "reason"); reason != "" {
		parts = append(parts, "reason="+reason)
	}
	if _, ok := audit["authenticated"]; ok {
		parts = append(parts, fmt.Sprintf("authenticated=%t", identityScenarioCIJSONBool(audit, "authenticated")))
	}
	if route := identityScenarioCIFailureRouteAccessAuditRouteSummary(identityScenarioCIJSONMap(audit, "route")); route != "" {
		parts = append(parts, "route="+route)
	}
	if principal := identityScenarioCIFailureRouteAccessAuditPrincipalSummary(identityScenarioCIJSONMap(audit, "principal")); principal != "" {
		parts = append(parts, "principal="+principal)
	}
	if controls := identityScenarioCIFailureRouteAccessAuditControlsSummary(identityScenarioCIJSONMap(audit, "controls")); controls != "" {
		parts = append(parts, "controls="+controls)
	}
	if requirements := identityScenarioCIJSONStringSlice(audit, "requirements"); len(requirements) > 0 {
		parts = append(parts, "requirements="+strings.Join(requirements, " | "))
	}
	if notes := identityScenarioCIJSONStringSlice(audit, "notes"); len(notes) > 0 {
		parts = append(parts, "notes="+strings.Join(notes, " | "))
	}
	return strings.Join(parts, "; ")
}

func identityScenarioCIFailureRouteAccessAuditRouteSummary(route map[string]interface{}) string {
	if len(route) == 0 {
		return ""
	}
	parts := make([]string, 0)
	for _, field := range []string{"path", "service_name", "service_group"} {
		if value := identityScenarioCIJSONString(route, field); value != "" {
			parts = append(parts, field+"="+value)
		}
	}
	if methods := identityScenarioCIJSONStringSlice(route, "methods"); len(methods) > 0 {
		parts = append(parts, "methods="+strings.Join(methods, ","))
	}
	return strings.Join(parts, " ")
}

func identityScenarioCIFailureRouteAccessAuditPrincipalSummary(principal map[string]interface{}) string {
	if len(principal) == 0 {
		return ""
	}
	parts := make([]string, 0)
	for _, field := range []string{"source", "subject", "user_id", "username", "client_id", "issuer", "tenant"} {
		if value := identityScenarioCIJSONString(principal, field); value != "" {
			parts = append(parts, field+"="+value)
		}
	}
	for _, field := range []string{"roles", "groups", "scopes"} {
		if values := identityScenarioCIJSONStringSlice(principal, field); len(values) > 0 {
			parts = append(parts, field+"="+strings.Join(values, ","))
		}
	}
	return strings.Join(parts, " ")
}

func identityScenarioCIFailureRouteAccessAuditControlsSummary(controls map[string]interface{}) string {
	if len(controls) == 0 {
		return ""
	}
	parts := make([]string, 0)
	if plugin := identityScenarioCIJSONString(controls, "auth_plugin"); plugin != "" {
		parts = append(parts, "auth_plugin="+plugin)
	}
	if strategy := identityScenarioCIJSONString(controls, "strategy_name"); strategy != "" {
		if strategyType := identityScenarioCIJSONString(controls, "strategy_type"); strategyType != "" {
			parts = append(parts, "strategy="+strategy+"("+strategyType+")")
		} else {
			parts = append(parts, "strategy="+strategy)
		}
	}
	if policy := identityScenarioCIJSONString(controls, "authorization_policy"); policy != "" {
		parts = append(parts, "authorization_policy="+policy)
	}
	return strings.Join(parts, " ")
}

func identityScenarioCIFailureFindingsFromMarkdown(path, text string) []identityScenarioCIFailureFinding {
	lines := strings.Split(text, "\n")
	findings := make([]identityScenarioCIFailureFinding, 0)
	currentSection := ""
	context := identityScenarioCIFailureContextFromText(text)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			currentSection = strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "no gate failures") || strings.Contains(lower, "failure_count: 0") {
			continue
		}
		if (strings.Contains(lower, "gate_failures:") || strings.Contains(lower, "gate failures:")) && strings.Contains(lower, "none") {
			continue
		}
		if strings.Contains(lower, "gate_failures:") || strings.Contains(lower, "gate failures:") || strings.Contains(lower, "status: failed") || strings.Contains(lower, "matches: false") {
			finding := identityScenarioCIFailureFinding{
				Artifact:     path,
				Source:       "markdown",
				Severity:     "failure",
				Name:         identityScenarioCIFailureFirstNonEmpty(currentSection, "markdown finding"),
				Message:      strings.Trim(trimmed, "- "),
				GateFailures: identityScenarioCIFailureGateFailuresFromText(trimmed),
			}
			identityScenarioCIFailureApplyContext(&finding, context)
			findings = append(findings, finding)
		}
	}
	return findings
}

func identityScenarioCIFailureContextFromText(text string) identityScenarioCIFailureFinding {
	context := identityScenarioCIFailureFinding{}
	for _, line := range strings.Split(text, "\n") {
		for _, key := range []string{"matrix_file", "suite_file", "scenario_file", "baseline_file"} {
			if value := identityScenarioCIFailureFieldFromLine(line, key); value != "" {
				switch key {
				case "matrix_file":
					context.MatrixFile = identityScenarioCIFailureFirstNonEmpty(context.MatrixFile, value)
				case "suite_file":
					context.SuiteFile = identityScenarioCIFailureFirstNonEmpty(context.SuiteFile, value)
				case "scenario_file":
					context.ScenarioFile = identityScenarioCIFailureFirstNonEmpty(context.ScenarioFile, value)
				case "baseline_file":
					context.BaselineFile = identityScenarioCIFailureFirstNonEmpty(context.BaselineFile, value)
				}
			}
		}
	}
	return context
}

func identityScenarioCIFailureFieldFromLine(line, key string) string {
	trimmed := strings.TrimSpace(strings.TrimLeft(line, "-* "))
	lower := strings.ToLower(trimmed)
	for _, separator := range []string{key + ":", key + "="} {
		index := strings.Index(lower, separator)
		if index < 0 {
			continue
		}
		value := strings.TrimSpace(trimmed[index+len(separator):])
		value = strings.Trim(value, "`'\" ")
		if value == "" || strings.EqualFold(value, "none") {
			return ""
		}
		if fields := strings.Fields(value); len(fields) > 0 {
			value = strings.Trim(fields[0], "`'\" ,")
		}
		return value
	}
	return ""
}

func identityScenarioCIFailureApplyContext(finding *identityScenarioCIFailureFinding, context identityScenarioCIFailureFinding) {
	if finding == nil {
		return
	}
	finding.MatrixFile = identityScenarioCIFailureFirstNonEmpty(finding.MatrixFile, context.MatrixFile)
	finding.SuiteFile = identityScenarioCIFailureFirstNonEmpty(finding.SuiteFile, context.SuiteFile)
	finding.ScenarioFile = identityScenarioCIFailureFirstNonEmpty(finding.ScenarioFile, context.ScenarioFile)
	finding.BaselineFile = identityScenarioCIFailureFirstNonEmpty(finding.BaselineFile, context.BaselineFile)
}

func identityScenarioCIJSONFailed(payload map[string]interface{}) bool {
	if success, ok := payload["success"].(bool); ok && !success {
		return true
	}
	if valid, ok := payload["valid"].(bool); ok && !valid {
		return true
	}
	if matches, ok := payload["matches"].(bool); ok && !matches {
		return true
	}
	if status := strings.ToLower(strings.TrimSpace(identityScenarioCIJSONString(payload, "status"))); status == "failed" || status == "failure" {
		return true
	}
	return false
}

func identityScenarioCIJSONHasExpectationFailures(payload map[string]interface{}) bool {
	results, ok := payload["expectation_results"].([]interface{})
	if !ok {
		return false
	}
	for _, rawResult := range results {
		result, ok := rawResult.(map[string]interface{})
		if !ok {
			continue
		}
		if success, ok := result["success"].(bool); !ok || !success {
			return true
		}
	}
	return false
}

func identityScenarioCIJSONString(payload map[string]interface{}, key string) string {
	value, ok := payload[key]
	if !ok || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case fmt.Stringer:
		return strings.TrimSpace(typed.String())
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func identityScenarioCIJSONInt(payload map[string]interface{}, key string) int {
	value, ok := payload[key]
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	case json.Number:
		parsed, err := typed.Int64()
		if err == nil {
			return int(parsed)
		}
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(typed))
		if err == nil {
			return parsed
		}
	}
	return 0
}

func identityScenarioCIJSONBool(payload map[string]interface{}, key string) bool {
	value, ok := payload[key]
	if !ok || value == nil {
		return false
	}
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(typed))
		return err == nil && parsed
	default:
		return false
	}
}

func identityScenarioCIJSONMap(payload map[string]interface{}, key string) map[string]interface{} {
	if len(payload) == 0 {
		return nil
	}
	value, ok := payload[key]
	if !ok || value == nil {
		return nil
	}
	typed, ok := value.(map[string]interface{})
	if !ok {
		return nil
	}
	return typed
}

func identityScenarioCIJSONStringSlice(payload map[string]interface{}, key string) []string {
	raw, ok := payload[key]
	if !ok {
		return nil
	}
	values, ok := raw.([]interface{})
	if !ok {
		if single := strings.TrimSpace(fmt.Sprint(raw)); single != "" && single != "<nil>" {
			return []string{single}
		}
		return nil
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if text := strings.TrimSpace(fmt.Sprint(value)); text != "" && text != "<nil>" {
			result = append(result, text)
		}
	}
	return result
}

func identityScenarioCIDiffDetail(payload map[string]interface{}) string {
	field := identityScenarioCIJSONString(payload, "field")
	left := identityScenarioCIJSONString(payload, "left")
	right := identityScenarioCIJSONString(payload, "right")
	if field == "" && left == "" && right == "" {
		return ""
	}
	if field == "" {
		return fmt.Sprintf("%q -> %q", left, right)
	}
	return fmt.Sprintf("%s: %q -> %q", field, left, right)
}

func identityScenarioCIFailureNormalizeGateFailures(gates []string) []string {
	result := make([]string, 0, len(gates))
	seen := make(map[string]struct{})
	for _, gate := range gates {
		for _, part := range strings.Split(gate, ",") {
			part = strings.TrimSpace(strings.Trim(part, "` "))
			if part == "" || strings.EqualFold(part, "none") || part == "[]" {
				continue
			}
			if _, exists := seen[part]; exists {
				continue
			}
			seen[part] = struct{}{}
			result = append(result, part)
		}
	}
	return result
}

func identityScenarioCIFailureGateFailuresFromText(text string) []string {
	result := make([]string, 0)
	seen := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		lower := strings.ToLower(line)
		index := strings.Index(lower, "gate_failures")
		separatorLength := len("gate_failures")
		if index < 0 {
			index = strings.Index(lower, "gate failures")
			separatorLength = len("gate failures")
		}
		if index < 0 {
			continue
		}
		remainder := strings.TrimSpace(line[index+separatorLength:])
		remainder = strings.TrimLeft(remainder, "=: `")
		remainder = strings.TrimRight(remainder, "`.")
		for _, part := range strings.Split(remainder, ",") {
			gate := strings.TrimSpace(strings.Trim(part, "` "))
			if gate == "" || strings.EqualFold(gate, "none") || gate == "[]" {
				continue
			}
			if _, exists := seen[gate]; exists {
				continue
			}
			seen[gate] = struct{}{}
			result = append(result, gate)
		}
	}
	return result
}

func identityScenarioCIFailureReproduceCommand(finding identityScenarioCIFailureFinding) string {
	className := strings.ToLower(finding.ClassName)
	artifact := strings.ToLower(filepath.Base(finding.Artifact))
	if strings.Contains(artifact, "gate-failures") || len(finding.GateFailures) > 0 {
		if finding.MatrixFile != "" {
			return "iket gateway identity-scenario explain-matrix-gate-failures " + identityScenarioCIWorkflowShellQuote(finding.MatrixFile) + " --format markdown"
		}
		if finding.SuiteFile != "" {
			return "iket gateway identity-scenario explain-gate-failures " + identityScenarioCIWorkflowShellQuote(finding.SuiteFile) + " --format markdown"
		}
		if strings.Contains(artifact, "matrix") || strings.Contains(className, "matrix") {
			return "iket gateway identity-scenario explain-matrix-gate-failures <matrix-file> --format markdown"
		}
		return "iket gateway identity-scenario explain-gate-failures <suite-file> --format markdown"
	}
	if finding.MatrixFile != "" {
		if strings.Contains(className, "validate-matrix") || strings.Contains(artifact, "validation") {
			return "iket gateway identity-scenario validate-matrix " + identityScenarioCIWorkflowShellQuote(finding.MatrixFile) + " --format markdown"
		}
		command := "iket gateway identity-scenario matrix " + identityScenarioCIWorkflowShellQuote(finding.MatrixFile)
		if finding.BaselineFile != "" {
			command += " --baseline " + identityScenarioCIWorkflowShellQuote(finding.BaselineFile)
		}
		return command + " --format markdown"
	}
	if finding.ScenarioFile != "" {
		if strings.Contains(className, "validate") || strings.Contains(artifact, "validation") {
			return "iket gateway identity-scenario validate " + identityScenarioCIWorkflowShellQuote(finding.ScenarioFile) + " --format markdown"
		}
		return "iket gateway identity-scenario run " + identityScenarioCIWorkflowShellQuote(finding.ScenarioFile) + " --format markdown"
	}
	if finding.SuiteFile != "" {
		if strings.Contains(className, "validate-suite") || strings.Contains(artifact, "validation") {
			return "iket gateway identity-scenario validate-suite " + identityScenarioCIWorkflowShellQuote(finding.SuiteFile) + " --format markdown"
		}
		command := "iket gateway identity-scenario suite " + identityScenarioCIWorkflowShellQuote(finding.SuiteFile)
		if finding.BaselineFile != "" {
			command += " --baseline " + identityScenarioCIWorkflowShellQuote(finding.BaselineFile)
		}
		return command + " --format markdown"
	}
	if strings.Contains(className, "validate-suite") || strings.Contains(artifact, "validation") {
		if strings.Contains(className, "validate-matrix") || strings.Contains(artifact, "matrix") {
			return "iket gateway identity-scenario validate-matrix <matrix-file> --format markdown"
		}
		return "iket gateway identity-scenario validate-suite <selected-suite.yaml> --format markdown"
	}
	if strings.Contains(artifact, "matrix") || strings.Contains(className, "identity-scenario.matrix") {
		return "iket gateway identity-scenario matrix <matrix-file> --format markdown"
	}
	if strings.Contains(artifact, "live") || strings.Contains(className, "identity-scenario.suite") {
		return "iket gateway identity-scenario suite <selected-suite.yaml> --format markdown"
	}
	return "iket gateway identity-scenario explain-ci-failure " + identityScenarioCIWorkflowShellQuote(finding.Artifact) + " --format markdown"
}

func identityScenarioCIFailureFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func formatIdentityScenarioCIFailureReport(report identityScenarioCIFailureReport, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text", "plain":
		return []byte(renderIdentityScenarioCIFailureText(report)), nil
	case "json":
		if report.SummaryOnly {
			report = identityScenarioCIFailureSummaryOnlyJSONReport(report)
		}
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "markdown", "md":
		return []byte(renderIdentityScenarioCIFailureMarkdown(report)), nil
	case "sarif":
		return renderIdentityScenarioCIFailureSARIF(report)
	case "github-annotations", "github", "annotations":
		return []byte(renderIdentityScenarioCIFailureGitHubAnnotations(report)), nil
	default:
		return nil, fmt.Errorf("identity-scenario explain-ci-failure supports --format text, json, markdown, sarif, or github-annotations")
	}
}

func identityScenarioCIFailureSummaryOnlyJSONReport(report identityScenarioCIFailureReport) identityScenarioCIFailureReport {
	report.Findings = nil
	report.NextCommands = nil
	report.PlanCommands = nil
	report.BaselineRefreshCommands = nil
	return report
}

func renderIdentityScenarioCIFailureSARIF(report identityScenarioCIFailureReport) ([]byte, error) {
	sarifRunID, err := identityScenarioCIWorkflowNormalizeSingleLineValue(report.SARIFRunID, "sarif_run_id")
	if err != nil {
		return nil, err
	}
	artifactIndex := identityScenarioCIFailureSARIFArtifactIndex(report)
	run := map[string]interface{}{
		"tool": map[string]interface{}{
			"driver": map[string]interface{}{
				"name":            "iket identity-scenario explain-ci-failure",
				"semanticVersion": "1.0.0",
				"rules":           identityScenarioCIFailureSARIFRules(),
			},
		},
		"results": identityScenarioCIFailureSARIFResults(report, artifactIndex),
	}
	if automationDetails := identityScenarioCIFailureSARIFAutomationDetails(sarifRunID); automationDetails != nil {
		run["automationDetails"] = automationDetails
	}
	if artifacts := identityScenarioCIFailureSARIFArtifacts(report); len(artifacts) > 0 {
		run["artifacts"] = artifacts
	}
	run["properties"] = identityScenarioCIFailureSARIFRunProperties(report)
	payload := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs":    []interface{}{run},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func identityScenarioCIFailureSARIFAutomationDetails(runID string) map[string]interface{} {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil
	}
	return map[string]interface{}{
		"id": runID,
	}
}

func identityScenarioCIFailureSARIFRunProperties(report identityScenarioCIFailureReport) map[string]interface{} {
	properties := map[string]interface{}{
		"iket_status":            report.Status,
		"iket_success":           report.Success,
		"artifact_count":         report.ArtifactCount,
		"parsed_artifact_count":  report.ParsedArtifacts,
		"missing_artifact_count": len(report.MissingArtifacts),
		"parse_warning_count":    len(report.ParseWarnings),
		"failure_count":          report.FailureCount,
		"summary_only":           report.SummaryOnly,
	}
	if report.AnnotationLimit > 0 {
		properties["annotation_limit"] = report.AnnotationLimit
	}
	if len(report.FingerprintFilters) > 0 {
		properties["fingerprint_filters"] = report.FingerprintFilters
	}
	if len(report.TargetFilters) > 0 {
		properties["target_filters"] = report.TargetFilters
	}
	if len(report.SeverityFilters) > 0 {
		properties["severity_filters"] = report.SeverityFilters
	}
	if len(report.AuditFilters) > 0 {
		properties["audit_filters"] = report.AuditFilters
	}
	if strings.TrimSpace(report.SARIFRunID) != "" {
		properties["sarif_run_id"] = strings.TrimSpace(report.SARIFRunID)
	}
	return properties
}

func identityScenarioCIFailureSARIFArtifacts(report identityScenarioCIFailureReport) []interface{} {
	artifacts := make([]interface{}, 0, len(report.ArtifactSummaries))
	for _, summary := range report.ArtifactSummaries {
		uri := strings.TrimSpace(summary.Artifact)
		if uri == "" {
			continue
		}
		properties := map[string]interface{}{
			"status":        summary.Status,
			"fingerprint":   identityScenarioCIFailureArtifactHealthFingerprintValue(summary),
			"finding_count": summary.FindingCount,
		}
		if summary.Source != "" {
			properties["source"] = summary.Source
		}
		if summary.SelectionSummary {
			properties["selection_summary"] = true
		}
		if summary.PlanCommandCount > 0 {
			properties["plan_command_count"] = summary.PlanCommandCount
		}
		if summary.BaselineRefreshCommandCount > 0 {
			properties["baseline_refresh_command_count"] = summary.BaselineRefreshCommandCount
		}
		if summary.Warning != "" {
			properties["warning"] = summary.Warning
		}
		artifacts = append(artifacts, map[string]interface{}{
			"location": map[string]interface{}{
				"uri": uri,
			},
			"roles":      []string{"analysisTarget"},
			"properties": properties,
		})
	}
	return artifacts
}

func identityScenarioCIFailureSARIFArtifactIndex(report identityScenarioCIFailureReport) map[string]int {
	index := make(map[string]int, len(report.ArtifactSummaries))
	for _, summary := range report.ArtifactSummaries {
		uri := strings.TrimSpace(summary.Artifact)
		if uri == "" {
			continue
		}
		if _, exists := index[uri]; exists {
			continue
		}
		index[uri] = len(index)
	}
	return index
}

const identityScenarioCIFailureSARIFHelpURI = "https://iket-gateway.github.io/docs/identity-federation/#ci-failure-sarif"

type identityScenarioCIFailureSARIFRuleDescriptor struct {
	ID               string
	Name             string
	ShortDescription string
	FullDescription  string
	DefaultLevel     string
	Kind             string
	Tags             []string
}

func identityScenarioCIFailureSARIFRules() []interface{} {
	descriptors := []identityScenarioCIFailureSARIFRuleDescriptor{
		{
			ID:               "identity-scenario.ci-failure.summary",
			Name:             "Identity scenario CI summary",
			ShortDescription: "Identity scenario CI failed.",
			FullDescription:  "A compact summary result for identity scenario CI failures, including artifact counts, failure counts, active filters, and summary-only mode.",
			DefaultLevel:     "error",
			Kind:             "summary",
			Tags:             []string{"identity", "federation", "ci", "summary"},
		},
		{
			ID:               "identity-scenario.ci-failure.artifact-missing",
			Name:             "Missing identity scenario artifact",
			ShortDescription: "An expected identity scenario CI artifact is missing.",
			FullDescription:  "A generated identity scenario CI workflow referenced an artifact that was not present, usually because a gated or failed step did not produce the expected report.",
			DefaultLevel:     "warning",
			Kind:             "artifact-health",
			Tags:             []string{"identity", "federation", "ci", "artifact", "configuration"},
		},
		{
			ID:               "identity-scenario.ci-failure.artifact-warning",
			Name:             "Identity scenario artifact warning",
			ShortDescription: "An identity scenario CI artifact could not be fully parsed.",
			FullDescription:  "Iket found a generated identity scenario CI artifact, but parsing or interpreting that artifact produced a warning.",
			DefaultLevel:     "warning",
			Kind:             "artifact-health",
			Tags:             []string{"identity", "federation", "ci", "artifact", "parsing"},
		},
		{
			ID:               "identity-scenario.ci-failure.failure",
			Name:             "Identity scenario failure",
			ShortDescription: "An identity scenario check failed.",
			FullDescription:  "An identity scenario, suite, matrix, baseline, or live-provider check found a blocking federation or authorization regression.",
			DefaultLevel:     "error",
			Kind:             "finding",
			Tags:             []string{"identity", "federation", "ci", "authorization", "regression"},
		},
		{
			ID:               "identity-scenario.ci-failure.warning",
			Name:             "Identity scenario warning",
			ShortDescription: "An identity scenario check emitted an advisory warning.",
			FullDescription:  "An identity scenario, suite, matrix, baseline, or live-provider check found an advisory issue that should be reviewed but may not block adoption-mode CI.",
			DefaultLevel:     "warning",
			Kind:             "finding",
			Tags:             []string{"identity", "federation", "ci", "authorization", "advisory"},
		},
		{
			ID:               "identity-scenario.ci-failure.notice",
			Name:             "Identity scenario notice",
			ShortDescription: "An identity scenario check emitted an informational notice.",
			FullDescription:  "An identity scenario, suite, matrix, baseline, or live-provider check emitted an informational notice for reviewers.",
			DefaultLevel:     "note",
			Kind:             "finding",
			Tags:             []string{"identity", "federation", "ci", "notice"},
		},
	}
	rules := make([]interface{}, 0, len(descriptors))
	for _, descriptor := range descriptors {
		rules = append(rules, identityScenarioCIFailureSARIFRule(descriptor))
	}
	return rules
}

func identityScenarioCIFailureSARIFRule(descriptor identityScenarioCIFailureSARIFRuleDescriptor) map[string]interface{} {
	return map[string]interface{}{
		"id":      descriptor.ID,
		"name":    descriptor.Name,
		"helpUri": identityScenarioCIFailureSARIFHelpURI,
		"shortDescription": map[string]interface{}{
			"text": identityScenarioCIFailureFirstNonEmpty(descriptor.ShortDescription, descriptor.Name),
		},
		"fullDescription": map[string]interface{}{
			"text": descriptor.FullDescription,
		},
		"help": map[string]interface{}{
			"text":     "Review the Iket identity federation CI failure guide, then run the reproduction command from the result properties or generated failure digest.",
			"markdown": fmt.Sprintf("Review the [Iket identity federation CI failure guide](%s), then run the reproduction command from the result properties or generated failure digest.", identityScenarioCIFailureSARIFHelpURI),
		},
		"defaultConfiguration": map[string]interface{}{
			"level": descriptor.DefaultLevel,
		},
		"properties": map[string]interface{}{
			"category":  "identity-scenario-ci-failure",
			"kind":      descriptor.Kind,
			"precision": "high",
			"tags":      descriptor.Tags,
		},
	}
}

func identityScenarioCIFailureSARIFResults(report identityScenarioCIFailureReport, artifactIndex map[string]int) []interface{} {
	results := []interface{}{}
	for _, summary := range report.ArtifactSummaries {
		status := strings.ToLower(strings.TrimSpace(summary.Status))
		switch status {
		case "missing":
			results = append(results, identityScenarioCIFailureSARIFArtifactResult(summary, "identity-scenario.ci-failure.artifact-missing", "warning", artifactIndex))
		case "warning":
			results = append(results, identityScenarioCIFailureSARIFArtifactResult(summary, "identity-scenario.ci-failure.artifact-warning", "warning", artifactIndex))
		}
	}
	if report.SummaryOnly {
		if report.FailureCount > 0 {
			results = append(results, identityScenarioCIFailureSARIFSummaryResult(report, artifactIndex))
		}
		return results
	}
	for _, finding := range report.Findings {
		results = append(results, identityScenarioCIFailureSARIFFindingResult(finding, artifactIndex))
	}
	return results
}

func identityScenarioCIFailureSARIFSummaryResult(report identityScenarioCIFailureReport, artifactIndex map[string]int) map[string]interface{} {
	message := fmt.Sprintf("identity scenario CI %s: findings=%d artifacts=%d parsed_artifacts=%d", identityScenarioCIFailureFirstNonEmpty(report.Status, "failed"), report.FailureCount, report.ArtifactCount, report.ParsedArtifacts)
	message = identityScenarioCIFailureAppendSummaryAnnotationLevels(message, report.Findings)
	properties := map[string]interface{}{
		"status":           report.Status,
		"artifact_count":   report.ArtifactCount,
		"parsed_artifacts": report.ParsedArtifacts,
		"failure_count":    report.FailureCount,
	}
	if len(report.FingerprintFilters) > 0 {
		properties["fingerprint_filters"] = report.FingerprintFilters
	}
	if len(report.TargetFilters) > 0 {
		properties["target_filters"] = report.TargetFilters
	}
	if len(report.SeverityFilters) > 0 {
		properties["severity_filters"] = report.SeverityFilters
	}
	if len(report.AuditFilters) > 0 {
		properties["audit_filters"] = report.AuditFilters
	}
	if len(report.MissingArtifacts) > 0 {
		properties["missing_artifacts"] = report.MissingArtifacts
	}
	if len(report.ParseWarnings) > 0 {
		properties["parse_warnings"] = report.ParseWarnings
	}
	properties["remediation"] = identityScenarioCIFailureSARIFSummaryRemediation()
	return map[string]interface{}{
		"ruleId": "identity-scenario.ci-failure.summary",
		"level":  identityScenarioCIFailureSARIFReportLevel(report),
		"message": map[string]interface{}{
			"text": message,
		},
		"locations": identityScenarioCIFailureSARIFLocations(identityScenarioCIFailureSARIFReportLocation(report), artifactIndex),
		"partialFingerprints": map[string]interface{}{
			"primaryLocationLineHash": identityScenarioCIFailureSARIFHash("identity-scenario.ci-failure.summary", report.Status, strings.Join(report.FingerprintFilters, ","), strings.Join(report.TargetFilters, ","), strings.Join(report.SeverityFilters, ","), fmt.Sprintf("findings=%d", report.FailureCount)),
		},
		"properties": properties,
	}
}

func identityScenarioCIFailureSARIFReportLevel(report identityScenarioCIFailureReport) string {
	switch identityScenarioCIFailureReportAnnotationLevel(report) {
	case "warning":
		return "warning"
	case "notice":
		return "note"
	default:
		return "error"
	}
}

func identityScenarioCIFailureSARIFReportLocation(report identityScenarioCIFailureReport) string {
	for _, finding := range report.Findings {
		if uri := identityScenarioCIFailureSARIFFindingLocation(finding); uri != "" {
			return uri
		}
	}
	for _, artifact := range report.MissingArtifacts {
		if strings.TrimSpace(artifact) != "" {
			return artifact
		}
	}
	if len(report.ArtifactSummaries) > 0 {
		return report.ArtifactSummaries[0].Artifact
	}
	return "identity-scenario-ci"
}

func identityScenarioCIFailureSARIFArtifactResult(summary identityScenarioCIFailureArtifactSummary, ruleID, level string, artifactIndex map[string]int) map[string]interface{} {
	message := fmt.Sprintf("artifact=%s source=%s status=%s", summary.Artifact, identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown"), identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown"))
	if strings.TrimSpace(summary.Warning) != "" {
		message += " warning=" + strings.ReplaceAll(summary.Warning, "\n", " ")
	}
	fingerprint := identityScenarioCIFailureArtifactHealthFingerprintValue(summary)
	properties := map[string]interface{}{
		"artifact":      summary.Artifact,
		"source":        strings.TrimSpace(summary.Source),
		"status":        strings.TrimSpace(summary.Status),
		"fingerprint":   fingerprint,
		"finding_count": summary.FindingCount,
	}
	if summary.Warning != "" {
		properties["warning"] = summary.Warning
	}
	properties["remediation"] = identityScenarioCIFailureSARIFArtifactRemediation(summary)
	return map[string]interface{}{
		"ruleId": ruleID,
		"level":  level,
		"message": map[string]interface{}{
			"text": message,
		},
		"locations": identityScenarioCIFailureSARIFLocations(summary.Artifact, artifactIndex),
		"partialFingerprints": map[string]interface{}{
			"artifactHealthFingerprint": fingerprint,
			"primaryLocationLineHash":   identityScenarioCIFailureSARIFHash(ruleID, summary.Artifact, summary.Source, summary.Status, summary.Warning),
		},
		"properties": properties,
	}
}

func identityScenarioCIFailureSARIFFindingResult(finding identityScenarioCIFailureFinding, artifactIndex map[string]int) map[string]interface{} {
	severity := identityScenarioCIFailureCanonicalSeverity(finding.Severity)
	if severity == "" {
		severity = "failure"
	}
	fingerprint := identityScenarioCIFailureFindingFingerprintValue(finding)
	properties := identityScenarioCIFailureSARIFFindingProperties(finding, fingerprint, severity)
	primaryLocation := identityScenarioCIFailureSARIFFindingLocation(finding)
	result := map[string]interface{}{
		"ruleId": "identity-scenario.ci-failure." + severity,
		"level":  identityScenarioCIFailureSARIFLevel(severity),
		"message": map[string]interface{}{
			"text": identityScenarioCIFailureSARIFFindingMessage(finding),
		},
		"locations": identityScenarioCIFailureSARIFLocations(primaryLocation, artifactIndex),
		"partialFingerprints": map[string]interface{}{
			"primaryLocationLineHash": fingerprint,
		},
		"properties": properties,
	}
	if relatedLocations := identityScenarioCIFailureSARIFRelatedArtifactLocations(finding, primaryLocation, artifactIndex); len(relatedLocations) > 0 {
		result["relatedLocations"] = relatedLocations
	}
	return result
}

func identityScenarioCIFailureSARIFLevel(severity string) string {
	switch identityScenarioCIFailureAnnotationLevelForSeverity(severity) {
	case "warning":
		return "warning"
	case "notice":
		return "note"
	default:
		return "error"
	}
}

func identityScenarioCIFailureSARIFFindingMessage(finding identityScenarioCIFailureFinding) string {
	parts := []string{identityScenarioCIFailureFindingSummaryName(finding, identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures))}
	if message := identityScenarioCIFailureFirstNonEmpty(finding.Message, finding.Detail); message != "" {
		parts = append(parts, strings.ReplaceAll(message, "\n", " "))
	}
	if len(finding.GateFailures) > 0 {
		parts = append(parts, "gate_failures="+strings.Join(finding.GateFailures, ","))
	}
	if finding.AuditSummary != "" {
		parts = append(parts, "audit="+strings.ReplaceAll(finding.AuditSummary, "\n", " "))
	}
	if strings.TrimSpace(finding.ReproduceCommand) != "" {
		parts = append(parts, "next="+strings.TrimSpace(finding.ReproduceCommand))
	}
	return strings.Join(parts, "; ")
}

func identityScenarioCIFailureSARIFFindingProperties(finding identityScenarioCIFailureFinding, fingerprint, severity string) map[string]interface{} {
	properties := map[string]interface{}{
		"artifact":    finding.Artifact,
		"source":      finding.Source,
		"severity":    severity,
		"fingerprint": fingerprint,
	}
	if finding.Name != "" {
		properties["name"] = finding.Name
	}
	if finding.ClassName != "" {
		properties["class_name"] = finding.ClassName
	}
	if finding.Message != "" {
		properties["message"] = finding.Message
	}
	if finding.Detail != "" {
		properties["detail"] = finding.Detail
	}
	if finding.AuditSummary != "" {
		properties["audit_summary"] = finding.AuditSummary
	}
	if finding.SuiteFile != "" {
		properties["suite_file"] = finding.SuiteFile
	}
	if finding.MatrixFile != "" {
		properties["matrix_file"] = finding.MatrixFile
	}
	if finding.ScenarioFile != "" {
		properties["scenario_file"] = finding.ScenarioFile
	}
	if finding.BaselineFile != "" {
		properties["baseline_file"] = finding.BaselineFile
	}
	if len(finding.GateFailures) > 0 {
		properties["gate_failures"] = finding.GateFailures
	}
	if finding.ReproduceCommand != "" {
		properties["reproduce_command"] = finding.ReproduceCommand
	}
	if remediation := identityScenarioCIFailureSARIFFindingRemediation(finding); remediation != nil {
		properties["remediation"] = remediation
	}
	return properties
}

func identityScenarioCIFailureSARIFSummaryRemediation() map[string]interface{} {
	return map[string]interface{}{
		"summary": "Re-run explain-ci-failure without --summary-only, or drill down with --fingerprint, --target, or --severity to choose a specific reproduction command.",
	}
}

func identityScenarioCIFailureSARIFArtifactRemediation(summary identityScenarioCIFailureArtifactSummary) map[string]interface{} {
	remediation := map[string]interface{}{
		"kind":     "artifact_health",
		"artifact": summary.Artifact,
	}
	switch strings.ToLower(strings.TrimSpace(summary.Status)) {
	case "missing":
		remediation["summary"] = "Check whether the workflow step produced this artifact, or pass --ignore-missing when the artifact is intentionally conditional."
	case "warning":
		remediation["summary"] = "Open the CI artifact and fix the parse warning, then re-run explain-ci-failure to refresh the digest."
	default:
		remediation["summary"] = "Inspect the CI artifact and re-run explain-ci-failure after correcting artifact health issues."
	}
	if source := strings.TrimSpace(summary.Source); source != "" {
		remediation["source"] = source
	}
	return remediation
}

func identityScenarioCIFailureSARIFFindingRemediation(finding identityScenarioCIFailureFinding) map[string]interface{} {
	command := strings.TrimSpace(finding.ReproduceCommand)
	if command == "" {
		return nil
	}
	kind, target := identityScenarioCIFailureFindingTarget(finding)
	remediation := map[string]interface{}{
		"summary": "Run the reproduction command locally to inspect this identity scenario CI finding.",
		"commands": []interface{}{
			identityScenarioCIFailureSARIFRemediationCommand(command),
		},
	}
	if kind != "" {
		remediation["target_kind"] = kind
	}
	if strings.TrimSpace(target) != "" {
		remediation["target"] = strings.TrimSpace(target)
	}
	if gateFailures := identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures); len(gateFailures) > 0 {
		remediation["summary"] = "Run the gate explanation command locally to inspect the governance failure and remediation guidance."
		remediation["gate_failures"] = gateFailures
	}
	return remediation
}

func identityScenarioCIFailureSARIFRemediationCommand(command string) map[string]interface{} {
	return map[string]interface{}{
		"kind":        identityScenarioCIFailureSARIFRemediationCommandKind(command),
		"command":     command,
		"description": "Local command to reproduce or explain this CI finding.",
	}
}

func identityScenarioCIFailureSARIFRemediationCommandKind(command string) string {
	lower := strings.ToLower(strings.TrimSpace(command))
	switch {
	case strings.Contains(lower, "explain-matrix-gate-failures"):
		return "explain_matrix_gate_failures"
	case strings.Contains(lower, "explain-gate-failures"):
		return "explain_gate_failures"
	case strings.Contains(lower, "validate-matrix"):
		return "validate_matrix"
	case strings.Contains(lower, "validate-suite"):
		return "validate_suite"
	case strings.Contains(lower, "identity-scenario matrix"):
		return "run_matrix"
	case strings.Contains(lower, "identity-scenario suite"):
		return "run_suite"
	case strings.Contains(lower, "identity-scenario run"):
		return "run_scenario"
	default:
		return "reproduce"
	}
}

func identityScenarioCIFailureSARIFFindingLocation(finding identityScenarioCIFailureFinding) string {
	for _, value := range []string{finding.ScenarioFile, finding.SuiteFile, finding.MatrixFile, finding.BaselineFile, finding.Artifact} {
		value = strings.TrimSpace(value)
		if value == "" || strings.Contains(value, "<") || strings.Contains(value, ">") {
			continue
		}
		return value
	}
	return "identity-scenario-ci"
}

func identityScenarioCIFailureSARIFLocations(uri string, artifactIndex map[string]int) []interface{} {
	return []interface{}{identityScenarioCIFailureSARIFLocation(uri, artifactIndex)}
}

func identityScenarioCIFailureSARIFLocation(uri string, artifactIndex map[string]int) map[string]interface{} {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		uri = "identity-scenario-ci"
	}
	artifactLocation := map[string]interface{}{
		"uri": uri,
	}
	if index, ok := artifactIndex[uri]; ok {
		artifactLocation["index"] = index
	}
	return map[string]interface{}{
		"physicalLocation": map[string]interface{}{
			"artifactLocation": artifactLocation,
		},
	}
}

func identityScenarioCIFailureSARIFRelatedArtifactLocations(finding identityScenarioCIFailureFinding, primaryURI string, artifactIndex map[string]int) []interface{} {
	artifact := strings.TrimSpace(finding.Artifact)
	primaryURI = strings.TrimSpace(primaryURI)
	if artifact == "" || artifact == primaryURI || strings.Contains(artifact, "<") || strings.Contains(artifact, ">") {
		return nil
	}
	location := identityScenarioCIFailureSARIFLocation(artifact, artifactIndex)
	location["id"] = 1
	location["message"] = map[string]interface{}{
		"text": "originating CI artifact",
	}
	return []interface{}{location}
}

func identityScenarioCIFailureSARIFHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum)
}

func renderIdentityScenarioCIFailureGitHubAnnotations(report identityScenarioCIFailureReport) string {
	var builder strings.Builder
	for _, summary := range report.ArtifactSummaries {
		status := strings.ToLower(strings.TrimSpace(summary.Status))
		switch status {
		case "missing":
			identityScenarioCIFailureWriteGitHubAnnotation(&builder, "warning", "Iket identity artifact missing", "", identityScenarioCIFailureArtifactAnnotationMessage(summary, "missing"))
		case "warning":
			identityScenarioCIFailureWriteGitHubAnnotation(&builder, "warning", "Iket identity artifact warning", "", identityScenarioCIFailureArtifactAnnotationMessage(summary, "unknown"))
		}
	}
	if report.SummaryOnly {
		if report.FailureCount > 0 {
			message := fmt.Sprintf("failure_count=%d artifacts=%d parsed_artifacts=%d", report.FailureCount, report.ArtifactCount, report.ParsedArtifacts)
			message = identityScenarioCIFailureAppendSummaryAnnotationLevels(message, report.Findings)
			identityScenarioCIFailureWriteGitHubAnnotation(&builder, identityScenarioCIFailureReportAnnotationLevel(report), "Iket identity scenario CI failed", "", message)
		}
		return builder.String()
	}
	emittedFindings := 0
	annotationFindings := identityScenarioCIFailureAnnotationFindings(report)
	for _, finding := range annotationFindings {
		if report.AnnotationLimit > 0 && emittedFindings >= report.AnnotationLimit {
			continue
		}
		title := "Iket identity " + identityScenarioCIFailureFindingSummaryName(finding, identityScenarioCIFailureNormalizeGateFailures(finding.GateFailures))
		file := identityScenarioCIFailureAnnotationFile(finding)
		message := identityScenarioCIFailureAnnotationMessage(finding)
		identityScenarioCIFailureWriteGitHubAnnotation(&builder, identityScenarioCIFailureFindingAnnotationLevel(finding), title, file, message)
		emittedFindings++
	}
	if report.AnnotationLimit > 0 && len(annotationFindings) > emittedFindings {
		message := fmt.Sprintf("annotation_limit=%d emitted_findings=%d omitted_findings=%d failure_count=%d", report.AnnotationLimit, emittedFindings, len(annotationFindings)-emittedFindings, identityScenarioCIFailureFirstNonZero(report.FailureCount, len(annotationFindings)))
		message = identityScenarioCIFailureAppendOmittedAnnotationLevels(message, annotationFindings[emittedFindings:])
		identityScenarioCIFailureWriteGitHubAnnotation(&builder, "warning", "Iket identity annotations truncated", "", message)
	}
	return builder.String()
}

func identityScenarioCIFailureArtifactAnnotationMessage(summary identityScenarioCIFailureArtifactSummary, defaultSource string) string {
	artifact := strings.TrimSpace(summary.Artifact)
	parts := []string{
		"artifact=" + summary.Artifact,
		"source=" + identityScenarioCIFailureFirstNonEmpty(summary.Source, defaultSource, "unknown"),
		"status=" + identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown"),
	}
	if summary.Warning != "" {
		parts = append(parts, "warning="+strings.ReplaceAll(summary.Warning, "\n", " "))
	}
	if artifact != "" {
		parts = append(parts, "target_kind=artifact")
		parts = append(parts, "target="+strings.ReplaceAll(artifact, "\n", " "))
	}
	parts = append(parts, "fingerprint="+identityScenarioCIFailureArtifactHealthFingerprint(summary))
	return strings.Join(parts, " ")
}

func identityScenarioCIFailureArtifactHealthFingerprint(summary identityScenarioCIFailureArtifactSummary) string {
	parts := []string{
		identityScenarioCIFailureFingerprintPart(summary.Artifact),
		identityScenarioCIFailureFingerprintPart(summary.Source),
		identityScenarioCIFailureFingerprintPart(summary.Status),
		identityScenarioCIFailureFingerprintPart(summary.Warning),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("iah-%x", sum[:8])
}

func identityScenarioCIFailureArtifactHealthFingerprintValue(summary identityScenarioCIFailureArtifactSummary) string {
	if fingerprint := strings.ToLower(strings.TrimSpace(summary.Fingerprint)); fingerprint != "" {
		return fingerprint
	}
	return identityScenarioCIFailureArtifactHealthFingerprint(summary)
}

func identityScenarioCIFailureAnnotationFindings(report identityScenarioCIFailureReport) []identityScenarioCIFailureFinding {
	if report.AnnotationLimit <= 0 || len(report.Findings) < 2 {
		return report.Findings
	}
	findings := append([]identityScenarioCIFailureFinding(nil), report.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		leftRank := identityScenarioCIFailureAnnotationLevelRank(identityScenarioCIFailureFindingAnnotationLevel(findings[i]))
		rightRank := identityScenarioCIFailureAnnotationLevelRank(identityScenarioCIFailureFindingAnnotationLevel(findings[j]))
		return leftRank < rightRank
	})
	return findings
}

func identityScenarioCIFailureAppendSummaryAnnotationLevels(message string, findings []identityScenarioCIFailureFinding) string {
	counts := identityScenarioCIFailureAnnotationLevelCounts(findings)
	for _, item := range []struct {
		level string
		label string
	}{
		{level: "error", label: "errors"},
		{level: "warning", label: "warnings"},
		{level: "notice", label: "notices"},
	} {
		if count := counts[item.level]; count > 0 {
			message += fmt.Sprintf(" %s=%d", item.label, count)
		}
	}
	return message
}

func identityScenarioCIFailureAppendOmittedAnnotationLevels(message string, findings []identityScenarioCIFailureFinding) string {
	counts := identityScenarioCIFailureAnnotationLevelCounts(findings)
	for _, level := range []string{"error", "warning", "notice"} {
		if count := counts[level]; count > 0 {
			message += fmt.Sprintf(" omitted_%ss=%d", level, count)
		}
	}
	return message
}

func identityScenarioCIFailureAnnotationLevelCounts(findings []identityScenarioCIFailureFinding) map[string]int {
	counts := make(map[string]int)
	for _, finding := range findings {
		counts[identityScenarioCIFailureFindingAnnotationLevel(finding)]++
	}
	return counts
}

func identityScenarioCIFailureReportAnnotationLevel(report identityScenarioCIFailureReport) string {
	if len(report.Findings) == 0 {
		return "warning"
	}
	level := "notice"
	for _, finding := range report.Findings {
		findingLevel := identityScenarioCIFailureFindingAnnotationLevel(finding)
		if findingLevel == "error" {
			return "error"
		}
		if findingLevel == "warning" {
			level = "warning"
		}
	}
	return level
}

func identityScenarioCIFailureFindingAnnotationLevel(finding identityScenarioCIFailureFinding) string {
	return identityScenarioCIFailureAnnotationLevelForSeverity(finding.Severity)
}

func identityScenarioCIFailureAnnotationLevelForSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "warning", "warn":
		return "warning"
	case "notice", "info", "informational":
		return "notice"
	default:
		return "error"
	}
}

func identityScenarioCIFailureAnnotationMessage(finding identityScenarioCIFailureFinding) string {
	parts := []string{
		"artifact=" + finding.Artifact,
		"source=" + identityScenarioCIFailureFirstNonEmpty(finding.Source, "unknown"),
		"severity=" + identityScenarioCIFailureFirstNonEmpty(finding.Severity, "failure"),
	}
	if finding.Message != "" {
		parts = append(parts, "message="+strings.ReplaceAll(finding.Message, "\n", " "))
	} else if finding.Detail != "" {
		parts = append(parts, "message="+strings.ReplaceAll(finding.Detail, "\n", " "))
	}
	if len(finding.GateFailures) > 0 {
		parts = append(parts, "gate_failures="+strings.Join(finding.GateFailures, ","))
	}
	if finding.AuditSummary != "" {
		parts = append(parts, "audit="+strings.ReplaceAll(finding.AuditSummary, "\n", " "))
	}
	if finding.ReproduceCommand != "" {
		parts = append(parts, "next="+finding.ReproduceCommand)
	}
	if kind, target := identityScenarioCIFailureFindingTarget(finding); strings.TrimSpace(target) != "" {
		parts = append(parts, "target_kind="+identityScenarioCIFailureFirstNonEmpty(kind, "artifact"))
		parts = append(parts, "target="+strings.ReplaceAll(strings.TrimSpace(target), "\n", " "))
	}
	parts = append(parts, "fingerprint="+identityScenarioCIFailureFindingFingerprintValue(finding))
	return strings.Join(parts, " | ")
}

func identityScenarioCIFailureAnnotationFile(finding identityScenarioCIFailureFinding) string {
	for _, value := range []string{finding.ScenarioFile, finding.SuiteFile, finding.MatrixFile, finding.BaselineFile} {
		value = strings.TrimSpace(value)
		if value == "" || strings.Contains(value, "<") || strings.Contains(value, ">") {
			continue
		}
		return value
	}
	return ""
}

func identityScenarioCIFailureWriteGitHubAnnotation(builder *strings.Builder, level, title, file, message string) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "error"
	}
	properties := []string{"title=" + identityScenarioCIFailureEscapeGitHubAnnotationProperty(title)}
	if file != "" {
		properties = append([]string{"file=" + identityScenarioCIFailureEscapeGitHubAnnotationProperty(file)}, properties...)
	}
	fmt.Fprintf(builder, "::%s %s::%s\n", level, strings.Join(properties, ","), identityScenarioCIFailureEscapeGitHubAnnotationMessage(message))
}

func identityScenarioCIFailureEscapeGitHubAnnotationProperty(value string) string {
	value = identityScenarioCIFailureEscapeGitHubAnnotationMessage(value)
	value = strings.ReplaceAll(value, ":", "%3A")
	value = strings.ReplaceAll(value, ",", "%2C")
	return value
}

func identityScenarioCIFailureEscapeGitHubAnnotationMessage(value string) string {
	value = strings.ReplaceAll(value, "%", "%25")
	value = strings.ReplaceAll(value, "\r", "%0D")
	value = strings.ReplaceAll(value, "\n", "%0A")
	return value
}

func renderIdentityScenarioCIFailureText(report identityScenarioCIFailureReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario CI failure summary\n")
	fmt.Fprintf(&builder, "status: %s\n", report.Status)
	fmt.Fprintf(&builder, "artifacts: %d\n", report.ArtifactCount)
	fmt.Fprintf(&builder, "parsed_artifacts: %d\n", report.ParsedArtifacts)
	fmt.Fprintf(&builder, "failure_count: %d\n", report.FailureCount)
	if len(report.FingerprintFilters) > 0 {
		fmt.Fprintf(&builder, "fingerprint_filters: %s\n", strings.Join(report.FingerprintFilters, ", "))
	}
	if len(report.TargetFilters) > 0 {
		fmt.Fprintf(&builder, "target_filters: %s\n", strings.Join(report.TargetFilters, ", "))
	}
	if len(report.SeverityFilters) > 0 {
		fmt.Fprintf(&builder, "severity_filters: %s\n", strings.Join(report.SeverityFilters, ", "))
	}
	if len(report.AuditFilters) > 0 {
		fmt.Fprintf(&builder, "audit_filters: %s\n", strings.Join(report.AuditFilters, ", "))
	}
	if len(report.MissingArtifacts) > 0 {
		fmt.Fprintf(&builder, "missing_artifacts: %s\n", strings.Join(report.MissingArtifacts, ", "))
	}
	if len(report.ParseWarnings) > 0 {
		fmt.Fprintf(&builder, "parse_warnings: %s\n", strings.Join(report.ParseWarnings, "; "))
	}
	identityScenarioCIFailureWriteArtifactStatusSummariesText(&builder, report.ArtifactStatusSummaries)
	identityScenarioCIFailureWriteSeveritySummariesText(&builder, report.SeveritySummaries)
	identityScenarioCIFailureWriteArtifactSummariesText(&builder, report.ArtifactSummaries)
	identityScenarioCIFailureWriteSelectionSummariesText(&builder, report.SelectionSummaries)
	identityScenarioCIFailureWriteTargetSummariesText(&builder, report.TargetSummaries)
	identityScenarioCIFailureWriteGateSummariesText(&builder, report.GateSummaries)
	identityScenarioCIFailureWriteFindingSummariesText(&builder, report.FindingSummaries)
	identityScenarioCIFailureWriteCommandSummariesText(&builder, report.CommandSummaries)
	if report.SummaryOnly {
		builder.WriteString("\nSummary-only report: detailed findings and command lists omitted.\n")
		return builder.String()
	}
	if len(report.Findings) == 0 {
		builder.WriteString("\nNo identity scenario CI failures were found in the supplied artifacts.\n")
		identityScenarioCIFailureWritePlanCommandsText(&builder, report.PlanCommands)
		identityScenarioCIFailureWriteBaselineRefreshText(&builder, report.BaselineRefreshCommands)
		return builder.String()
	}
	builder.WriteString("\nFailures:\n")
	for _, finding := range report.Findings {
		fmt.Fprintf(&builder, "- [%s] %s", finding.Artifact, identityScenarioCIFailureFirstNonEmpty(finding.Name, finding.Message, "failure"))
		if finding.ClassName != "" {
			fmt.Fprintf(&builder, " (%s)", finding.ClassName)
		}
		builder.WriteString("\n")
		if finding.Message != "" {
			fmt.Fprintf(&builder, "  message: %s\n", finding.Message)
		}
		if finding.Detail != "" && finding.Detail != finding.Message {
			fmt.Fprintf(&builder, "  detail: %s\n", strings.ReplaceAll(finding.Detail, "\n", " | "))
		}
		if finding.AuditSummary != "" {
			fmt.Fprintf(&builder, "  audit: %s\n", strings.ReplaceAll(finding.AuditSummary, "\n", " | "))
		}
		if len(finding.GateFailures) > 0 {
			fmt.Fprintf(&builder, "  gate_failures: %s\n", strings.Join(finding.GateFailures, ", "))
		}
		fmt.Fprintf(&builder, "  fingerprint: %s\n", identityScenarioCIFailureFindingFingerprintValue(finding))
		if finding.ReproduceCommand != "" {
			fmt.Fprintf(&builder, "  next: %s\n", finding.ReproduceCommand)
		}
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\nNext commands:\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "- %s\n", command)
		}
	}
	identityScenarioCIFailureWritePlanCommandsText(&builder, report.PlanCommands)
	identityScenarioCIFailureWriteBaselineRefreshText(&builder, report.BaselineRefreshCommands)
	return builder.String()
}

func identityScenarioCIFailureWriteArtifactStatusSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureArtifactStatusSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nArtifact status summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s/%s: count=%d", identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown"), identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown"), summary.Count)
		if len(summary.Artifacts) > 0 {
			fmt.Fprintf(builder, " artifacts=%s", strings.Join(summary.Artifacts, ","))
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteSeveritySummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureSeveritySummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nSeverity summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s: level=%s count=%d", summary.Severity, summary.AnnotationLevel, summary.Count)
		if len(summary.Findings) > 0 {
			fmt.Fprintf(builder, " findings=%s", strings.Join(summary.Findings, ","))
		}
		if len(summary.Artifacts) > 0 {
			fmt.Fprintf(builder, " artifacts=%s", strings.Join(summary.Artifacts, ","))
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteArtifactSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureArtifactSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nArtifact summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s: source=%s status=%s fingerprint=%s findings=%d", summary.Artifact, identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown"), identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown"), identityScenarioCIFailureArtifactHealthFingerprintValue(summary), summary.FindingCount)
		if summary.SelectionSummary {
			builder.WriteString(" selection=true")
		}
		if summary.PlanCommandCount > 0 {
			fmt.Fprintf(builder, " plan_commands=%d", summary.PlanCommandCount)
		}
		if summary.BaselineRefreshCommandCount > 0 {
			fmt.Fprintf(builder, " baseline_refresh_commands=%d", summary.BaselineRefreshCommandCount)
		}
		if summary.Warning != "" {
			fmt.Fprintf(builder, " warning=%s", strings.ReplaceAll(summary.Warning, "\n", " "))
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteTargetSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureTargetSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nTarget summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s %s: findings=%d", summary.Kind, summary.Target, summary.FindingCount)
		if len(summary.GateFailures) > 0 {
			fmt.Fprintf(builder, " gate_failures=%s", strings.Join(summary.GateFailures, ","))
		}
		if len(summary.Artifacts) > 0 {
			fmt.Fprintf(builder, " artifacts=%s", strings.Join(summary.Artifacts, ","))
		}
		if summary.ReproduceCommand != "" {
			fmt.Fprintf(builder, " next=%s", summary.ReproduceCommand)
		}
		if len(summary.Fingerprints) > 0 {
			fmt.Fprintf(builder, " fingerprints=%s", strings.Join(summary.Fingerprints, ","))
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteGateSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureGateSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nGate summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s: mentions=%d", summary.Gate, summary.Mentions)
		if len(summary.Targets) > 0 {
			fmt.Fprintf(builder, " targets=%s", strings.Join(summary.Targets, ","))
		}
		if len(summary.Artifacts) > 0 {
			fmt.Fprintf(builder, " artifacts=%s", strings.Join(summary.Artifacts, ","))
		}
		if summary.ReproduceCommand != "" {
			fmt.Fprintf(builder, " next=%s", summary.ReproduceCommand)
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteCommandSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureCommandSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nCommand summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s: count=%d", summary.Category, summary.Count)
		if summary.FirstCommand != "" {
			fmt.Fprintf(builder, " first=%s", summary.FirstCommand)
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteFindingSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureFindingSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nFinding summaries:\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "- %s/%s %s: count=%d", summary.Source, summary.Severity, summary.Finding, summary.Count)
		if summary.Message != "" {
			fmt.Fprintf(builder, " message=%s", strings.ReplaceAll(summary.Message, "\n", " "))
		}
		if len(summary.GateFailures) > 0 {
			fmt.Fprintf(builder, " gate_failures=%s", strings.Join(summary.GateFailures, ","))
		}
		if len(summary.Artifacts) > 0 {
			fmt.Fprintf(builder, " artifacts=%s", strings.Join(summary.Artifacts, ","))
		}
		if len(summary.AuditSummaries) > 0 {
			fmt.Fprintf(builder, " audits=%s", strings.ReplaceAll(strings.Join(summary.AuditSummaries, " || "), "\n", " "))
		}
		if len(summary.Fingerprints) > 0 {
			fmt.Fprintf(builder, " fingerprints=%s", strings.Join(summary.Fingerprints, ","))
		}
		if summary.ReproduceCommand != "" {
			fmt.Fprintf(builder, " next=%s", summary.ReproduceCommand)
		}
		builder.WriteString("\n")
	}
}

func identityScenarioCIFailureWriteSelectionSummariesText(builder *strings.Builder, summaries []identityScenarioCIFailureSelectionSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\nSelection summaries:\n")
	for _, summary := range summaries {
		kind := identityScenarioCIFailureFirstNonEmpty(summary.Kind, "selection")
		file := summary.File
		if file == "" {
			file = "<unknown>"
		}
		fmt.Fprintf(builder, "- %s %s: total=%d selected=%d skipped=%d metadata_errors=%d", kind, file, summary.Total, summary.Selected, summary.Skipped, summary.MetadataErrorCount)
		if len(summary.GateFailures) > 0 {
			fmt.Fprintf(builder, " gate_failures=%s", strings.Join(summary.GateFailures, ","))
		}
		builder.WriteString("\n")
		if len(summary.OwnerSummary) > 0 {
			fmt.Fprintf(builder, "  owners: %s\n", identityScenarioCIFailureSelectionBucketsText(summary.OwnerSummary))
		}
		if len(summary.LabelSummary) > 0 {
			fmt.Fprintf(builder, "  labels: %s\n", identityScenarioCIFailureSelectionBucketsText(summary.LabelSummary))
		}
	}
}

func identityScenarioCIFailureWritePlanCommandsText(builder *strings.Builder, commands []string) {
	if len(commands) == 0 {
		return
	}
	builder.WriteString("\nPlan commands:\n")
	for _, command := range commands {
		fmt.Fprintf(builder, "- %s\n", command)
	}
}

func identityScenarioCIFailureWriteBaselineRefreshText(builder *strings.Builder, commands []string) {
	if len(commands) == 0 {
		return
	}
	builder.WriteString("\nBaseline refresh commands:\n")
	builder.WriteString("# Review live results before committing refreshed baselines.\n")
	for _, command := range commands {
		fmt.Fprintf(builder, "- %s\n", command)
	}
}

func renderIdentityScenarioCIFailureMarkdown(report identityScenarioCIFailureReport) string {
	var builder strings.Builder
	builder.WriteString("# Identity Scenario CI Failure Summary\n\n")
	fmt.Fprintf(&builder, "- status: `%s`\n", report.Status)
	fmt.Fprintf(&builder, "- artifacts: `%d`\n", report.ArtifactCount)
	fmt.Fprintf(&builder, "- parsed_artifacts: `%d`\n", report.ParsedArtifacts)
	fmt.Fprintf(&builder, "- failure_count: `%d`\n", report.FailureCount)
	if len(report.FingerprintFilters) > 0 {
		fmt.Fprintf(&builder, "- fingerprint_filters: `%s`\n", strings.Join(report.FingerprintFilters, "`, `"))
	}
	if len(report.TargetFilters) > 0 {
		fmt.Fprintf(&builder, "- target_filters: `%s`\n", strings.Join(report.TargetFilters, "`, `"))
	}
	if len(report.SeverityFilters) > 0 {
		fmt.Fprintf(&builder, "- severity_filters: `%s`\n", strings.Join(report.SeverityFilters, "`, `"))
	}
	if len(report.AuditFilters) > 0 {
		fmt.Fprintf(&builder, "- audit_filters: `%s`\n", strings.Join(report.AuditFilters, "`, `"))
	}
	if len(report.MissingArtifacts) > 0 {
		fmt.Fprintf(&builder, "- missing_artifacts: `%s`\n", strings.Join(report.MissingArtifacts, "`, `"))
	}
	if len(report.ParseWarnings) > 0 {
		fmt.Fprintf(&builder, "- parse_warnings: `%s`\n", strings.Join(report.ParseWarnings, "`; `"))
	}
	identityScenarioCIFailureWriteArtifactStatusSummariesMarkdown(&builder, report.ArtifactStatusSummaries)
	identityScenarioCIFailureWriteSeveritySummariesMarkdown(&builder, report.SeveritySummaries)
	identityScenarioCIFailureWriteArtifactSummariesMarkdown(&builder, report.ArtifactSummaries)
	identityScenarioCIFailureWriteSelectionSummariesMarkdown(&builder, report.SelectionSummaries)
	identityScenarioCIFailureWriteTargetSummariesMarkdown(&builder, report.TargetSummaries)
	identityScenarioCIFailureWriteGateSummariesMarkdown(&builder, report.GateSummaries)
	identityScenarioCIFailureWriteFindingSummariesMarkdown(&builder, report.FindingSummaries)
	identityScenarioCIFailureWriteCommandSummariesMarkdown(&builder, report.CommandSummaries)
	if report.SummaryOnly {
		builder.WriteString("\nSummary-only report: detailed findings and command lists omitted.\n")
		return builder.String()
	}
	if len(report.Findings) == 0 {
		builder.WriteString("\nNo identity scenario CI failures were found in the supplied artifacts.\n")
		identityScenarioCIFailureWritePlanCommandsMarkdown(&builder, report.PlanCommands)
		identityScenarioCIFailureWriteBaselineRefreshMarkdown(&builder, report.BaselineRefreshCommands)
		return builder.String()
	}
	builder.WriteString("\n## Findings\n\n")
	builder.WriteString("| artifact | finding | message | fingerprint | next command |\n")
	builder.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, finding := range report.Findings {
		findingName := identityScenarioCIFailureFirstNonEmpty(finding.Name, finding.ClassName, "failure")
		message := identityScenarioCIFailureFirstNonEmpty(finding.Message, finding.Detail, strings.Join(finding.GateFailures, ", "))
		if finding.AuditSummary != "" {
			message = identityScenarioCIFailureFirstNonEmpty(message, "finding") + " | audit: " + finding.AuditSummary
		}
		fmt.Fprintf(&builder, "| %s | %s | %s | `%s` | `%s` |\n",
			markdownEscapeTableCell(finding.Artifact),
			markdownEscapeTableCell(findingName),
			markdownEscapeTableCell(message),
			markdownEscapeTableCell(identityScenarioCIFailureFindingFingerprintValue(finding)),
			markdownEscapeTableCell(finding.ReproduceCommand),
		)
	}
	if len(report.NextCommands) > 0 {
		builder.WriteString("\n## Next Commands\n\n")
		for _, command := range report.NextCommands {
			fmt.Fprintf(&builder, "- `%s`\n", command)
		}
	}
	identityScenarioCIFailureWritePlanCommandsMarkdown(&builder, report.PlanCommands)
	identityScenarioCIFailureWriteBaselineRefreshMarkdown(&builder, report.BaselineRefreshCommands)
	return builder.String()
}

func identityScenarioCIFailureWriteArtifactStatusSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureArtifactStatusSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Artifact Status Summary\n\n")
	builder.WriteString("| source | status | count | artifacts |\n")
	builder.WriteString("| --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %s | %d | %s |\n",
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown")),
			summary.Count,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Artifacts, ", "), "none")),
		)
	}
}

func identityScenarioCIFailureWriteSeveritySummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureSeveritySummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Severity Summary\n\n")
	builder.WriteString("| severity | annotation level | count | findings | artifacts |\n")
	builder.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %s | %d | %s | %s |\n",
			markdownEscapeTableCell(summary.Severity),
			markdownEscapeTableCell(summary.AnnotationLevel),
			summary.Count,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Findings, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Artifacts, ", "), "none")),
		)
	}
}

func identityScenarioCIFailureWriteArtifactSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureArtifactSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Artifact Summary\n\n")
	builder.WriteString("| artifact | source | status | findings | selection | plan commands | baseline refresh | fingerprint | warning |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %s | %s | %d | %t | %d | %d | `%s` | %s |\n",
			markdownEscapeTableCell(summary.Artifact),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(summary.Source, "unknown")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(summary.Status, "unknown")),
			summary.FindingCount,
			summary.SelectionSummary,
			summary.PlanCommandCount,
			summary.BaselineRefreshCommandCount,
			markdownEscapeTableCell(identityScenarioCIFailureArtifactHealthFingerprintValue(summary)),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.ReplaceAll(summary.Warning, "\n", " "), "none")),
		)
	}
}

func identityScenarioCIFailureWriteTargetSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureTargetSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Target Summary\n\n")
	builder.WriteString("| kind | target | findings | gate failures | artifacts | fingerprints | next command |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %s | %d | %s | %s | %s | `%s` |\n",
			markdownEscapeTableCell(summary.Kind),
			markdownEscapeTableCell(summary.Target),
			summary.FindingCount,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.GateFailures, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Artifacts, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Fingerprints, ", "), "none")),
			markdownEscapeTableCell(summary.ReproduceCommand),
		)
	}
}

func identityScenarioCIFailureWriteGateSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureGateSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Gate Summary\n\n")
	builder.WriteString("| gate | mentions | targets | artifacts | next command |\n")
	builder.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %d | %s | %s | `%s` |\n",
			markdownEscapeTableCell(summary.Gate),
			summary.Mentions,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Targets, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Artifacts, ", "), "none")),
			markdownEscapeTableCell(summary.ReproduceCommand),
		)
	}
}

func identityScenarioCIFailureWriteCommandSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureCommandSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Command Summary\n\n")
	builder.WriteString("| category | count | first command |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %d | `%s` |\n",
			markdownEscapeTableCell(summary.Category),
			summary.Count,
			markdownEscapeTableCell(summary.FirstCommand),
		)
	}
}

func identityScenarioCIFailureWriteFindingSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureFindingSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Finding Summary\n\n")
	builder.WriteString("| source | severity | finding | count | message | gate failures | artifacts | audit summaries | fingerprints | next command |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | %s | %s | %d | %s | %s | %s | %s | %s | `%s` |\n",
			markdownEscapeTableCell(summary.Source),
			markdownEscapeTableCell(summary.Severity),
			markdownEscapeTableCell(summary.Finding),
			summary.Count,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.ReplaceAll(summary.Message, "\n", " "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.GateFailures, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Artifacts, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.ReplaceAll(strings.Join(summary.AuditSummaries, " || "), "\n", " "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.Fingerprints, ", "), "none")),
			markdownEscapeTableCell(summary.ReproduceCommand),
		)
	}
}

func identityScenarioCIFailureWriteSelectionSummariesMarkdown(builder *strings.Builder, summaries []identityScenarioCIFailureSelectionSummary) {
	if len(summaries) == 0 {
		return
	}
	builder.WriteString("\n## Selection Summary\n\n")
	builder.WriteString("| kind | file | total | selected | skipped | metadata errors | gate failures | owners | labels |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, summary := range summaries {
		fmt.Fprintf(builder, "| %s | `%s` | %d | %d | %d | %d | `%s` | %s | %s |\n",
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(summary.Kind, "selection")),
			markdownEscapeTableCell(summary.File),
			summary.Total,
			summary.Selected,
			summary.Skipped,
			summary.MetadataErrorCount,
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(strings.Join(summary.GateFailures, ", "), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(identityScenarioCIFailureSelectionBucketsText(summary.OwnerSummary), "none")),
			markdownEscapeTableCell(identityScenarioCIFailureFirstNonEmpty(identityScenarioCIFailureSelectionBucketsText(summary.LabelSummary), "none")),
		)
	}
}

func identityScenarioCIFailureSelectionBucketsText(buckets []identityScenarioCIFailureSelectionBucket) string {
	if len(buckets) == 0 {
		return ""
	}
	parts := make([]string, 0, len(buckets))
	for _, bucket := range buckets {
		details := []string{bucket.Name}
		if bucket.Selected > 0 {
			details = append(details, fmt.Sprintf("selected=%d", bucket.Selected))
		}
		if bucket.Skipped > 0 {
			details = append(details, fmt.Sprintf("skipped=%d", bucket.Skipped))
		}
		if bucket.MetadataErrorCount > 0 {
			details = append(details, fmt.Sprintf("metadata_errors=%d", bucket.MetadataErrorCount))
		}
		parts = append(parts, strings.Join(details, " "))
	}
	return strings.Join(parts, "; ")
}

func identityScenarioCIFailureWritePlanCommandsMarkdown(builder *strings.Builder, commands []string) {
	if len(commands) == 0 {
		return
	}
	builder.WriteString("\n## Plan Commands\n\n")
	builder.WriteString("```sh\n")
	for _, command := range commands {
		fmt.Fprintf(builder, "%s\n", command)
	}
	builder.WriteString("```\n")
}

func identityScenarioCIFailureWriteBaselineRefreshMarkdown(builder *strings.Builder, commands []string) {
	if len(commands) == 0 {
		return
	}
	builder.WriteString("\n## Baseline Refresh Commands\n\n")
	builder.WriteString("Review live results before committing refreshed baselines.\n\n")
	builder.WriteString("```sh\n")
	for _, command := range commands {
		fmt.Fprintf(builder, "%s\n", command)
	}
	builder.WriteString("```\n")
}

func renderIdentityScenarioRunMarkdown(report identityScenarioRunReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- scenario_file: `%s`\n", report.ScenarioFile)
	fmt.Fprintf(&builder, "- provider: `%s`\n", report.Provider)
	fmt.Fprintf(&builder, "- source: `%s`\n", report.Source)
	fmt.Fprintf(&builder, "- success: `%t`\n", report.Success)
	fmt.Fprintf(&builder, "- passed: %d\n", report.Passed)
	fmt.Fprintf(&builder, "- failed: %d\n", report.Failed)
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if report.Config != "" {
		fmt.Fprintf(&builder, "- config: `%s`\n", report.Config)
	}
	fmt.Fprintf(&builder, "- provider_checks: %d ok, %d warnings, %d failures\n", report.Report.OK, report.Report.Warnings, report.Report.Failures)
	if len(report.ExpectationResults) > 0 {
		builder.WriteString("\n## Expectations\n\n")
		builder.WriteString("| Status | Field | Expected | Actual |\n")
		builder.WriteString("| --- | --- | --- | --- |\n")
		for _, result := range report.ExpectationResults {
			status := "passed"
			if !result.Success {
				status = "failed"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` |\n", status, markdownEscapeTableCell(result.Field), markdownEscapeTableCell(result.Expected), markdownEscapeTableCell(result.Actual))
		}
	}
	identityScenarioWriteRouteAccessAuditMarkdown(&builder, report.Report)
	return builder.String()
}

func identityScenarioWriteRouteAccessAuditMarkdown(builder *strings.Builder, report identityProviderTestReport) {
	if report.RouteAccessAudit == nil && report.ComparedRouteAccessAudit == nil {
		return
	}
	builder.WriteString("\n## Route Access Audit\n\n")
	builder.WriteString("| Scope | Authenticated | Principal | Controls | Requirements | Notes |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	writeAudit := func(scope string, audit *gateway.RouteAccessDecisionAudit) {
		if audit == nil {
			return
		}
		fmt.Fprintf(
			builder,
			"| `%s` | `%t` | `%s` | `%s` | `%s` | `%s` |\n",
			markdownEscapeTableCell(scope),
			audit.Authenticated,
			markdownEscapeTableCell(formatRouteAccessAuditPrincipal(audit.Principal)),
			markdownEscapeTableCell(identityScenarioRouteAccessAuditControlsText(audit)),
			markdownEscapeTableCell(strings.Join(audit.Requirements, " | ")),
			markdownEscapeTableCell(strings.Join(audit.Notes, " | ")),
		)
	}
	writeAudit("route_access", report.RouteAccessAudit)
	writeAudit("compared_route_access", report.ComparedRouteAccessAudit)
}

func renderIdentityScenarioSuiteMarkdown(report identityScenarioSuiteRunReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Identity Scenario Suite: %s\n\n", report.Name)
	fmt.Fprintf(&builder, "- suite_file: `%s`\n", report.SuiteFile)
	fmt.Fprintf(&builder, "- success: `%t`\n", report.Success)
	fmt.Fprintf(&builder, "- scenarios: %d\n", report.ScenarioCount)
	if report.TotalScenarios > 0 || report.SelectedCount > 0 || report.SkippedCount > 0 {
		fmt.Fprintf(&builder, "- total_scenarios: %d\n", report.TotalScenarios)
		fmt.Fprintf(&builder, "- selected_count: %d\n", report.SelectedCount)
		fmt.Fprintf(&builder, "- skipped_count: %d\n", report.SkippedCount)
	}
	fmt.Fprintf(&builder, "- passed: %d\n", report.Passed)
	fmt.Fprintf(&builder, "- failed: %d\n", report.Failed)
	if report.Description != "" {
		fmt.Fprintf(&builder, "- description: %s\n", report.Description)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "- owner: `%s`\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "- labels: `%s`\n", strings.Join(report.Labels, ", "))
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "- require_owner: `true`\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "- min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "- strict_ci: `true`\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "- adoption_ci: `true`\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: `true`\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if report.SkippedGateFailed {
		fmt.Fprintf(&builder, "- skipped_gate_failed: `true`\n")
	}
	if report.SkippedBudgetFailed {
		fmt.Fprintf(&builder, "- skipped_budget_failed: `true`\n")
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "- owner_filters: `%s`\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "- include_labels: `%s`\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "- exclude_labels: `%s`\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: `%s`\n", strings.Join(report.GateFailures, ", "))
	}
	if len(report.Scenarios) > 0 {
		builder.WriteString("\n## Scenarios\n\n")
		builder.WriteString("| Status | Name | Provider | Owner | Labels | Passed | Failed | File | Skip Reason | Metadata Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- |\n")
		for _, scenario := range report.Scenarios {
			status := "passed"
			if !scenario.Success {
				status = "failed"
			} else if scenario.SkipReason != "" {
				status = "skipped"
			}
			fmt.Fprintf(&builder, "| %s | `%s` | `%s` | `%s` | `%s` | %d | %d | `%s` | `%s` | `%s` |\n", status, markdownEscapeTableCell(scenario.Name), markdownEscapeTableCell(scenario.Provider), markdownEscapeTableCell(scenario.Owner), markdownEscapeTableCell(strings.Join(scenario.Labels, ", ")), scenario.Passed, scenario.Failed, markdownEscapeTableCell(scenario.ScenarioFile), markdownEscapeTableCell(scenario.SkipReason), markdownEscapeTableCell(strings.Join(scenario.MetadataErrors, ", ")))
		}
	}
	return builder.String()
}

func renderIdentityScenarioDiffMarkdown(report identityScenarioDiffReport) string {
	var builder strings.Builder
	builder.WriteString("# Iket Identity Scenario Diff\n\n")
	fmt.Fprintf(&builder, "- left_scenario: `%s`\n", report.LeftScenario)
	fmt.Fprintf(&builder, "- right_scenario: `%s`\n", report.RightScenario)
	fmt.Fprintf(&builder, "- success: `%t`\n", report.Success)
	fmt.Fprintf(&builder, "- differences: %d\n", report.DifferenceCount)
	if len(report.Differences) == 0 {
		builder.WriteString("\nNo differences.\n")
		return builder.String()
	}
	builder.WriteString("\n## Differences\n\n")
	builder.WriteString("| Field | Left | Right |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, diff := range report.Differences {
		fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` |\n", markdownEscapeTableCell(diff.Field), markdownEscapeTableCell(diff.Left), markdownEscapeTableCell(diff.Right))
	}
	return builder.String()
}

func renderIdentityScenarioSuiteDiffMarkdown(report identityScenarioSuiteDiffReport) string {
	var builder strings.Builder
	builder.WriteString("# Iket Identity Scenario Suite Diff\n\n")
	fmt.Fprintf(&builder, "- left_suite: `%s`\n", report.LeftSuite)
	fmt.Fprintf(&builder, "- right_suite: `%s`\n", report.RightSuite)
	fmt.Fprintf(&builder, "- success: `%t`\n", report.Success)
	fmt.Fprintf(&builder, "- differences: %d\n", report.DifferenceCount)
	if len(report.Differences) == 0 {
		builder.WriteString("\nNo differences.\n")
		return builder.String()
	}
	builder.WriteString("\n## Differences\n\n")
	builder.WriteString("| Field | Left | Right |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, diff := range report.Differences {
		fmt.Fprintf(&builder, "| `%s` | `%s` | `%s` |\n", markdownEscapeTableCell(diff.Field), markdownEscapeTableCell(diff.Left), markdownEscapeTableCell(diff.Right))
	}
	return builder.String()
}

func markdownEscapeTableCell(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func renderIdentityScenarioRunJUnit(report identityScenarioRunReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.ExpectationResults))
	failures := 0
	className := "identity-scenario.run"
	if len(report.ExpectationResults) == 0 {
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      report.Name,
			ClassName: className,
			SystemOut: fmt.Sprintf("provider=%s passed=%d failed=%d", report.Provider, report.Passed, report.Failed),
		}
		if !report.Success {
			failures++
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "identity scenario failed",
				Body:    renderIdentityScenarioRunText(report),
			}
		}
		testCases = append(testCases, testCase)
	} else {
		for _, result := range report.ExpectationResults {
			testCase := identityScenarioSuiteDiffPackJUnitCase{
				Name:      result.Field,
				ClassName: className + "." + report.Name,
				SystemOut: fmt.Sprintf("expected=%q actual=%q", result.Expected, result.Actual),
			}
			if !result.Success {
				failures++
				testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
					Message: "expectation failed",
					Body:    fmt.Sprintf("%s expected=%q actual=%q", result.Field, result.Expected, result.Actual),
				}
			}
			testCases = append(testCases, testCase)
		}
		if !report.Success && failures == 0 {
			failures++
			testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
				Name:      "scenario",
				ClassName: className + "." + report.Name,
				Failure: &identityScenarioSuiteDiffPackJUnitFailure{
					Message: "identity scenario failed",
					Body:    renderIdentityScenarioRunText(report),
				},
			})
		}
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      report.Name,
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func renderIdentityScenarioSuiteJUnit(report identityScenarioSuiteRunReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Scenarios)+1)
	failures := 0
	if len(report.GateFailures) > 0 {
		failures++
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "suite_gate",
			ClassName: "identity-scenario.suite." + report.Name,
			SystemOut: fmt.Sprintf("gate_failures=%s selected=%d skipped=%d", strings.Join(report.GateFailures, ","), report.SelectedCount, report.SkippedCount),
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "identity scenario suite gate failed",
				Body:    strings.Join(report.GateFailures, ","),
			},
		})
	}
	for _, scenario := range report.Scenarios {
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      scenario.Name,
			ClassName: "identity-scenario.suite." + report.Name,
			SystemOut: fmt.Sprintf("provider=%s owner=%s labels=%s skip_reason=%s metadata_errors=%s passed=%d failed=%d", scenario.Provider, scenario.Owner, strings.Join(scenario.Labels, ","), scenario.SkipReason, strings.Join(scenario.MetadataErrors, ","), scenario.Passed, scenario.Failed),
		}
		if !scenario.Success {
			failures++
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: identityScenarioSuiteJUnitFailureMessage(scenario),
				Body:    renderIdentityScenarioRunText(scenario),
			}
		}
		testCases = append(testCases, testCase)
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      report.Name,
			ClassName: "identity-scenario.suite",
		})
		if !report.Success {
			failures = 1
			testCases[0].Failure = &identityScenarioSuiteDiffPackJUnitFailure{Message: "identity scenario suite failed"}
		}
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      report.Name,
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func identityScenarioSuiteJUnitFailureMessage(scenario identityScenarioRunReport) string {
	if len(scenario.MetadataErrors) > 0 {
		return "identity scenario metadata failed"
	}
	return "identity scenario failed"
}

func renderIdentityScenarioDiffJUnit(report identityScenarioDiffReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Differences)+1)
	for _, diff := range report.Differences {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      diff.Field,
			ClassName: "identity-scenario.diff",
			SystemOut: fmt.Sprintf("left=%q right=%q", diff.Left, diff.Right),
		})
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "no_drift",
			ClassName: "identity-scenario.diff",
			SystemOut: "No differences.",
		})
	}
	failures := 0
	if !report.Success {
		failures++
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "scenario_execution",
			ClassName: "identity-scenario.diff",
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "identity scenario diff failed",
				Body:    renderIdentityScenarioDiffText(report),
			},
		})
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      "identity-scenario diff",
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func renderIdentityScenarioSuiteDiffJUnit(report identityScenarioSuiteDiffReport) ([]byte, error) {
	testCases := make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Differences)+1)
	for _, diff := range report.Differences {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      diff.Field,
			ClassName: "identity-scenario.suite-diff",
			SystemOut: fmt.Sprintf("left=%q right=%q", diff.Left, diff.Right),
		})
	}
	if len(testCases) == 0 {
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "no_drift",
			ClassName: "identity-scenario.suite-diff",
			SystemOut: "No differences.",
		})
	}
	failures := 0
	if !report.Success {
		failures++
		testCases = append(testCases, identityScenarioSuiteDiffPackJUnitCase{
			Name:      "suite_execution",
			ClassName: "identity-scenario.suite-diff",
			Failure: &identityScenarioSuiteDiffPackJUnitFailure{
				Message: "identity scenario suite diff failed",
				Body:    renderIdentityScenarioSuiteDiffText(report),
			},
		})
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      "identity-scenario suite diff",
		Tests:     len(testCases),
		Failures:  failures,
		TestCases: testCases,
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      suite.Tests,
		Failures:   suite.Failures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func formatIdentityScenarioRunReport(report identityScenarioRunReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioRunText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioRunJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioRunMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario report format %q", format)
	}
}

func formatIdentityScenarioSuiteReport(report identityScenarioSuiteRunReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioSuiteJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioSuiteMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario report format %q", format)
	}
}

func formatIdentityScenarioDiffReport(report identityScenarioDiffReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioDiffText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioDiffJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioDiffMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario diff report format %q", format)
	}
}

func formatIdentityScenarioSuiteDiffReport(report identityScenarioSuiteDiffReport, format string) ([]byte, error) {
	format, err := normalizeIdentityScenarioReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch format {
	case "text":
		return []byte(renderIdentityScenarioSuiteDiffText(report)), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "junit":
		return renderIdentityScenarioSuiteDiffJUnit(report)
	case "markdown":
		return []byte(renderIdentityScenarioSuiteDiffMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario suite diff report format %q", format)
	}
}

func writeIdentityScenarioFormattedReport(data []byte, outputPath, label string) error {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" || outputPath == "-" {
		fmt.Print(string(data))
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return err
	}
	fmt.Printf("Wrote %s report: %s\n", label, outputPath)
	return nil
}

func printIdentityScenarioDiffReportFormatted(report identityScenarioDiffReport, format, outputPath string) error {
	data, err := formatIdentityScenarioDiffReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario diff"); err != nil {
		return err
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario diff includes failed scenario execution")
	}
	return nil
}

func printIdentityScenarioSuiteDiffReportFormatted(report identityScenarioSuiteDiffReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteDiffReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite diff"); err != nil {
		return err
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario suite diff includes failed suite execution")
	}
	return nil
}

func printIdentityScenarioRunReportFormatted(report identityScenarioRunReport, format, outputPath string) error {
	data, err := formatIdentityScenarioRunReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario"); err != nil {
		return err
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario failed")
	}
	return nil
}

func printIdentityScenarioSuiteReportFormatted(report identityScenarioSuiteRunReport, format, outputPath string) error {
	data, err := formatIdentityScenarioSuiteReport(report, format)
	if err != nil {
		return err
	}
	if err := writeIdentityScenarioFormattedReport(data, outputPath, "identity-scenario suite"); err != nil {
		return err
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario suite failed")
	}
	return nil
}

func normalizeIdentityScenarioSuiteDiffPackReportFormat(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "json":
		return "json", nil
	case "junit", "junit-xml", "xml":
		return "junit", nil
	case "sarif":
		return "sarif", nil
	case "markdown", "md":
		return "markdown", nil
	default:
		return "", fmt.Errorf("unsupported identity-scenario suite-diff-pack report format %q; choose json, junit, sarif, or markdown", value)
	}
}

func renderIdentityScenarioSuiteDiffPackJUnit(report identityScenarioSuiteDiffPackRunReport) ([]byte, error) {
	suiteName := strings.TrimSpace(report.Report.ArtifactName)
	if suiteName == "" {
		suiteName = report.Name
	}
	className := strings.TrimSpace(report.Report.SuiteLabel)
	if className == "" {
		className = "identity-scenario.suite-diff-pack"
	}
	junitFailures := 0
	for _, caseReport := range report.Cases {
		if identityScenarioSuiteDiffPackCaseJUnitFailed(report, caseReport) {
			junitFailures++
		}
	}
	suite := identityScenarioSuiteDiffPackJUnitSuite{
		Name:      suiteName,
		Tests:     report.CaseCount,
		Failures:  junitFailures,
		TestCases: make([]identityScenarioSuiteDiffPackJUnitCase, 0, len(report.Cases)),
	}
	for _, caseReport := range report.Cases {
		caseClassName := className
		if len(caseReport.Labels) > 0 {
			caseClassName = className + "." + strings.Join(caseReport.Labels, ".")
		}
		testCase := identityScenarioSuiteDiffPackJUnitCase{
			Name:      caseReport.Name,
			ClassName: caseClassName,
			SystemOut: caseReport.Message,
		}
		if strings.TrimSpace(caseReport.Owner) != "" {
			testCase.SystemOut = strings.TrimSpace(testCase.SystemOut + "\nowner=" + strings.TrimSpace(caseReport.Owner))
		}
		if caseReport.Waiver != nil {
			testCase.SystemOut = strings.TrimSpace(testCase.SystemOut + "\nwaiver_until=" + caseReport.Waiver.Until + "\nwaiver_reason=" + caseReport.Waiver.Reason)
		}
		if identityScenarioSuiteDiffPackCaseJUnitFailed(report, caseReport) {
			body := caseReport.Message
			if len(caseReport.MetadataErrors) > 0 {
				body = strings.Join(caseReport.MetadataErrors, "\n")
			}
			if len(report.GateFailures) > 0 {
				body = strings.TrimSpace(body + "\ngate_failures=" + strings.Join(report.GateFailures, ","))
			}
			if len(caseReport.Diff.Differences) > 0 {
				lines := make([]string, 0, len(caseReport.Diff.Differences)+1)
				lines = append(lines, body)
				for _, diff := range caseReport.Diff.Differences {
					lines = append(lines, fmt.Sprintf("%s: %q -> %q", diff.Field, diff.Left, diff.Right))
				}
				body = strings.Join(lines, "\n")
			}
			testCase.Failure = &identityScenarioSuiteDiffPackJUnitFailure{
				Message: caseReport.Message,
				Body:    body,
			}
		}
		suite.TestCases = append(suite.TestCases, testCase)
	}
	root := identityScenarioSuiteDiffPackJUnitSuites{
		Tests:      report.CaseCount,
		Failures:   junitFailures,
		TestSuites: []identityScenarioSuiteDiffPackJUnitSuite{suite},
	}
	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(data, '\n')...), nil
}

func identityScenarioSuiteDiffPackCaseJUnitFailed(report identityScenarioSuiteDiffPackRunReport, caseReport identityScenarioSuiteDiffCaseReport) bool {
	if caseReport.Outcome == "failed" {
		return true
	}
	if caseReport.Outcome == "warning" && identityScenarioSuiteDiffPackWarningGateFailed(report) {
		return true
	}
	if caseReport.Outcome == "waived" && identityScenarioSuiteDiffPackWaiverBudgetGateFailed(report) {
		return true
	}
	if caseReport.WaiverExpired && identityScenarioSuiteDiffPackExpiredWaiverGateFailed(report) {
		return true
	}
	if caseReport.WaiverExpiring && identityScenarioSuiteDiffPackWaiverExpiringGateFailed(report) {
		return true
	}
	return false
}

func identityScenarioSuiteDiffPackWarningGateFailed(report identityScenarioSuiteDiffPackRunReport) bool {
	return report.Warnings > 0 && (report.FailOnWarning || (report.MaxWarnings != nil && report.Warnings > *report.MaxWarnings))
}

func identityScenarioSuiteDiffPackExpiredWaiverGateFailed(report identityScenarioSuiteDiffPackRunReport) bool {
	return report.FailOnExpiredWaiver && report.ExpiredWaivers > 0
}

func identityScenarioSuiteDiffPackWaiverExpiringGateFailed(report identityScenarioSuiteDiffPackRunReport) bool {
	return strings.TrimSpace(report.FailOnWaiverExpiringWithin) != "" && report.ExpiringWaivers > 0
}

func identityScenarioSuiteDiffPackWaiverBudgetGateFailed(report identityScenarioSuiteDiffPackRunReport) bool {
	waiverCount := report.ActiveWaivers
	if waiverCount == 0 {
		waiverCount = report.Waived
	}
	return report.MaxWaivers != nil && waiverCount > *report.MaxWaivers
}

func renderIdentityScenarioSuiteDiffPackSARIF(report identityScenarioSuiteDiffPackRunReport) ([]byte, error) {
	payload := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []interface{}{
			map[string]interface{}{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":            "iket identity-scenario suite-diff-pack",
						"semanticVersion": "1.0.0",
						"rules":           identityScenarioSuiteDiffPackSARIFRules(),
					},
				},
				"results": identityScenarioSuiteDiffPackSARIFResults(report),
			},
		},
	}
	return json.MarshalIndent(payload, "", "  ")
}

func identityScenarioSuiteDiffPackSARIFRules() []interface{} {
	return []interface{}{
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.failed", "Failed identity suite diff", "An identity scenario suite diff pack case failed its expected contract."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.warning", "Warning identity suite diff", "An identity scenario suite diff pack case matched warning severity."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.waived", "Waived identity suite diff", "An identity scenario suite diff pack case was covered by an active waiver."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.metadata", "Suite diff pack metadata error", "A selected identity scenario suite diff pack case is missing required governance metadata."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.gate", "Suite diff pack gate failure", "The identity scenario suite diff pack failed a bundle-level CI gate."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.expired-waiver", "Expired waiver", "A selected identity scenario suite diff pack case contains an expired waiver."),
		identityScenarioSuiteDiffPackSARIFRule("identity-scenario.suite-diff-pack.expiring-waiver", "Expiring waiver", "An active selected identity scenario suite diff pack waiver is close to expiry."),
	}
}

func identityScenarioSuiteDiffPackSARIFRule(id, name, text string) map[string]interface{} {
	return map[string]interface{}{
		"id":   id,
		"name": name,
		"shortDescription": map[string]interface{}{
			"text": name,
		},
		"fullDescription": map[string]interface{}{
			"text": text,
		},
	}
}

func identityScenarioSuiteDiffPackSARIFResults(report identityScenarioSuiteDiffPackRunReport) []interface{} {
	results := []interface{}{}
	if len(report.GateFailures) > 0 {
		results = append(results, identityScenarioSuiteDiffPackSARIFGateResult(report))
	}
	warningGateFailed := identityScenarioSuiteDiffPackWarningGateFailed(report)
	for _, caseReport := range report.Cases {
		switch {
		case len(caseReport.MetadataErrors) > 0:
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.metadata", "error"))
		case caseReport.Outcome == "failed":
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.failed", "error"))
		case caseReport.Outcome == "warning":
			level := "warning"
			if warningGateFailed {
				level = "error"
			}
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.warning", level))
		case caseReport.Outcome == "waived":
			level := "warning"
			if identityScenarioSuiteDiffPackWaiverBudgetGateFailed(report) {
				level = "error"
			}
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.waived", level))
		}
		if caseReport.WaiverExpired {
			level := "warning"
			if identityScenarioSuiteDiffPackExpiredWaiverGateFailed(report) {
				level = "error"
			}
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.expired-waiver", level))
		}
		if caseReport.WaiverExpiring {
			level := "warning"
			if identityScenarioSuiteDiffPackWaiverExpiringGateFailed(report) {
				level = "error"
			}
			results = append(results, identityScenarioSuiteDiffPackSARIFCaseResult(report, caseReport, "identity-scenario.suite-diff-pack.expiring-waiver", level))
		}
	}
	return results
}

func identityScenarioSuiteDiffPackSARIFGateResult(report identityScenarioSuiteDiffPackRunReport) map[string]interface{} {
	message := "identity scenario suite diff pack gate failed"
	if len(report.GateFailures) > 0 {
		message += ": " + strings.Join(report.GateFailures, ", ")
	}
	return map[string]interface{}{
		"ruleId": "identity-scenario.suite-diff-pack.gate",
		"level":  "error",
		"message": map[string]interface{}{
			"text": message,
		},
		"locations": identityScenarioSuiteDiffPackSARIFLocations(report.PackFile),
		"partialFingerprints": map[string]interface{}{
			"primaryLocationLineHash": identityScenarioSuiteDiffPackSARIFGateFingerprint(report),
		},
		"properties": map[string]interface{}{
			"pack_name":      report.Name,
			"pack_file":      report.PackFile,
			"status":         report.Status,
			"gate_failures":  report.GateFailures,
			"selected_count": report.SelectedCount,
			"skipped_count":  report.SkippedCount,
			"warnings":       report.Warnings,
			"failed":         report.Failed,
		},
	}
}

func identityScenarioSuiteDiffPackSARIFCaseResult(report identityScenarioSuiteDiffPackRunReport, caseReport identityScenarioSuiteDiffCaseReport, ruleID, level string) map[string]interface{} {
	return map[string]interface{}{
		"ruleId": ruleID,
		"level":  level,
		"message": map[string]interface{}{
			"text": identityScenarioSuiteDiffPackCaseSARIFMessage(report, caseReport),
		},
		"locations": identityScenarioSuiteDiffPackSARIFLocations(report.PackFile),
		"partialFingerprints": map[string]interface{}{
			"primaryLocationLineHash": identityScenarioSuiteDiffPackSARIFCaseFingerprint(ruleID, caseReport),
		},
		"properties": identityScenarioSuiteDiffPackCaseSARIFProperties(caseReport),
	}
}

func identityScenarioSuiteDiffPackSARIFGateFingerprint(report identityScenarioSuiteDiffPackRunReport) string {
	parts := []string{
		"identity-scenario.suite-diff-pack.gate",
		strings.TrimSpace(report.Name),
		strings.Join(report.GateFailures, ","),
		fmt.Sprintf("selected=%d", report.SelectedCount),
		fmt.Sprintf("warnings=%d", report.Warnings),
		fmt.Sprintf("failed=%d", report.Failed),
	}
	return identityScenarioSuiteDiffPackSARIFHash(parts...)
}

func identityScenarioSuiteDiffPackSARIFCaseFingerprint(ruleID string, caseReport identityScenarioSuiteDiffCaseReport) string {
	parts := []string{
		ruleID,
		strings.TrimSpace(caseReport.Name),
		strings.TrimSpace(caseReport.Owner),
		strings.TrimSpace(caseReport.Outcome),
		strings.TrimSpace(caseReport.Severity),
		strings.Join(caseReport.Labels, ","),
		strings.Join(caseReport.MetadataErrors, ","),
		strings.TrimSpace(caseReport.Diff.LeftSuite),
		strings.TrimSpace(caseReport.Diff.RightSuite),
		fmt.Sprintf("differences=%d", caseReport.Diff.DifferenceCount),
		strings.TrimSpace(caseReport.WaivedOutcome),
	}
	if caseReport.Waiver != nil {
		parts = append(parts, strings.TrimSpace(caseReport.Waiver.Until), strings.TrimSpace(caseReport.Waiver.Reason))
	}
	for _, diff := range caseReport.Diff.Differences {
		parts = append(parts, diff.Field+"="+diff.Left+"=>"+diff.Right)
	}
	return identityScenarioSuiteDiffPackSARIFHash(parts...)
}

func identityScenarioSuiteDiffPackSARIFHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum)
}

func identityScenarioSuiteDiffPackCaseSARIFMessage(report identityScenarioSuiteDiffPackRunReport, caseReport identityScenarioSuiteDiffCaseReport) string {
	parts := []string{fmt.Sprintf("%s: %s", caseReport.Name, caseReport.Outcome)}
	if strings.TrimSpace(caseReport.Owner) != "" {
		parts = append(parts, "owner="+strings.TrimSpace(caseReport.Owner))
	}
	if strings.TrimSpace(caseReport.Message) != "" {
		parts = append(parts, caseReport.Message)
	}
	if len(caseReport.MetadataErrors) > 0 {
		parts = append(parts, "metadata_errors="+strings.Join(caseReport.MetadataErrors, ","))
	}
	if caseReport.Diff.DifferenceCount > 0 {
		parts = append(parts, fmt.Sprintf("differences=%d", caseReport.Diff.DifferenceCount))
	}
	if caseReport.Outcome == "warning" && len(report.GateFailures) > 0 && identityScenarioSuiteDiffPackWarningGateFailed(report) {
		parts = append(parts, "gate_failures="+strings.Join(report.GateFailures, ","))
	}
	return strings.Join(parts, "; ")
}

func identityScenarioSuiteDiffPackCaseSARIFProperties(caseReport identityScenarioSuiteDiffCaseReport) map[string]interface{} {
	properties := map[string]interface{}{
		"case_name":        caseReport.Name,
		"outcome":          caseReport.Outcome,
		"selected":         caseReport.Selected,
		"owner":            strings.TrimSpace(caseReport.Owner),
		"labels":           caseReport.Labels,
		"severity":         strings.TrimSpace(caseReport.Severity),
		"metadata_errors":  caseReport.MetadataErrors,
		"difference_count": caseReport.Diff.DifferenceCount,
		"left_suite":       caseReport.Diff.LeftSuite,
		"right_suite":      caseReport.Diff.RightSuite,
	}
	if caseReport.Waiver != nil {
		properties["waiver_until"] = caseReport.Waiver.Until
		properties["waiver_expires_at"] = caseReport.Waiver.ExpiresAt
		properties["waiver_reason"] = caseReport.Waiver.Reason
	}
	if caseReport.WaiverExpired {
		properties["waiver_expired"] = true
	}
	if caseReport.WaiverExpiring {
		properties["waiver_expiring"] = true
	}
	if strings.TrimSpace(caseReport.WaivedOutcome) != "" {
		properties["waived_outcome"] = strings.TrimSpace(caseReport.WaivedOutcome)
	}
	if caseReport.ExpectDifferences != nil {
		properties["expect_differences"] = *caseReport.ExpectDifferences
	}
	if strings.TrimSpace(caseReport.Message) != "" {
		properties["message"] = strings.TrimSpace(caseReport.Message)
	}
	if len(caseReport.Diff.Differences) > 0 {
		differences := make([]interface{}, 0, len(caseReport.Diff.Differences))
		for _, diff := range caseReport.Diff.Differences {
			differences = append(differences, map[string]interface{}{
				"field": diff.Field,
				"left":  diff.Left,
				"right": diff.Right,
			})
		}
		properties["differences"] = differences
	}
	return properties
}

func identityScenarioSuiteDiffPackSARIFLocations(packFile string) []interface{} {
	uri := strings.TrimSpace(packFile)
	if uri == "" {
		uri = "suite-diff-pack.yaml"
	}
	return []interface{}{
		map[string]interface{}{
			"physicalLocation": map[string]interface{}{
				"artifactLocation": map[string]interface{}{
					"uri": uri,
				},
			},
		},
	}
}

func renderIdentityScenarioSuiteDiffPackMarkdown(report identityScenarioSuiteDiffPackRunReport) string {
	var b strings.Builder
	title := strings.TrimSpace(report.Report.ArtifactName)
	if title == "" {
		title = report.Name
	}
	fmt.Fprintf(&b, "# Identity Scenario Suite Diff Pack: %s\n\n", title)
	fmt.Fprintf(&b, "- Pack file: `%s`\n", report.PackFile)
	fmt.Fprintf(&b, "- Status: `%s`\n", report.Status)
	if report.ValidationOnly {
		b.WriteString("- Validation only: `true`\n")
	}
	if strings.TrimSpace(report.Report.SuiteLabel) != "" {
		fmt.Fprintf(&b, "- Suite label: `%s`\n", strings.TrimSpace(report.Report.SuiteLabel))
	}
	if len(report.Report.Labels) > 0 {
		fmt.Fprintf(&b, "- Labels: `%s`\n", strings.Join(report.Report.Labels, "`, `"))
	}
	fmt.Fprintf(&b, "- Cases: %d\n", report.CaseCount)
	fmt.Fprintf(&b, "- Passed: %d\n", report.Passed)
	fmt.Fprintf(&b, "- Warnings: %d\n", report.Warnings)
	fmt.Fprintf(&b, "- Waived: %d\n", report.Waived)
	if report.ActiveWaivers > 0 {
		fmt.Fprintf(&b, "- Active waivers: %d\n", report.ActiveWaivers)
	}
	fmt.Fprintf(&b, "- Failed: %d\n", report.Failed)
	if report.ExpiredWaivers > 0 || report.ExpiringWaivers > 0 {
		fmt.Fprintf(&b, "- Expired waivers: %d\n", report.ExpiredWaivers)
		fmt.Fprintf(&b, "- Expiring waivers: %d\n", report.ExpiringWaivers)
	}
	if report.FailOnWarning {
		b.WriteString("- Fail on warning: `true`\n")
	}
	if report.MaxWarnings != nil {
		fmt.Fprintf(&b, "- Max warnings: %d\n", *report.MaxWarnings)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&b, "- Gate failures: `%s`\n", strings.Join(report.GateFailures, "`, `"))
	}
	b.WriteString("\n")
	if len(report.OwnerSummary) > 0 {
		b.WriteString("## Owner Summary\n\n")
		b.WriteString("| Owner | Cases | Selected | Skipped | Passed | Warnings | Waived | Failed | Metadata Errors |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, owner := range report.OwnerSummary {
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", strings.ReplaceAll(owner.Owner, "|", "\\|"), owner.Cases, owner.Selected, owner.Skipped, owner.Passed, owner.Warnings, owner.Waived, owner.Failed, owner.MetadataErrors)
		}
		b.WriteString("\n")
	}
	b.WriteString("| Case | Outcome | Differences | Labels | Waiver | Message |\n")
	b.WriteString("| --- | --- | ---: | --- | --- | --- |\n")
	for _, caseReport := range report.Cases {
		caseName := caseReport.Name
		if strings.TrimSpace(caseReport.Owner) != "" {
			caseName = caseName + " (" + strings.TrimSpace(caseReport.Owner) + ")"
		}
		message := caseReport.Message
		if len(caseReport.MetadataErrors) > 0 {
			message = strings.Join(caseReport.MetadataErrors, ", ")
		}
		waiver := ""
		if caseReport.Waiver != nil {
			waiver = caseReport.Waiver.Until
			if caseReport.WaiverExpired {
				waiver += " expired"
			}
			if caseReport.WaiverExpiring {
				waiver += " expiring"
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s |\n", caseName, caseReport.Outcome, caseReport.Diff.DifferenceCount, strings.ReplaceAll(strings.Join(caseReport.Labels, ", "), "|", "\\|"), strings.ReplaceAll(waiver, "|", "\\|"), strings.ReplaceAll(message, "|", "\\|"))
	}
	return b.String()
}

func formatIdentityScenarioSuiteDiffPackReport(report identityScenarioSuiteDiffPackRunReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeIdentityScenarioSuiteDiffPackReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(report, "", "  ")
	case "junit":
		return renderIdentityScenarioSuiteDiffPackJUnit(report)
	case "sarif":
		return renderIdentityScenarioSuiteDiffPackSARIF(report)
	case "markdown":
		return []byte(renderIdentityScenarioSuiteDiffPackMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported identity-scenario suite-diff-pack report format %q", format)
	}
}

func emitIdentityScenarioSuiteDiffPackReport(report []byte, outputPath string) error {
	path := strings.TrimSpace(outputPath)
	if path == "" || path == "-" {
		if len(report) > 0 && report[len(report)-1] != '\n' {
			report = append(append([]byte(nil), report...), '\n')
		}
		fmt.Print(string(report))
		return nil
	}
	if len(report) == 0 || report[len(report)-1] != '\n' {
		report = append(append([]byte(nil), report...), '\n')
	}
	if err := os.WriteFile(path, report, 0o644); err != nil {
		return fmt.Errorf("failed to write identity-scenario suite-diff-pack report: %w", err)
	}
	return nil
}

func printIdentityScenarioSuiteDiffPackReport(report identityScenarioSuiteDiffPackRunReport, format string, outputPath string) error {
	formatted, err := formatIdentityScenarioSuiteDiffPackReport(report, format)
	if err != nil {
		return err
	}
	if err := emitIdentityScenarioSuiteDiffPackReport(formatted, outputPath); err != nil {
		return err
	}
	if !report.Success {
		return fmt.Errorf("identity-scenario suite diff pack failed")
	}
	return nil
}

func renderIdentityScenarioSuiteText(report identityScenarioSuiteRunReport) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Identity scenario suite: %s\n", report.Name)
	fmt.Fprintf(&builder, "suite_file: %s\n", report.SuiteFile)
	if report.Description != "" {
		fmt.Fprintf(&builder, "description: %s\n", report.Description)
	}
	if report.Owner != "" {
		fmt.Fprintf(&builder, "owner: %s\n", report.Owner)
	}
	if len(report.Labels) > 0 {
		fmt.Fprintf(&builder, "labels: %s\n", strings.Join(report.Labels, ", "))
	}
	if report.TotalScenarios > 0 || report.SelectedCount > 0 || report.SkippedCount > 0 {
		fmt.Fprintf(&builder, "selection: total=%d selected=%d skipped=%d\n", report.TotalScenarios, report.SelectedCount, report.SkippedCount)
	}
	if report.RequireOwner {
		fmt.Fprintf(&builder, "require_owner: true\n")
	}
	if report.MinSelected > 0 {
		fmt.Fprintf(&builder, "min_selected: %d\n", report.MinSelected)
	}
	if report.StrictCI {
		fmt.Fprintf(&builder, "strict_ci: true\n")
	}
	if report.AdoptionCI {
		fmt.Fprintf(&builder, "adoption_ci: true\n")
	}
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "max_skipped: %d\n", *report.MaxSkipped)
	}
	if report.SkippedGateFailed {
		fmt.Fprintf(&builder, "skipped_gate_failed: true\n")
	}
	if report.SkippedBudgetFailed {
		fmt.Fprintf(&builder, "skipped_budget_failed: true\n")
	}
	if len(report.OwnerFilters) > 0 {
		fmt.Fprintf(&builder, "owner_filters: %s\n", strings.Join(report.OwnerFilters, ", "))
	}
	if len(report.IncludeLabels) > 0 {
		fmt.Fprintf(&builder, "include_labels: %s\n", strings.Join(report.IncludeLabels, ", "))
	}
	if len(report.ExcludeLabels) > 0 {
		fmt.Fprintf(&builder, "exclude_labels: %s\n", strings.Join(report.ExcludeLabels, ", "))
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	builder.WriteString("\n")
	for _, scenario := range report.Scenarios {
		status := "OK"
		if !scenario.Success {
			status = "FAIL"
		} else if scenario.SkipReason != "" {
			status = "SKIP"
		}
		metadata := ""
		if scenario.Owner != "" {
			metadata += " owner=" + scenario.Owner
		}
		if len(scenario.Labels) > 0 {
			metadata += " labels=" + strings.Join(scenario.Labels, ",")
		}
		if scenario.SkipReason != "" {
			metadata += " skip_reason=" + scenario.SkipReason
		}
		if len(scenario.MetadataErrors) > 0 {
			metadata += " metadata_errors=" + strings.Join(scenario.MetadataErrors, ",")
		}
		fmt.Fprintf(&builder, "%-5s %s (%s) passed=%d failed=%d%s\n", status, scenario.Name, scenario.ScenarioFile, scenario.Passed, scenario.Failed, metadata)
	}
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Suite summary: %d selected scenarios, %d skipped, %d passed, %d failed\n", report.ScenarioCount, report.SkippedCount, report.Passed, report.Failed)
	return builder.String()
}

func printIdentityScenarioSuiteRunReport(report identityScenarioSuiteRunReport) error {
	fmt.Print(renderIdentityScenarioSuiteText(report))
	if !report.Success {
		return fmt.Errorf("identity-scenario suite failed")
	}
	return nil
}

func printIdentityScenarioSuiteBaselineVerification(baselinePath string, mismatches []identityScenarioDiffEntry) error {
	report := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite", "Identity scenario suite baseline verification", baselinePath, mismatches, nil)
	return printIdentityScenarioBaselineVerificationReport(report, "identity-scenario suite does not match baseline")
}

func printIdentityScenarioMatrixBaselineVerification(baselinePath string, mismatches []identityScenarioDiffEntry) error {
	report := newIdentityScenarioBaselineVerificationReport("identity-scenario-matrix", "Identity scenario matrix baseline verification", baselinePath, mismatches, nil)
	return printIdentityScenarioBaselineVerificationReport(report, "identity-scenario matrix does not match baseline")
}

func ensureIdentityScenarioAPIClient() {
	if apiClient != nil {
		return
	}
	config, err := loadCLIConfig()
	if err != nil {
		return
	}
	cliConfig = config
	ctx := config.GetCurrentContext()
	client, clientErr := NewAPIClientForNamedContext(config.CurrentContext, ctx)
	if clientErr == nil {
		if err := verifyAPIClientContextIdentity(ctx, client); err != nil {
			return
		}
		apiClient = client
	}
}

func initIdentityScenarioCmd(gatewayCmd *cobra.Command) {
	var (
		identityScenarioJSON                                                       bool
		identityScenarioTimeout                                                    string
		identityScenarioReportFormat                                               string
		identityScenarioReportOutput                                               string
		identityScenarioDiffBaselinePath                                           string
		identityScenarioWriteBaseline                                              bool
		identityScenarioMatrixBaselinePath                                         string
		identityScenarioWriteMatrixBaseline                                        bool
		identityScenarioMatrixCaseSelectors                                        []string
		identityScenarioMatrixSuiteScenarioDir                                     string
		identityScenarioMatrixSuiteScenarioFormat                                  string
		identityScenarioSuiteBaselinePath                                          string
		identityScenarioWriteSuiteBaseline                                         bool
		identityScenarioSuiteDiffBaselinePath                                      string
		identityScenarioWriteSuiteDiffBaseline                                     bool
		identityScenarioSuiteDiffPackBaselinePath                                  string
		identityScenarioWriteSuiteDiffPackBaseline                                 bool
		identityScenarioSuiteDiffPackReportFormat                                  string
		identityScenarioSuiteDiffPackOutput                                        string
		identityScenarioSuiteDiffPackIncludeLabels                                 []string
		identityScenarioSuiteDiffPackExcludeLabels                                 []string
		identityScenarioSuiteDiffPackOwners                                        []string
		identityScenarioSuiteDiffPackValidateOnly                                  bool
		identityScenarioSuiteDiffPackMinSelected                                   int
		identityScenarioSuiteDiffPackRequireOwner                                  bool
		identityScenarioSuiteDiffPackFailOnWarning                                 bool
		identityScenarioSuiteDiffPackMaxWarnings                                   int
		identityScenarioSuiteDiffPackFailOnExpiredWaiver                           bool
		identityScenarioSuiteDiffPackMaxWaivers                                    int
		identityScenarioSuiteDiffPackFailOnWaiverExpiringWithin                    string
		identityScenarioInitOptions                                                identityScenarioInitOptions
		identityScenarioSuiteInitOptions                                           identityScenarioSuiteInitOptions
		identityScenarioMatrixInitOptions                                          identityScenarioMatrixInitOptions
		identityScenarioConformancePackOptions                                     identityScenarioConformancePackOptions
		identityScenarioCIWorkflowOptions, identityScenarioMatrixCIWorkflowOptions identityScenarioCIWorkflowOptions
		identityScenarioSuitePlanOptions                                           identityScenarioSuitePlanOptions
		identityScenarioMatrixPlanOptions                                          identityScenarioMatrixPlanOptions
		identityScenarioValidationFailOnWarning                                    bool
		identityScenarioValidationMaxWarnings                                      int
		identityScenarioValidationOwners                                           []string
		identityScenarioValidationIncludeLabels                                    []string
		identityScenarioValidationExcludeLabels                                    []string
		identityScenarioValidationRequireOwner                                     bool
		identityScenarioValidationMinSelected                                      int
		identityScenarioValidationFailOnSkipped                                    bool
		identityScenarioValidationMaxSkipped                                       int
		identityScenarioValidationStrictCI                                         bool
		identityScenarioValidationAdoptionCI                                       bool
		identityScenarioSelectedSuiteOutput                                        string
		identityScenarioCIPresetFormat                                             string
		identityScenarioCIPresetOutput                                             string
		identityScenarioCIFailureFormat                                            string
		identityScenarioCIFailureOutput                                            string
		identityScenarioCIFailureSARIFRunID                                        string
		identityScenarioCIFailureIgnoreMissing                                     bool
		identityScenarioCIFailureSummaryOnly                                       bool
		identityScenarioCIFailureAnnotationLimit                                   int
		identityScenarioCIFailureFingerprints                                      []string
		identityScenarioCIFailureTargets                                           []string
		identityScenarioCIFailureSeverities                                        []string
		identityScenarioCIFailureAudits                                            []string
	)
	identityScenarioCmd := &cobra.Command{
		Use:   "identity-scenario",
		Short: "Run reusable identity-provider route and policy scenarios",
	}
	matrixGovernanceOptions := func(cmd *cobra.Command) (identityScenarioSuiteValidationGovernanceOptions, error) {
		return identityScenarioSelectionGovernanceOptionsFromFlags(
			cmd,
			identityScenarioValidationOwners,
			identityScenarioValidationIncludeLabels,
			identityScenarioValidationExcludeLabels,
			identityScenarioValidationRequireOwner,
			identityScenarioValidationMinSelected,
			identityScenarioValidationFailOnSkipped,
			identityScenarioValidationMaxSkipped,
			identityScenarioValidationStrictCI,
			identityScenarioValidationAdoptionCI,
		)
	}
	addMatrixGovernanceFlags := func(command *cobra.Command, action string) {
		command.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, action+" only matrix cases owned by a matching owner; repeat as needed")
		command.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, action+" only matrix cases with at least one matching label; repeat as needed")
		command.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Skip matrix cases with a matching label; repeat as needed")
		command.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Fail selected matrix cases without owner metadata")
		command.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many matrix cases are selected after filters")
		command.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail when any matrix case is skipped by filters")
		command.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail when skipped matrix cases exceed this budget; -1 disables the budget")
		command.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for matrix selection while honoring explicitly supplied flag values")
		command.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for matrix selection while honoring explicitly supplied flag values")
	}
	initCmd := &cobra.Command{
		Use:   "init <kind>",
		Short: "Generate an identity scenario YAML template",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			template, err := renderIdentityScenarioInitTemplate(args[0], identityScenarioInitOptions)
			if err != nil {
				return err
			}
			return writeIdentityScenarioInitTemplate(identityScenarioInitOptions.Output, template, force)
		},
	}
	initCmd.Flags().StringVar(&identityScenarioInitOptions.Provider, "provider", "", "Provider name to place in the generated scenario")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.Config, "config", "./config/config.yaml", "Config path to place in the generated scenario")
	initCmd.Flags().StringVarP(&identityScenarioInitOptions.Output, "output", "o", "-", "Write the generated scenario to this path, or - for stdout")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.RoutePath, "route-path", "/example", "Route path to place in the generated scenario")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.RouteMethod, "route-method", "GET", "Route method to place in the generated scenario")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.AuthorizationPolicy, "authorization-policy", "", "Optional authorization policy to place in the generated scenario")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.ClaimMap, "claim-map", "default", "Claim map to place in OIDC and OAuth2 templates")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.BearerTokenFile, "bearer-token-file", "", "Bearer token fixture path to place in OIDC and OAuth2 templates")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.LDAPUsername, "ldap-username", "alice", "LDAP username to place in LDAP templates")
	initCmd.Flags().StringVar(&identityScenarioInitOptions.LDAPPasswordRef, "ldap-password-ref", "", "LDAP password secret ref to place in LDAP templates")
	identityScenarioCmd.AddCommand(initCmd)
	initSuiteCmd := &cobra.Command{
		Use:   "init-suite",
		Short: "Generate an identity scenario suite YAML template",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			template, err := renderIdentityScenarioSuiteInitTemplate(identityScenarioSuiteInitOptions)
			if err != nil {
				return err
			}
			return writeIdentityScenarioSuiteInitTemplate(identityScenarioSuiteInitOptions.Output, template, force)
		},
	}
	initSuiteCmd.Flags().StringVar(&identityScenarioSuiteInitOptions.Name, "name", "identity-federation-suite", "Suite name to place in the generated template")
	initSuiteCmd.Flags().StringVar(&identityScenarioSuiteInitOptions.Description, "description", "Starter identity federation regression suite.", "Suite description to place in the generated template")
	initSuiteCmd.Flags().StringVar(&identityScenarioSuiteInitOptions.Owner, "owner", "platform", "Default owner metadata for the generated suite")
	initSuiteCmd.Flags().StringSliceVar(&identityScenarioSuiteInitOptions.Labels, "label", []string{"adoption"}, "Suite label metadata; repeat as needed")
	initSuiteCmd.Flags().StringSliceVar(&identityScenarioSuiteInitOptions.Scenarios, "scenario", nil, "Scenario path to include in the generated suite; repeat as needed")
	initSuiteCmd.Flags().StringVarP(&identityScenarioSuiteInitOptions.Output, "output", "o", "-", "Write the generated suite to this path, or - for stdout")
	identityScenarioCmd.AddCommand(initSuiteCmd)
	initMatrixCmd := &cobra.Command{
		Use:   "init-matrix",
		Short: "Generate a starter identity authorization matrix YAML",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			template, err := renderIdentityScenarioMatrixInitTemplate(identityScenarioMatrixInitOptions)
			if err != nil {
				return err
			}
			return writeIdentityScenarioInitTemplate(identityScenarioMatrixInitOptions.Output, template, force)
		},
	}
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Name, "name", "orders-authz-matrix", "Matrix name to place in the generated template")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Description, "description", "Starter route authorization matrix.", "Matrix description to place in the generated template")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Provider, "provider", "main", "Provider name to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Config, "config", "./config/config.yaml", "Config path to place in the generated matrix")
	initMatrixCmd.Flags().StringVarP(&identityScenarioMatrixInitOptions.Output, "output", "o", "-", "Write the generated matrix to this path, or - for stdout")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.RoutePath, "route-path", "/orders", "Route path to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.RouteMethod, "route-method", "GET", "Route method to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.AuthorizationPolicy, "authorization-policy", "orders_read", "Authorization policy to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.ClaimMap, "claim-map", "default", "Claim map to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Owner, "owner", "platform", "Owner metadata to place in matrix defaults")
	initMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixInitOptions.Labels, "label", []string{"authz", "matrix"}, "Label metadata to place in matrix defaults; repeat as needed")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.Tenant, "tenant", "acme", "Tenant claim value to place in matrix defaults")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.AllowedCaseName, "allowed-case-name", "reader-allowed", "Allowed case name to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.DeniedCaseName, "denied-case-name", "writer-denied", "Denied case name to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.AllowedSubject, "allowed-subject", "alice", "Allowed subject to place in the generated matrix")
	initMatrixCmd.Flags().StringVar(&identityScenarioMatrixInitOptions.DeniedSubject, "denied-subject", "bob", "Denied subject to place in the generated matrix")
	initMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixInitOptions.AllowedScopes, "allowed-scope", []string{"orders:read"}, "Scope claim for the allowed case; repeat or comma-separate as needed")
	initMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixInitOptions.DeniedScopes, "denied-scope", []string{"orders:write"}, "Scope claim for the denied case; repeat or comma-separate as needed")
	identityScenarioCmd.AddCommand(initMatrixCmd)
	initConformancePackCmd := &cobra.Command{
		Use:   "init-conformance-pack <all|keycloak|generic-oidc|oauth2|ldap|api_key|mtls>",
		Short: "Generate provider conformance scenario and suite files",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := renderIdentityScenarioConformancePack(args[0], identityScenarioConformancePackOptions)
			if err != nil {
				return err
			}
			return writeIdentityScenarioConformancePack(files, force)
		},
	}
	initConformancePackCmd.Flags().StringVarP(&identityScenarioConformancePackOptions.Output, "output", "o", "./scenarios/identity-conformance", "Directory to write the conformance pack files")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.Provider, "provider", "", "Provider name override for single-provider packs")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.Config, "config", "../../config/config.yaml", "Config path to place in generated scenarios, relative to generated scenario files")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.Owner, "owner", "platform", "Owner metadata for generated suite entries")
	initConformancePackCmd.Flags().StringSliceVar(&identityScenarioConformancePackOptions.Labels, "label", []string{"conformance"}, "Suite label metadata; repeat as needed")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.RoutePath, "route-path", "/example", "Route path to place in generated scenarios")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.RouteMethod, "route-method", "GET", "Route method to place in generated scenarios")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.AuthorizationPolicy, "authorization-policy", "", "Optional authorization policy to place in generated scenarios")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.ClaimMap, "claim-map", "default", "Claim map to place in OIDC and OAuth2 generated scenarios")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.LDAPUsername, "ldap-username", "alice", "LDAP username to place in LDAP generated scenarios")
	initConformancePackCmd.Flags().StringVar(&identityScenarioConformancePackOptions.LDAPPasswordRef, "ldap-password-ref", "", "LDAP password secret ref to place in LDAP generated scenarios; defaults to env:IKET_LDAP_TEST_PASSWORD")
	identityScenarioCmd.AddCommand(initConformancePackCmd)
	writeCIWorkflowCmd := &cobra.Command{
		Use:   "write-ci-workflow",
		Short: "Generate a GitHub Actions workflow for an identity scenario suite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return writeIdentityScenarioCIWorkflowTemplate(identityScenarioCIWorkflowOptions.Output, identityScenarioCIWorkflowOptions, force)
		},
	}
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.SuitePath, "suite", "./scenarios/identity-suite.yaml", "Suite file path the generated workflow should run")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.Preset, "preset", "adoption", "CI preset for the generated workflow: adoption or strict")
	writeCIWorkflowCmd.Flags().StringVarP(&identityScenarioCIWorkflowOptions.Output, "output", "o", "-", "Write the generated workflow to this path, or - for stdout")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.WorkflowName, "workflow-name", "Iket Identity Scenario Suite", "GitHub Actions workflow display name")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.RunName, "run-name", "", "Optional GitHub Actions run-name template for individual workflow runs")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.JobName, "job-name", "", "GitHub Actions job display name; defaults to the selected preset")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.ArtifactName, "artifact-name", "iket-identity-scenario-suite", "GitHub Actions uploaded report artifact name")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.SelectedSuiteOutput, "selected-suite-output", "iket-identity-suite.selected.yaml", "Selected-suite artifact path used inside the generated workflow")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.ArtifactPrefix, "artifact-prefix", "iket-identity-suite", "Artifact filename prefix used inside the generated workflow")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.Runner, "runner", "ubuntu-latest", "GitHub Actions runner label for the generated workflow job")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.Environment, "environment", "", "Optional GitHub Actions environment for protected identity checks")
	writeCIWorkflowCmd.Flags().IntVar(&identityScenarioCIWorkflowOptions.TimeoutMinutes, "timeout-minutes", 0, "Optional GitHub Actions job timeout in minutes")
	writeCIWorkflowCmd.Flags().IntVar(&identityScenarioCIWorkflowOptions.ArtifactRetentionDays, "artifact-retention-days", 0, "Optional uploaded report artifact retention in days")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.ArtifactIfNoFilesFound, "artifact-if-no-files-found", "", "Optional upload-artifact missing-file behavior: warn, error, or ignore")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.Env, "env", nil, "Job-level environment variable in KEY=value form; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.SecretEnv, "secret-env", nil, "Job-level environment variable backed by a GitHub secret in KEY=SECRET_NAME form; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.Permissions, "permission", nil, "GitHub Actions permission in scope=read|write|none form; repeat as needed")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.BaselinePath, "baseline", "", "Suite baseline file to verify during generated live suite steps; implies --with-live-suite")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.InstallCommand, "install-command", "", "Command block to install iket before the generated workflow verifies it is available")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.WithLiveSuite, "with-live-suite", false, "Include provider-backed identity-scenario suite run steps in the generated workflow")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.LiveSuiteIf, "live-suite-if", "", "GitHub Actions expression that gates live suite run steps; implies --with-live-suite")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.FailureSummaryOnly, "failure-summary-only", false, "Generate compact CI failure explanations that omit detailed findings and command lists")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.FailureAnnotations, "failure-annotations", false, "Emit GitHub Actions error and warning annotations from CI failure artifacts")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.FailureSARIF, "failure-sarif", false, "Emit a SARIF CI failure explanation artifact with stable finding fingerprints")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.FailureSARIFUpload, "failure-sarif-upload", false, "Upload the generated failure SARIF artifact to GitHub code scanning; implies --failure-sarif and security-events=write")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.FailureSARIFCategory, "failure-sarif-category", "", "GitHub code scanning category used when failure SARIF upload is enabled; defaults to the artifact prefix and implies --failure-sarif-upload")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.FailureSARIFUploadIf, "failure-sarif-upload-if", "", "Raw GitHub Actions expression that gates failure SARIF upload; implies --failure-sarif-upload")
	writeCIWorkflowCmd.Flags().IntVar(&identityScenarioCIWorkflowOptions.FailureAnnotationLimit, "failure-annotation-limit", 0, "Maximum detailed failure annotations to emit; 0 disables the limit and implies --failure-annotations when greater than zero")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.DisableWorkflowDispatch, "no-workflow-dispatch", false, "Do not include a manual GitHub Actions workflow_dispatch trigger")
	writeCIWorkflowCmd.Flags().BoolVar(&identityScenarioCIWorkflowOptions.EnableConcurrency, "concurrency", false, "Add a GitHub Actions concurrency group that cancels stale runs on the same ref")
	writeCIWorkflowCmd.Flags().StringVar(&identityScenarioCIWorkflowOptions.ConcurrencyGroup, "concurrency-group", "", "Custom GitHub Actions concurrency group; implies --concurrency")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.Branches, "branch", []string{"main"}, "Push branch pattern that should trigger the generated workflow; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.TriggerPaths, "trigger-path", nil, "Path pattern that should trigger the generated workflow on pull requests and pushes; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.Schedules, "schedule", nil, "Cron schedule that should trigger the generated workflow; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.Owners, "owner", nil, "Embed an owner filter in the generated workflow; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.IncludeLabels, "include-label", nil, "Embed an include-label filter in the generated workflow; repeat as needed")
	writeCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioCIWorkflowOptions.ExcludeLabels, "exclude-label", nil, "Embed an exclude-label filter in the generated workflow; repeat as needed")
	identityScenarioCmd.AddCommand(writeCIWorkflowCmd)
	writeMatrixCIWorkflowCmd := &cobra.Command{
		Use:   "write-matrix-ci-workflow",
		Short: "Generate a GitHub Actions workflow for an identity authorization matrix",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return writeIdentityScenarioMatrixCIWorkflowTemplate(identityScenarioMatrixCIWorkflowOptions.Output, identityScenarioMatrixCIWorkflowOptions, force)
		},
	}
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.MatrixPath, "matrix", "./scenarios/identity-matrix.yaml", "Matrix file path the generated workflow should run")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.Preset, "preset", "adoption", "CI preset for the generated workflow: adoption or strict")
	writeMatrixCIWorkflowCmd.Flags().StringVarP(&identityScenarioMatrixCIWorkflowOptions.Output, "output", "o", "-", "Write the generated workflow to this path, or - for stdout")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.WorkflowName, "workflow-name", "Iket Identity Scenario Matrix", "GitHub Actions workflow display name")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.RunName, "run-name", "", "Optional GitHub Actions run-name template for individual workflow runs")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.JobName, "job-name", "", "GitHub Actions job display name; defaults to the selected preset")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.ArtifactName, "artifact-name", "iket-identity-scenario-matrix", "GitHub Actions uploaded report artifact name")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.SelectedSuiteOutput, "selected-suite-output", "iket-identity-matrix.selected-suite.yaml", "Selected-suite artifact path produced from the matrix inside the generated workflow")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.ScenarioDir, "scenario-dir", "iket-identity-matrix-cases", "Scenario directory produced by write-matrix-suite inside the generated workflow")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.ArtifactPrefix, "artifact-prefix", "iket-identity-matrix", "Artifact filename prefix used inside the generated workflow")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.Runner, "runner", "ubuntu-latest", "GitHub Actions runner label for the generated workflow job")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.Environment, "environment", "", "Optional GitHub Actions environment for protected identity checks")
	writeMatrixCIWorkflowCmd.Flags().IntVar(&identityScenarioMatrixCIWorkflowOptions.TimeoutMinutes, "timeout-minutes", 0, "Optional GitHub Actions job timeout in minutes")
	writeMatrixCIWorkflowCmd.Flags().IntVar(&identityScenarioMatrixCIWorkflowOptions.ArtifactRetentionDays, "artifact-retention-days", 0, "Optional uploaded report artifact retention in days")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.ArtifactIfNoFilesFound, "artifact-if-no-files-found", "", "Optional upload-artifact missing-file behavior: warn, error, or ignore")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.Env, "env", nil, "Job-level environment variable in KEY=value form; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.SecretEnv, "secret-env", nil, "Job-level environment variable backed by a GitHub secret in KEY=SECRET_NAME form; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.Permissions, "permission", nil, "GitHub Actions permission in scope=read|write|none form; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.BaselinePath, "baseline", "", "Matrix baseline file to verify during generated live matrix steps; implies --with-live-matrix")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.SelectedSuiteBaselinePath, "selected-suite-baseline", "", "Suite baseline file to verify during generated live selected-suite steps; implies --with-live-selected-suite")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.InstallCommand, "install-command", "", "Command block to install iket before the generated workflow verifies it is available")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.WithLiveMatrix, "with-live-matrix", false, "Include provider-backed identity-scenario matrix run steps in the generated workflow")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.LiveMatrixIf, "live-matrix-if", "", "GitHub Actions expression that gates live matrix run steps; implies --with-live-matrix")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.WithLiveSelectedSuite, "with-live-selected-suite", false, "Also run the generated selected suite through provider-backed identity-scenario suite steps")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.FailureSummaryOnly, "failure-summary-only", false, "Generate compact CI failure explanations that omit detailed findings and command lists")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.FailureAnnotations, "failure-annotations", false, "Emit GitHub Actions error and warning annotations from CI failure artifacts")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.FailureSARIF, "failure-sarif", false, "Emit a SARIF CI failure explanation artifact with stable finding fingerprints")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.FailureSARIFUpload, "failure-sarif-upload", false, "Upload the generated failure SARIF artifact to GitHub code scanning; implies --failure-sarif and security-events=write")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.FailureSARIFCategory, "failure-sarif-category", "", "GitHub code scanning category used when failure SARIF upload is enabled; defaults to the artifact prefix and implies --failure-sarif-upload")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.FailureSARIFUploadIf, "failure-sarif-upload-if", "", "Raw GitHub Actions expression that gates failure SARIF upload; implies --failure-sarif-upload")
	writeMatrixCIWorkflowCmd.Flags().IntVar(&identityScenarioMatrixCIWorkflowOptions.FailureAnnotationLimit, "failure-annotation-limit", 0, "Maximum detailed failure annotations to emit; 0 disables the limit and implies --failure-annotations when greater than zero")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.DisableWorkflowDispatch, "no-workflow-dispatch", false, "Do not include a manual GitHub Actions workflow_dispatch trigger")
	writeMatrixCIWorkflowCmd.Flags().BoolVar(&identityScenarioMatrixCIWorkflowOptions.EnableConcurrency, "concurrency", false, "Add a GitHub Actions concurrency group that cancels stale runs on the same ref")
	writeMatrixCIWorkflowCmd.Flags().StringVar(&identityScenarioMatrixCIWorkflowOptions.ConcurrencyGroup, "concurrency-group", "", "Custom GitHub Actions concurrency group; implies --concurrency")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.Branches, "branch", []string{"main"}, "Push branch pattern that should trigger the generated workflow; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.TriggerPaths, "trigger-path", nil, "Path pattern that should trigger the generated workflow on pull requests and pushes; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.Schedules, "schedule", nil, "Cron schedule that should trigger the generated workflow; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.CaseSelectors, "case", nil, "Embed a matrix case selector in the generated workflow; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.Owners, "owner", nil, "Embed an owner filter in the generated workflow; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.IncludeLabels, "include-label", nil, "Embed an include-label filter in the generated workflow; repeat as needed")
	writeMatrixCIWorkflowCmd.Flags().StringSliceVar(&identityScenarioMatrixCIWorkflowOptions.ExcludeLabels, "exclude-label", nil, "Embed an exclude-label filter in the generated workflow; repeat as needed")
	identityScenarioCmd.AddCommand(writeMatrixCIWorkflowCmd)
	explainCIPresetCmd := &cobra.Command{
		Use:   "explain-ci-preset <strict|adoption>",
		Short: "Explain identity scenario suite CI preset defaults",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			explain, err := identityScenarioSuiteExplainCIPreset(args[0])
			if err != nil {
				return err
			}
			data, err := formatIdentityScenarioSuiteCIPresetExplain(explain, identityScenarioCIPresetFormat)
			if err != nil {
				return err
			}
			return writeIdentityScenarioFormattedReport(data, identityScenarioCIPresetOutput, "identity-scenario CI preset")
		},
	}
	explainCIPresetCmd.Flags().StringVar(&identityScenarioCIPresetFormat, "format", "markdown", "Report format: markdown or json")
	explainCIPresetCmd.Flags().StringVar(&identityScenarioCIPresetOutput, "output", "", "Write the preset explanation to this path instead of stdout; use - for stdout")
	identityScenarioCmd.AddCommand(explainCIPresetCmd)
	explainCIFailureCmd := &cobra.Command{
		Use:   "explain-ci-failure <artifact...>",
		Short: "Summarize generated identity scenario CI failures",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if identityScenarioCIFailureAnnotationLimit < 0 {
				return fmt.Errorf("--annotation-limit must be zero or greater")
			}
			report, err := explainIdentityScenarioCIFailures(args, identityScenarioCIFailureOptions{
				IgnoreMissing: identityScenarioCIFailureIgnoreMissing,
				Fingerprints:  identityScenarioCIFailureFingerprints,
				Targets:       identityScenarioCIFailureTargets,
				Severities:    identityScenarioCIFailureSeverities,
				Audits:        identityScenarioCIFailureAudits,
				SARIFRunID:    identityScenarioCIFailureSARIFRunID,
			})
			if err != nil {
				return err
			}
			report.SummaryOnly = identityScenarioCIFailureSummaryOnly
			report.AnnotationLimit = identityScenarioCIFailureAnnotationLimit
			data, err := formatIdentityScenarioCIFailureReport(report, identityScenarioCIFailureFormat)
			if err != nil {
				return err
			}
			return writeIdentityScenarioFormattedReport(data, identityScenarioCIFailureOutput, "identity-scenario CI failure explanation")
		},
	}
	explainCIFailureCmd.Flags().StringVar(&identityScenarioCIFailureFormat, "format", "text", "Report format: text, json, markdown, sarif, or github-annotations")
	explainCIFailureCmd.Flags().StringVar(&identityScenarioCIFailureOutput, "output", "", "Write the CI failure explanation to this path instead of stdout; use - for stdout")
	explainCIFailureCmd.Flags().StringVar(&identityScenarioCIFailureSARIFRunID, "sarif-run-id", "", "Optional SARIF automationDetails.id for code-scanning dedupe and portable run identity")
	explainCIFailureCmd.Flags().BoolVar(&identityScenarioCIFailureIgnoreMissing, "ignore-missing", false, "Skip missing artifacts instead of failing, useful for conditionally gated CI steps")
	explainCIFailureCmd.Flags().StringSliceVar(&identityScenarioCIFailureFingerprints, "fingerprint", nil, "Only include findings with this stable fingerprint; repeat or comma-separate as needed")
	explainCIFailureCmd.Flags().StringSliceVar(&identityScenarioCIFailureTargets, "target", nil, "Only include findings for this target, optionally kind-prefixed like scenario:path or suite:path; repeat or comma-separate as needed")
	explainCIFailureCmd.Flags().StringSliceVar(&identityScenarioCIFailureSeverities, "severity", nil, "Only include findings with this severity: failure, warning, or notice; repeat or comma-separate as needed")
	explainCIFailureCmd.Flags().StringSliceVar(&identityScenarioCIFailureAudits, "audit", nil, "Only include findings whose route access audit summary contains this text; repeat or comma-separate as needed")
	explainCIFailureCmd.Flags().BoolVar(&identityScenarioCIFailureSummaryOnly, "summary-only", false, "Only render compact rollup summaries and omit detailed findings and command lists")
	explainCIFailureCmd.Flags().IntVar(&identityScenarioCIFailureAnnotationLimit, "annotation-limit", 0, "Maximum detailed GitHub error, warning, or notice annotations to emit; 0 disables the limit")
	identityScenarioCmd.AddCommand(explainCIFailureCmd)
	validateCmd := &cobra.Command{
		Use:   "validate <scenario-file>",
		Short: "Validate an identity scenario without executing live provider calls",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			warningPolicy, err := identityScenarioValidationWarningPolicyFromFlags(identityScenarioValidationFailOnWarning, identityScenarioValidationMaxWarnings)
			if err != nil {
				return err
			}
			report := validateIdentityScenarioFile(args[0])
			applyIdentityScenarioValidationWarningPolicy(&report, warningPolicy)
			if identityScenarioJSON {
				if err := printJSON(report); err != nil {
					return err
				}
				if !report.Valid {
					return fmt.Errorf("identity-scenario validation failed")
				}
				return nil
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioValidationReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioValidationReport(report)
		},
	}
	validateCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the validation report as JSON")
	validateCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	validateCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted validation report to this path instead of stdout; use - for stdout")
	validateCmd.Flags().BoolVar(&identityScenarioValidationFailOnWarning, "fail-on-warning", false, "Fail validation when warnings are present")
	validateCmd.Flags().IntVar(&identityScenarioValidationMaxWarnings, "max-warnings", -1, "Fail validation when warnings exceed this budget; -1 disables the budget")
	identityScenarioCmd.AddCommand(validateCmd)
	validateMatrixCmd := &cobra.Command{
		Use:   "validate-matrix <matrix-file>",
		Short: "Validate an identity authorization matrix without executing live provider calls",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			warningPolicy, err := identityScenarioValidationWarningPolicyFromFlags(identityScenarioValidationFailOnWarning, identityScenarioValidationMaxWarnings)
			if err != nil {
				return err
			}
			report := validateIdentityScenarioMatrixFileWithOptions(args[0], identityScenarioMatrixSelectionOptions{
				CaseSelectors: identityScenarioMatrixCaseSelectors,
				Governance:    governance,
			})
			applyIdentityScenarioSuiteValidationWarningPolicy(&report, warningPolicy)
			if identityScenarioJSON {
				if err := printJSON(report); err != nil {
					return err
				}
				if !report.Valid {
					return fmt.Errorf("identity-scenario matrix validation failed")
				}
				return nil
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioMatrixValidationReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioMatrixValidationReport(report)
		},
	}
	validateMatrixCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix validation report as JSON")
	validateMatrixCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	validateMatrixCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted matrix validation report to this path instead of stdout; use - for stdout")
	validateMatrixCmd.Flags().BoolVar(&identityScenarioValidationFailOnWarning, "fail-on-warning", false, "Fail matrix validation when warnings are present")
	validateMatrixCmd.Flags().IntVar(&identityScenarioValidationMaxWarnings, "max-warnings", -1, "Fail matrix validation when warnings exceed this budget; -1 disables the budget")
	validateMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "Validate only matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(validateMatrixCmd, "Validate")
	identityScenarioCmd.AddCommand(validateMatrixCmd)
	listMatrixCmd := &cobra.Command{
		Use:   "list-matrix <matrix-file>",
		Short: "List identity authorization matrix cases without running them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			report, err := listIdentityScenarioMatrixSelectionWithOptions(args[0], identityScenarioMatrixSelectionOptions{
				CaseSelectors: identityScenarioMatrixCaseSelectors,
				Governance:    governance,
			})
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioMatrixSelectionReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioMatrixSelectionReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	listMatrixCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix case catalog as JSON")
	listMatrixCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "text", "Report format: text, json, or markdown")
	listMatrixCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the matrix case catalog to this path instead of stdout; use - for stdout")
	listMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "List selected matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(listMatrixCmd, "List")
	identityScenarioCmd.AddCommand(listMatrixCmd)
	planMatrixCmd := &cobra.Command{
		Use:   "plan-matrix <matrix-file>",
		Short: "Plan an identity authorization matrix run without validating cases or calling providers",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			report, err := planIdentityScenarioMatrix(args[0], identityScenarioMatrixSelectionOptions{
				CaseSelectors: identityScenarioMatrixCaseSelectors,
				Governance:    governance,
			}, identityScenarioMatrixPlanOptions)
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioMatrixPlanReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioMatrixPlanReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	planMatrixCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix plan as JSON")
	planMatrixCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "markdown", "Report format: text, json, or markdown")
	planMatrixCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the matrix plan to this path instead of stdout; use - for stdout")
	planMatrixCmd.Flags().StringVar(&identityScenarioMatrixPlanOptions.SelectedSuiteOutput, "selected-suite-output", "", "Generated suite path to use in recommended next commands; defaults to <matrix>-suite.yaml")
	planMatrixCmd.Flags().StringVar(&identityScenarioMatrixPlanOptions.BaselinePath, "baseline", "", "Matrix baseline path to use in generated matrix run commands; implies --with-live-matrix")
	planMatrixCmd.Flags().StringVar(&identityScenarioMatrixPlanOptions.SelectedSuiteBaselinePath, "selected-suite-baseline", "", "Suite baseline path to use in generated selected-suite run commands; implies --with-live-selected-suite")
	planMatrixCmd.Flags().StringVar(&identityScenarioMatrixPlanOptions.ScenarioDir, "scenario-dir", "", "Generated scenario directory to use in recommended next commands; defaults to <suite>-cases")
	planMatrixCmd.Flags().StringVar(&identityScenarioMatrixPlanOptions.ArtifactPrefix, "artifact-prefix", "iket-identity-matrix", "Artifact filename prefix to use in recommended next commands")
	planMatrixCmd.Flags().BoolVar(&identityScenarioMatrixPlanOptions.WithLiveMatrix, "with-live-matrix", false, "Include provider-backed matrix run commands in the plan")
	planMatrixCmd.Flags().BoolVar(&identityScenarioMatrixPlanOptions.WithLiveSelectedSuite, "with-live-selected-suite", false, "Include provider-backed generated selected-suite run commands in the plan")
	planMatrixCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "Plan only matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(planMatrixCmd, "Plan")
	identityScenarioCmd.AddCommand(planMatrixCmd)
	explainMatrixGateFailuresCmd := &cobra.Command{
		Use:   "explain-matrix-gate-failures <matrix-file>",
		Short: "Explain identity matrix selection gate failures and remediation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			report, err := explainIdentityScenarioMatrixGateFailures(args[0], identityScenarioMatrixSelectionOptions{
				CaseSelectors: identityScenarioMatrixCaseSelectors,
				Governance:    governance,
			})
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioMatrixGateFailureExplainReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioMatrixGateFailureExplainReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	explainMatrixGateFailuresCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix gate failure explanation as JSON")
	explainMatrixGateFailuresCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "markdown", "Report format: text, json, or markdown")
	explainMatrixGateFailuresCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the matrix gate failure explanation to this path instead of stdout; use - for stdout")
	explainMatrixGateFailuresCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "Explain gates for matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(explainMatrixGateFailuresCmd, "Explain")
	identityScenarioCmd.AddCommand(explainMatrixGateFailuresCmd)
	explainMatrixCaseCmd := &cobra.Command{
		Use:   "explain-matrix-case <matrix-file> <case>",
		Short: "Explain one expanded identity authorization matrix case",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := explainIdentityScenarioMatrixCase(args[0], args[1])
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioMatrixCaseExplainReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioMatrixCaseExplainReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	explainMatrixCaseCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix case explanation as JSON")
	explainMatrixCaseCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "text", "Report format: text, json, or markdown")
	explainMatrixCaseCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the matrix case explanation to this path instead of stdout; use - for stdout")
	identityScenarioCmd.AddCommand(explainMatrixCaseCmd)
	writeMatrixCaseCmd := &cobra.Command{
		Use:   "write-matrix-case <matrix-file> <case>",
		Short: "Write one expanded identity authorization matrix case as a scenario file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := explainIdentityScenarioMatrixCase(args[0], args[1])
			if err != nil {
				return err
			}
			return writeIdentityScenarioMatrixCaseScenario(identityScenarioReportOutput, args[0], report.Scenario, identityScenarioReportFormat, force)
		},
	}
	writeMatrixCaseCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "yaml", "Scenario format: yaml or json")
	writeMatrixCaseCmd.Flags().StringVarP(&identityScenarioReportOutput, "output", "o", "-", "Write the generated scenario to this path, or - for stdout")
	identityScenarioCmd.AddCommand(writeMatrixCaseCmd)
	writeMatrixSuiteCmd := &cobra.Command{
		Use:   "write-matrix-suite <matrix-file>",
		Short: "Write selected identity authorization matrix cases as a runnable scenario suite",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			spec, err := loadIdentityScenarioMatrixSpec(args[0])
			if err != nil {
				return err
			}
			return writeIdentityScenarioMatrixSuite(args[0], spec, identityScenarioMatrixSuiteWriteOptions{
				Output:         identityScenarioReportOutput,
				ScenarioDir:    identityScenarioMatrixSuiteScenarioDir,
				Format:         identityScenarioReportFormat,
				ScenarioFormat: identityScenarioMatrixSuiteScenarioFormat,
				CaseSelectors:  identityScenarioMatrixCaseSelectors,
				Governance:     governance,
			}, force)
		},
	}
	writeMatrixSuiteCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "yaml", "Suite manifest format: yaml or json")
	writeMatrixSuiteCmd.Flags().StringVarP(&identityScenarioReportOutput, "output", "o", "", "Write the generated suite to this path; defaults to <matrix>-suite.yaml")
	writeMatrixSuiteCmd.Flags().StringVar(&identityScenarioMatrixSuiteScenarioDir, "scenario-dir", "", "Directory for generated scenario files; defaults to <suite>-cases")
	writeMatrixSuiteCmd.Flags().StringVar(&identityScenarioMatrixSuiteScenarioFormat, "scenario-format", "yaml", "Generated scenario file format: yaml or json")
	writeMatrixSuiteCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "Write only matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(writeMatrixSuiteCmd, "Write")
	identityScenarioCmd.AddCommand(writeMatrixSuiteCmd)
	validateSuiteCmd := &cobra.Command{
		Use:   "validate-suite <suite-file>",
		Short: "Validate an identity scenario suite without executing live provider calls",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, true, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, &identityScenarioValidationMaxWarnings)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			warningPolicy, err := identityScenarioValidationWarningPolicyFromFlags(identityScenarioValidationFailOnWarning, identityScenarioValidationMaxWarnings)
			if err != nil {
				return err
			}
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report := validateIdentityScenarioSuiteFileWithOptions(args[0], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			applyIdentityScenarioSuiteValidationWarningPolicy(&report, warningPolicy)
			if identityScenarioJSON {
				if err := printJSON(report); err != nil {
					return err
				}
				if !report.Valid {
					return fmt.Errorf("identity-scenario suite validation failed")
				}
				return nil
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioSuiteValidationReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteValidationReport(report)
		},
	}
	validateSuiteCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite validation report as JSON")
	validateSuiteCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	validateSuiteCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted suite validation report to this path instead of stdout; use - for stdout")
	validateSuiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnWarning, "fail-on-warning", false, "Fail validation when warnings are present")
	validateSuiteCmd.Flags().IntVar(&identityScenarioValidationMaxWarnings, "max-warnings", -1, "Fail suite validation when warnings exceed this budget; -1 disables the budget")
	validateSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Validate only suite scenarios owned by a matching owner; repeat as needed")
	validateSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Validate only suite scenarios with at least one matching label; repeat as needed")
	validateSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Skip suite scenarios with a matching label; repeat as needed")
	validateSuiteCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Fail selected suite scenarios without owner metadata")
	validateSuiteCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many suite scenarios are selected after filters")
	validateSuiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail suite validation when any scenario is skipped by filters")
	validateSuiteCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail suite validation when skipped scenarios exceed this budget; -1 disables the budget")
	validateSuiteCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite validation while honoring explicitly supplied flag values")
	validateSuiteCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite validation while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(validateSuiteCmd)
	planSuiteCmd := &cobra.Command{
		Use:   "plan-suite <suite-file>",
		Short: "Plan an identity scenario suite run without validating scenario files",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := planIdentityScenarioSuite(args[0], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			}, identityScenarioSuitePlanOptions)
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioSuitePlanReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioSuitePlanReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	planSuiteCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite plan as JSON")
	planSuiteCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "markdown", "Report format: text, json, or markdown")
	planSuiteCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the suite plan to this path instead of stdout; use - for stdout")
	planSuiteCmd.Flags().StringVar(&identityScenarioSuitePlanOptions.SelectedSuiteOutput, "selected-suite-output", "iket-identity-suite.selected.yaml", "Selected-suite path to use in recommended next commands")
	planSuiteCmd.Flags().StringVar(&identityScenarioSuitePlanOptions.BaselinePath, "baseline", "", "Suite baseline path to use in generated live suite commands; implies --with-live-suite")
	planSuiteCmd.Flags().StringVar(&identityScenarioSuitePlanOptions.ArtifactPrefix, "artifact-prefix", "iket-identity-suite", "Artifact filename prefix to use in recommended next commands")
	planSuiteCmd.Flags().BoolVar(&identityScenarioSuitePlanOptions.WithLiveSuite, "with-live-suite", false, "Include provider-backed live suite run commands in the plan")
	planSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Plan with this owner filter applied; repeat as needed")
	planSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Plan with this include-label filter applied; repeat as needed")
	planSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Plan with this exclude-label filter applied; repeat as needed")
	planSuiteCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Plan and report selected suite scenarios without owner metadata")
	planSuiteCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Plan gates when fewer than this many suite scenarios are selected after filters")
	planSuiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Plan gates when any scenario is skipped by filters")
	planSuiteCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Plan gates when skipped scenarios exceed this budget; -1 disables the budget")
	planSuiteCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite planning while honoring explicitly supplied flag values")
	planSuiteCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite planning while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(planSuiteCmd)
	listSuiteCmd := &cobra.Command{
		Use:   "list-suite <suite-file>",
		Short: "List selected and skipped identity suite scenarios without validating scenario files",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := listIdentityScenarioSuiteSelection(args[0], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioSuiteSelectionReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteSelectionReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	listSuiteCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite selection report as JSON")
	listSuiteCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "text", "Report format: text, json, or markdown")
	listSuiteCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the suite selection report to this path instead of stdout; use - for stdout")
	listSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "List only suite scenarios owned by a matching owner; repeat as needed")
	listSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "List only suite scenarios with at least one matching label as selected; repeat as needed")
	listSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Mark suite scenarios with a matching label as skipped; repeat as needed")
	listSuiteCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Fail selected suite scenarios without owner metadata")
	listSuiteCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many suite scenarios are selected after filters")
	listSuiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail when any scenario is skipped by filters")
	listSuiteCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail when skipped scenarios exceed this budget; -1 disables the budget")
	listSuiteCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite selection while honoring explicitly supplied flag values")
	listSuiteCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite selection while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(listSuiteCmd)
	explainSelectionCmd := &cobra.Command{
		Use:   "explain-selection <suite-file> <scenario>",
		Short: "Explain why one identity suite scenario is selected or skipped",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := explainIdentityScenarioSuiteSelection(args[0], args[1], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioSuiteSelectionExplainReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteSelectionExplainReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	explainSelectionCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite selection explanation as JSON")
	explainSelectionCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "text", "Report format: text, json, or markdown")
	explainSelectionCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the suite selection explanation to this path instead of stdout; use - for stdout")
	explainSelectionCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Explain selection with this owner filter applied; repeat as needed")
	explainSelectionCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Explain selection with this include-label filter applied; repeat as needed")
	explainSelectionCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Explain selection with this exclude-label filter applied; repeat as needed")
	explainSelectionCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Explain and fail selected suite scenarios without owner metadata")
	explainSelectionCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many suite scenarios are selected after filters")
	explainSelectionCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail when any scenario is skipped by filters")
	explainSelectionCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail when skipped scenarios exceed this budget; -1 disables the budget")
	explainSelectionCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite selection while honoring explicitly supplied flag values")
	explainSelectionCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite selection while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(explainSelectionCmd)
	explainGateFailuresCmd := &cobra.Command{
		Use:   "explain-gate-failures <suite-file>",
		Short: "Explain identity suite selection gate failures and remediation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := explainIdentityScenarioSuiteGateFailures(args[0], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printIdentityScenarioSuiteGateFailureExplainReportFormatted(report, "json", identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteGateFailureExplainReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
		},
	}
	explainGateFailuresCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite gate failure explanation as JSON")
	explainGateFailuresCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "markdown", "Report format: text, json, or markdown")
	explainGateFailuresCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the suite gate failure explanation to this path instead of stdout; use - for stdout")
	explainGateFailuresCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Explain gates with this owner filter applied; repeat as needed")
	explainGateFailuresCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Explain gates with this include-label filter applied; repeat as needed")
	explainGateFailuresCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Explain gates with this exclude-label filter applied; repeat as needed")
	explainGateFailuresCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Explain and report selected suite scenarios without owner metadata")
	explainGateFailuresCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Explain gates when fewer than this many suite scenarios are selected after filters")
	explainGateFailuresCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Explain gates when any scenario is skipped by filters")
	explainGateFailuresCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Explain gates when skipped scenarios exceed this budget; -1 disables the budget")
	explainGateFailuresCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite selection while honoring explicitly supplied flag values")
	explainGateFailuresCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite selection while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(explainGateFailuresCmd)
	writeSelectedSuiteCmd := &cobra.Command{
		Use:   "write-selected-suite <suite-file>",
		Short: "Write a standalone identity suite containing only selected scenarios",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := listIdentityScenarioSuiteSelection(args[0], identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			if err != nil {
				return err
			}
			manifest, err := identityScenarioSuiteSelectedManifestFromSelection(report, identityScenarioSelectedSuiteOutput)
			if err != nil {
				return err
			}
			return writeIdentityScenarioSuiteSelectedManifest(identityScenarioSelectedSuiteOutput, args[0], manifest, force)
		},
	}
	writeSelectedSuiteCmd.Flags().StringVarP(&identityScenarioSelectedSuiteOutput, "output", "o", "-", "Write the selected suite to this path, or - for stdout")
	writeSelectedSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Write only suite scenarios owned by a matching owner; repeat as needed")
	writeSelectedSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Write only suite scenarios with at least one matching label; repeat as needed")
	writeSelectedSuiteCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Skip suite scenarios with a matching label; repeat as needed")
	writeSelectedSuiteCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Fail selected suite scenarios without owner metadata")
	writeSelectedSuiteCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many suite scenarios are selected after filters")
	writeSelectedSuiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail when any scenario is skipped by filters")
	writeSelectedSuiteCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail when skipped scenarios exceed this budget; -1 disables the budget")
	writeSelectedSuiteCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite selection while honoring explicitly supplied flag values")
	writeSelectedSuiteCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite selection while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(writeSelectedSuiteCmd)
	runCmd := &cobra.Command{
		Use:   "run <scenario-file>",
		Short: "Run one identity scenario from a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			ensureIdentityScenarioAPIClient()
			spec, err := loadIdentityScenarioSpec(args[0])
			if err != nil {
				return err
			}
			report, err := runIdentityScenario(spec, args[0], timeout)
			if err != nil {
				return err
			}
			if identityScenarioJSON {
				return printJSON(report)
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioRunReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioRunReport(report)
		},
	}
	runCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the scenario run as JSON")
	runCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	runCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted scenario report to this path instead of stdout; use - for stdout")
	runCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	identityScenarioCmd.AddCommand(runCmd)
	matrixCmd := &cobra.Command{
		Use:   "matrix <matrix-file>",
		Short: "Run an identity authorization matrix from a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			ensureIdentityScenarioAPIClient()
			spec, err := loadIdentityScenarioMatrixSpec(args[0])
			if err != nil {
				return err
			}
			governance, err := matrixGovernanceOptions(cmd)
			if err != nil {
				return err
			}
			report, err := runIdentityScenarioMatrixWithOptions(spec, args[0], timeout, identityScenarioMatrixRunOptions{
				CaseSelectors: identityScenarioMatrixCaseSelectors,
				Governance:    governance,
			})
			if err != nil {
				return err
			}
			if identityScenarioWriteMatrixBaseline {
				if strings.TrimSpace(identityScenarioMatrixBaselinePath) == "" {
					return fmt.Errorf("--write-baseline requires --baseline")
				}
				if err := writeIdentityScenarioMatrixBaseline(identityScenarioMatrixBaselinePath, report); err != nil {
					return err
				}
			}
			if strings.TrimSpace(identityScenarioMatrixBaselinePath) != "" && !identityScenarioWriteMatrixBaseline {
				baseline, err := loadIdentityScenarioMatrixBaseline(identityScenarioMatrixBaselinePath)
				if err != nil {
					return err
				}
				mismatches := diffIdentityScenarioMatrixBaseline(report, baseline)
				verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-matrix", "Identity scenario matrix baseline verification", identityScenarioMatrixBaselinePath, mismatches, report)
				if identityScenarioJSON {
					return printJSON(verification)
				}
				if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
					return printIdentityScenarioBaselineVerificationReportFormatted(verification, identityScenarioReportFormat, identityScenarioReportOutput, "identity-scenario matrix does not match baseline")
				}
				return printIdentityScenarioMatrixBaselineVerification(identityScenarioMatrixBaselinePath, mismatches)
			}
			if identityScenarioJSON {
				return printJSON(report)
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioSuiteReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteRunReport(report)
		},
	}
	matrixCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the matrix run as JSON")
	matrixCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	matrixCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted matrix report to this path instead of stdout; use - for stdout")
	matrixCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	matrixCmd.Flags().StringVar(&identityScenarioMatrixBaselinePath, "baseline", "", "Optional matrix baseline file to verify against or write")
	matrixCmd.Flags().BoolVar(&identityScenarioWriteMatrixBaseline, "write-baseline", false, "Write the current matrix result to --baseline instead of verifying")
	matrixCmd.Flags().StringSliceVar(&identityScenarioMatrixCaseSelectors, "case", nil, "Run only matrix cases matching this name, subject, zero-based index, cases[index], or #index; repeat or comma-separate as needed")
	addMatrixGovernanceFlags(matrixCmd, "Run")
	identityScenarioCmd.AddCommand(matrixCmd)
	suiteCmd := &cobra.Command{
		Use:   "suite <suite-file>",
		Short: "Run a suite of identity scenarios from a JSON or YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			ensureIdentityScenarioAPIClient()
			spec, err := loadIdentityScenarioSuiteSpec(args[0])
			if err != nil {
				return err
			}
			if err := validateIdentityScenarioSuiteCIPresetFlags(identityScenarioValidationStrictCI, identityScenarioValidationAdoptionCI); err != nil {
				return err
			}
			applyIdentityScenarioSuiteStrictCIDefaults(cmd, identityScenarioValidationStrictCI, false, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner, &identityScenarioValidationMaxSkipped, nil)
			applyIdentityScenarioSuiteAdoptionCIDefaults(cmd, identityScenarioValidationAdoptionCI, &identityScenarioValidationMinSelected, &identityScenarioValidationRequireOwner)
			if identityScenarioValidationMinSelected < 0 {
				return fmt.Errorf("--min-selected must be 0 or greater")
			}
			maxSkipped, err := identityScenarioSuiteMaxSkippedFromFlag(identityScenarioValidationMaxSkipped)
			if err != nil {
				return err
			}
			report, err := runIdentityScenarioSuiteWithOptions(spec, args[0], timeout, identityScenarioSuiteValidationGovernanceOptions{
				Owners:        identityScenarioValidationOwners,
				IncludeLabels: identityScenarioValidationIncludeLabels,
				ExcludeLabels: identityScenarioValidationExcludeLabels,
				RequireOwner:  identityScenarioValidationRequireOwner,
				MinSelected:   identityScenarioValidationMinSelected,
				StrictCI:      identityScenarioValidationStrictCI,
				AdoptionCI:    identityScenarioValidationAdoptionCI,
				FailOnSkipped: identityScenarioValidationFailOnSkipped,
				MaxSkipped:    maxSkipped,
			})
			if err != nil {
				return err
			}
			if identityScenarioWriteSuiteBaseline {
				if strings.TrimSpace(identityScenarioSuiteBaselinePath) == "" {
					return fmt.Errorf("--write-baseline requires --baseline")
				}
				if err := writeIdentityScenarioSuiteBaseline(identityScenarioSuiteBaselinePath, report); err != nil {
					return err
				}
			}
			if strings.TrimSpace(identityScenarioSuiteBaselinePath) != "" && !identityScenarioWriteSuiteBaseline {
				baseline, err := loadIdentityScenarioSuiteBaseline(identityScenarioSuiteBaselinePath)
				if err != nil {
					return err
				}
				mismatches := diffIdentityScenarioSuiteBaseline(report, baseline)
				verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite", "Identity scenario suite baseline verification", identityScenarioSuiteBaselinePath, mismatches, report)
				if identityScenarioJSON {
					return printJSON(verification)
				}
				if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
					return printIdentityScenarioBaselineVerificationReportFormatted(verification, identityScenarioReportFormat, identityScenarioReportOutput, "identity-scenario suite does not match baseline")
				}
				return printIdentityScenarioSuiteBaselineVerification(identityScenarioSuiteBaselinePath, mismatches)
			}
			if identityScenarioJSON {
				return printJSON(report)
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioSuiteReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteRunReport(report)
		},
	}
	suiteCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite run as JSON")
	suiteCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	suiteCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted suite report to this path instead of stdout; use - for stdout")
	suiteCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	suiteCmd.Flags().StringVar(&identityScenarioSuiteBaselinePath, "baseline", "", "Optional suite baseline file to verify against or write")
	suiteCmd.Flags().BoolVar(&identityScenarioWriteSuiteBaseline, "write-baseline", false, "Write the current suite result to --baseline instead of verifying")
	suiteCmd.Flags().StringSliceVar(&identityScenarioValidationOwners, "owner", nil, "Run only suite scenarios owned by a matching owner; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&identityScenarioValidationIncludeLabels, "include-label", nil, "Run only suite scenarios with at least one matching label; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&identityScenarioValidationExcludeLabels, "exclude-label", nil, "Skip suite scenarios with a matching label; repeat as needed")
	suiteCmd.Flags().BoolVar(&identityScenarioValidationRequireOwner, "require-owner", false, "Fail selected suite scenarios without owner metadata")
	suiteCmd.Flags().IntVar(&identityScenarioValidationMinSelected, "min-selected", 0, "Fail when fewer than this many suite scenarios are selected after filters")
	suiteCmd.Flags().BoolVar(&identityScenarioValidationFailOnSkipped, "fail-on-skipped", false, "Fail the suite run when any scenario is skipped by filters")
	suiteCmd.Flags().IntVar(&identityScenarioValidationMaxSkipped, "max-skipped", -1, "Fail the suite run when skipped scenarios exceed this budget; -1 disables the budget")
	suiteCmd.Flags().BoolVar(&identityScenarioValidationStrictCI, "strict-ci", false, "Apply strict CI defaults for suite runs while honoring explicitly supplied flag values")
	suiteCmd.Flags().BoolVar(&identityScenarioValidationAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for suite runs while honoring explicitly supplied flag values")
	identityScenarioCmd.AddCommand(suiteCmd)
	diffCmd := &cobra.Command{
		Use:   "diff <left-scenario-file> <right-scenario-file>",
		Short: "Compare two identity scenario runs and report contract drift",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			ensureIdentityScenarioAPIClient()
			leftSpec, err := loadIdentityScenarioSpec(args[0])
			if err != nil {
				return err
			}
			rightSpec, err := loadIdentityScenarioSpec(args[1])
			if err != nil {
				return err
			}
			report, err := runIdentityScenarioDiff(leftSpec, args[0], rightSpec, args[1], timeout)
			if err != nil {
				return err
			}
			if identityScenarioWriteBaseline {
				if strings.TrimSpace(identityScenarioDiffBaselinePath) == "" {
					return fmt.Errorf("--write-baseline requires --baseline")
				}
				if err := writeIdentityScenarioDiffBaseline(identityScenarioDiffBaselinePath, report); err != nil {
					return err
				}
			}
			if strings.TrimSpace(identityScenarioDiffBaselinePath) != "" && !identityScenarioWriteBaseline {
				baseline, err := loadIdentityScenarioDiffBaseline(identityScenarioDiffBaselinePath)
				if err != nil {
					return err
				}
				mismatches := diffIdentityScenarioBaseline(report, baseline)
				verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-diff", "Identity scenario diff baseline verification", identityScenarioDiffBaselinePath, mismatches, report)
				if identityScenarioJSON {
					return printJSON(verification)
				}
				if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
					return printIdentityScenarioBaselineVerificationReportFormatted(verification, identityScenarioReportFormat, identityScenarioReportOutput, "identity-scenario diff does not match baseline")
				}
				return printIdentityScenarioDiffBaselineVerification(identityScenarioDiffBaselinePath, mismatches)
			}
			if identityScenarioJSON {
				return printJSON(report)
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioDiffReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioDiffReport(report)
		},
	}
	diffCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the scenario diff as JSON")
	diffCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	diffCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted scenario diff report to this path instead of stdout; use - for stdout")
	diffCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	diffCmd.Flags().StringVar(&identityScenarioDiffBaselinePath, "baseline", "", "Optional diff baseline file to verify against or write")
	diffCmd.Flags().BoolVar(&identityScenarioWriteBaseline, "write-baseline", false, "Write the current diff to --baseline instead of verifying")
	identityScenarioCmd.AddCommand(diffCmd)
	suiteDiffCmd := &cobra.Command{
		Use:   "suite-diff <left-suite-file> <right-suite-file>",
		Short: "Compare two identity scenario suites and report pack-level contract drift",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			ensureIdentityScenarioAPIClient()
			leftSpec, err := loadIdentityScenarioSuiteSpec(args[0])
			if err != nil {
				return err
			}
			rightSpec, err := loadIdentityScenarioSuiteSpec(args[1])
			if err != nil {
				return err
			}
			report, err := runIdentityScenarioSuiteDiff(leftSpec, args[0], rightSpec, args[1], timeout)
			if err != nil {
				return err
			}
			if identityScenarioWriteSuiteDiffBaseline {
				if strings.TrimSpace(identityScenarioSuiteDiffBaselinePath) == "" {
					return fmt.Errorf("--write-baseline requires --baseline")
				}
				if err := writeIdentityScenarioSuiteDiffBaseline(identityScenarioSuiteDiffBaselinePath, report); err != nil {
					return err
				}
			}
			if strings.TrimSpace(identityScenarioSuiteDiffBaselinePath) != "" && !identityScenarioWriteSuiteDiffBaseline {
				baseline, err := loadIdentityScenarioSuiteDiffBaseline(identityScenarioSuiteDiffBaselinePath)
				if err != nil {
					return err
				}
				mismatches := diffIdentityScenarioSuiteDiffBaseline(report, baseline)
				verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite-diff", "Identity scenario suite diff baseline verification", identityScenarioSuiteDiffBaselinePath, mismatches, report)
				if identityScenarioJSON {
					return printJSON(verification)
				}
				if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
					return printIdentityScenarioBaselineVerificationReportFormatted(verification, identityScenarioReportFormat, identityScenarioReportOutput, "identity-scenario suite diff does not match baseline")
				}
				return printIdentityScenarioSuiteDiffBaselineVerification(identityScenarioSuiteDiffBaselinePath, mismatches)
			}
			if identityScenarioJSON {
				return printJSON(report)
			}
			if strings.TrimSpace(identityScenarioReportFormat) != "" || strings.TrimSpace(identityScenarioReportOutput) != "" {
				return printIdentityScenarioSuiteDiffReportFormatted(report, identityScenarioReportFormat, identityScenarioReportOutput)
			}
			return printIdentityScenarioSuiteDiffReport(report)
		},
	}
	suiteDiffCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite diff as JSON")
	suiteDiffCmd.Flags().StringVar(&identityScenarioReportFormat, "format", "", "Report format: text, json, junit, or markdown")
	suiteDiffCmd.Flags().StringVar(&identityScenarioReportOutput, "output", "", "Write the formatted suite diff report to this path instead of stdout; use - for stdout")
	suiteDiffCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	suiteDiffCmd.Flags().StringVar(&identityScenarioSuiteDiffBaselinePath, "baseline", "", "Optional suite diff baseline file to verify against or write")
	suiteDiffCmd.Flags().BoolVar(&identityScenarioWriteSuiteDiffBaseline, "write-baseline", false, "Write the current suite diff to --baseline instead of verifying")
	identityScenarioCmd.AddCommand(suiteDiffCmd)
	suiteDiffPackCmd := &cobra.Command{
		Use:   "suite-diff-pack <pack-file>",
		Short: "Run multiple suite-diff checks from one JSON or YAML manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeout := 3 * time.Second
			if parsed := strings.TrimSpace(identityScenarioTimeout); parsed != "" {
				duration, err := time.ParseDuration(parsed)
				if err != nil {
					return fmt.Errorf("invalid --timeout: %w", err)
				}
				if duration > 0 {
					timeout = duration
				}
			}
			reportFormat, err := normalizeIdentityScenarioSuiteDiffPackReportFormat(identityScenarioSuiteDiffPackReportFormat)
			if err != nil {
				return err
			}
			if identityScenarioSuiteDiffPackMaxWarnings < -1 {
				return fmt.Errorf("--max-warnings must be -1 or greater")
			}
			if identityScenarioSuiteDiffPackMaxWaivers < -1 {
				return fmt.Errorf("--max-waivers must be -1 or greater")
			}
			waiverExpiringWithin, err := parseIdentityScenarioSuiteDiffPackWaiverExpiringWithin(identityScenarioSuiteDiffPackFailOnWaiverExpiringWithin)
			if err != nil {
				return err
			}
			if strings.TrimSpace(identityScenarioSuiteDiffPackFailOnWaiverExpiringWithin) != "" && waiverExpiringWithin <= 0 {
				return fmt.Errorf("--fail-on-waiver-expiring-within must be greater than zero")
			}
			if identityScenarioSuiteDiffPackValidateOnly && strings.TrimSpace(identityScenarioSuiteDiffPackBaselinePath) != "" {
				return fmt.Errorf("--validate-only cannot be combined with --baseline")
			}
			if identityScenarioSuiteDiffPackValidateOnly && identityScenarioWriteSuiteDiffPackBaseline {
				return fmt.Errorf("--validate-only cannot be combined with --write-baseline")
			}
			if !identityScenarioSuiteDiffPackValidateOnly {
				ensureIdentityScenarioAPIClient()
			}
			spec, err := loadIdentityScenarioSuiteDiffPackSpec(args[0])
			if err != nil {
				return err
			}
			runOptions := identityScenarioSuiteDiffPackRunOptions{
				IncludeLabels:                   identityScenarioSuiteDiffPackIncludeLabels,
				ExcludeLabels:                   identityScenarioSuiteDiffPackExcludeLabels,
				Owners:                          identityScenarioSuiteDiffPackOwners,
				ValidateOnly:                    identityScenarioSuiteDiffPackValidateOnly,
				MinSelected:                     identityScenarioSuiteDiffPackMinSelected,
				RequireOwner:                    identityScenarioSuiteDiffPackRequireOwner,
				FailOnWarning:                   identityScenarioSuiteDiffPackFailOnWarning,
				FailOnExpiredWaiver:             identityScenarioSuiteDiffPackFailOnExpiredWaiver,
				FailOnWaiverExpiringWithin:      waiverExpiringWithin,
				FailOnWaiverExpiringWithinLabel: strings.TrimSpace(identityScenarioSuiteDiffPackFailOnWaiverExpiringWithin),
			}
			if identityScenarioSuiteDiffPackMaxWarnings >= 0 {
				runOptions.MaxWarnings = &identityScenarioSuiteDiffPackMaxWarnings
			}
			if identityScenarioSuiteDiffPackMaxWaivers >= 0 {
				runOptions.MaxWaivers = &identityScenarioSuiteDiffPackMaxWaivers
			}
			report, err := runIdentityScenarioSuiteDiffPack(spec, args[0], timeout, runOptions)
			if err != nil {
				return err
			}
			if identityScenarioWriteSuiteDiffPackBaseline {
				if strings.TrimSpace(identityScenarioSuiteDiffPackBaselinePath) == "" {
					return fmt.Errorf("--write-baseline requires --baseline")
				}
				if err := writeIdentityScenarioSuiteDiffPackBaseline(identityScenarioSuiteDiffPackBaselinePath, report); err != nil {
					return err
				}
			}
			if strings.TrimSpace(identityScenarioSuiteDiffPackBaselinePath) != "" && !identityScenarioWriteSuiteDiffPackBaseline {
				baseline, err := loadIdentityScenarioSuiteDiffPackBaseline(identityScenarioSuiteDiffPackBaselinePath)
				if err != nil {
					return err
				}
				mismatches := diffIdentityScenarioSuiteDiffPackBaseline(report, baseline)
				verification := newIdentityScenarioBaselineVerificationReport("identity-scenario-suite-diff-pack", "Identity scenario suite diff pack baseline verification", identityScenarioSuiteDiffPackBaselinePath, mismatches, report)
				if identityScenarioJSON {
					return printJSON(verification)
				}
				if strings.TrimSpace(identityScenarioSuiteDiffPackReportFormat) != "" || strings.TrimSpace(identityScenarioSuiteDiffPackOutput) != "" {
					return printIdentityScenarioBaselineVerificationReportFormatted(verification, identityScenarioSuiteDiffPackReportFormat, identityScenarioSuiteDiffPackOutput, "identity-scenario suite diff pack does not match baseline")
				}
				return printIdentityScenarioSuiteDiffPackBaselineVerification(identityScenarioSuiteDiffPackBaselinePath, mismatches)
			}
			if identityScenarioJSON {
				reportFormat = "json"
			}
			if reportFormat == "json" && !identityScenarioJSON && strings.TrimSpace(identityScenarioSuiteDiffPackOutput) == "" {
				return printIdentityScenarioSuiteDiffPackRunReport(report)
			}
			return printIdentityScenarioSuiteDiffPackReport(report, reportFormat, identityScenarioSuiteDiffPackOutput)
		},
	}
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioJSON, "json", false, "Print the suite diff pack run as JSON")
	suiteDiffPackCmd.Flags().StringVar(&identityScenarioSuiteDiffPackReportFormat, "format", "json", "Report format: json, junit, sarif, or markdown")
	suiteDiffPackCmd.Flags().StringVar(&identityScenarioSuiteDiffPackOutput, "output", "", "Write the suite diff pack report to this path instead of stdout; use - for stdout")
	suiteDiffPackCmd.Flags().StringSliceVar(&identityScenarioSuiteDiffPackIncludeLabels, "include-label", nil, "Run only suite diff pack cases with at least one matching label; repeat as needed")
	suiteDiffPackCmd.Flags().StringSliceVar(&identityScenarioSuiteDiffPackExcludeLabels, "exclude-label", nil, "Skip suite diff pack cases with a matching label; repeat as needed")
	suiteDiffPackCmd.Flags().StringSliceVar(&identityScenarioSuiteDiffPackOwners, "owner", nil, "Run only suite diff pack cases owned by a matching owner; repeat as needed")
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioSuiteDiffPackValidateOnly, "validate-only", false, "Validate suite diff pack metadata and selected suite paths without running suite comparisons")
	suiteDiffPackCmd.Flags().IntVar(&identityScenarioSuiteDiffPackMinSelected, "min-selected", 0, "Fail when fewer than this many suite diff pack cases are selected after label filters")
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioSuiteDiffPackRequireOwner, "require-owner", false, "Fail selected suite diff pack cases that do not declare an owner")
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioSuiteDiffPackFailOnWarning, "fail-on-warning", false, "Fail the suite diff pack when any selected case reports warning status")
	suiteDiffPackCmd.Flags().IntVar(&identityScenarioSuiteDiffPackMaxWarnings, "max-warnings", -1, "Fail when selected warning cases exceed this budget; -1 disables the budget")
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioSuiteDiffPackFailOnExpiredWaiver, "fail-on-expired-waiver", false, "Fail the suite diff pack when any selected case has an expired waiver")
	suiteDiffPackCmd.Flags().IntVar(&identityScenarioSuiteDiffPackMaxWaivers, "max-waivers", -1, "Fail when active waived cases exceed this budget; -1 disables the budget")
	suiteDiffPackCmd.Flags().StringVar(&identityScenarioSuiteDiffPackFailOnWaiverExpiringWithin, "fail-on-waiver-expiring-within", "", "Fail when active selected waivers expire within this duration, for example 168h or 7d")
	suiteDiffPackCmd.Flags().StringVar(&identityScenarioTimeout, "timeout", "3s", "Timeout for discovery, JWKS, and introspection reachability checks")
	suiteDiffPackCmd.Flags().StringVar(&identityScenarioSuiteDiffPackBaselinePath, "baseline", "", "Optional suite diff pack baseline file to verify against or write")
	suiteDiffPackCmd.Flags().BoolVar(&identityScenarioWriteSuiteDiffPackBaseline, "write-baseline", false, "Write the current suite diff pack result to --baseline instead of verifying")
	identityScenarioCmd.AddCommand(suiteDiffPackCmd)
	gatewayCmd.AddCommand(identityScenarioCmd)
}
