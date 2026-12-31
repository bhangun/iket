package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var gatewayRoutePolicyDiffSuiteFile string
var gatewayRoutePolicyDiffSuiteIncludeTags []string
var gatewayRoutePolicyDiffSuiteExcludeTags []string
var gatewayRoutePolicyDiffSuiteIncludeSuiteProfiles []string
var gatewayRoutePolicyDiffSuiteExcludeSuiteProfiles []string
var gatewayRoutePolicyDiffSuiteOwners []string
var gatewayRoutePolicyDiffSuiteMinSelected int
var gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver bool
var gatewayRoutePolicyDiffSuiteFailOnWarning bool
var gatewayRoutePolicyDiffSuiteFailOnSkipped bool
var gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile bool
var gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline bool
var gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError bool
var gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName bool
var gatewayRoutePolicyDiffSuiteMaxWarnings int
var gatewayRoutePolicyDiffSuiteMaxWaivers int
var gatewayRoutePolicyDiffSuiteMaxSkipped int
var gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage int
var gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin string
var gatewayRoutePolicyDiffSuiteReportFormat string
var gatewayRoutePolicyDiffSuiteOutput string
var gatewayRoutePolicyDiffSuiteBaselineFile string
var gatewayRoutePolicyDiffSuiteWriteBaselineFile string
var gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile string
var gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile string
var gatewayRoutePolicyDiffSuiteTemplateStyle string
var gatewayRoutePolicyDiffSuiteWriteCIWorkflowTemplateFile string
var gatewayRoutePolicyDiffSuiteCIWorkflowPreset string
var gatewayRoutePolicyDiffSuiteCIWorkflowName string
var gatewayRoutePolicyDiffSuiteCIWorkflowRunName string
var gatewayRoutePolicyDiffSuiteCIWorkflowJobName string
var gatewayRoutePolicyDiffSuiteCIWorkflowBranches []string
var gatewayRoutePolicyDiffSuiteCIWorkflowPaths []string
var gatewayRoutePolicyDiffSuiteCIWorkflowManualDispatch bool
var gatewayRoutePolicyDiffSuiteCIWorkflowSchedules []string
var gatewayRoutePolicyDiffSuiteCIWorkflowRunner string
var gatewayRoutePolicyDiffSuiteCIWorkflowTimeoutMinutes int
var gatewayRoutePolicyDiffSuiteCIWorkflowEnvironment string
var gatewayRoutePolicyDiffSuiteCIWorkflowEnv []string
var gatewayRoutePolicyDiffSuiteCIWorkflowSecretEnv []string
var gatewayRoutePolicyDiffSuiteCIWorkflowInstallCommand string
var gatewayRoutePolicyDiffSuiteCIWorkflowBaselineFile string
var gatewayRoutePolicyDiffSuiteCIWorkflowArtifactName string
var gatewayRoutePolicyDiffSuiteCIWorkflowArtifactRetentionDays int
var gatewayRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound string
var gatewayRoutePolicyDiffSuiteCIWorkflowConcurrencyGroup string
var gatewayRoutePolicyDiffSuiteCIWorkflowCancelInProgress bool
var gatewayRoutePolicyDiffSuiteCIWorkflowSkipSARIFUpload bool
var gatewayRoutePolicyDiffSuiteCIWorkflowIncludeTags []string
var gatewayRoutePolicyDiffSuiteCIWorkflowExcludeTags []string
var gatewayRoutePolicyDiffSuiteCIWorkflowOwners []string
var gatewayRoutePolicyDiffSuiteCIWorkflowIncludeSuiteProfiles []string
var gatewayRoutePolicyDiffSuiteCIWorkflowExcludeSuiteProfiles []string
var gatewayRoutePolicyDiffSuiteExplainCIPreset string
var gatewayRoutePolicyDiffSuiteExplainGateFailures bool
var gatewayRoutePolicyDiffSuiteExplainSelection string
var gatewayRoutePolicyDiffSuiteExplainCase string
var gatewayRoutePolicyDiffSuiteExplainSuiteProfile string
var gatewayRoutePolicyDiffSuiteDiffSuiteProfiles []string
var gatewayRoutePolicyDiffSuiteListCases bool
var gatewayRoutePolicyDiffSuiteListSuiteProfiles bool
var gatewayRoutePolicyDiffSuiteRequireOwner bool
var gatewayRoutePolicyDiffSuiteRequireTag bool
var gatewayRoutePolicyDiffSuiteRequireSuiteProfile bool
var gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner bool
var gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag bool
var gatewayRoutePolicyDiffSuiteValidateOnly bool
var gatewayRoutePolicyDiffSuiteStrictCI bool
var gatewayRoutePolicyDiffSuiteAdoptionCI bool

type routePolicyDiffSuiteManifest struct {
	Name     string                              `json:"name,omitempty" yaml:"name,omitempty"`
	Profiles map[string]routePolicyDiffSuiteCase `json:"profiles,omitempty" yaml:"profiles,omitempty"`
	Defaults routePolicyDiffSuiteCase            `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Cases    []routePolicyDiffSuiteCase          `json:"cases" yaml:"cases"`
}

type routePolicyDiffSuiteCase struct {
	Name                                string                     `json:"name,omitempty" yaml:"name,omitempty"`
	Owner                               string                     `json:"owner,omitempty" yaml:"owner,omitempty"`
	Tags                                []string                   `json:"tags,omitempty" yaml:"tags,omitempty"`
	Tag                                 []string                   `json:"tag,omitempty" yaml:"tag,omitempty"`
	Severity                            string                     `json:"severity,omitempty" yaml:"severity,omitempty"`
	SuiteProfiles                       []string                   `json:"suite_profiles,omitempty" yaml:"suite_profiles,omitempty"`
	SuiteProfile                        []string                   `json:"suite_profile,omitempty" yaml:"suite_profile,omitempty"`
	AppliedSuiteProfiles                []string                   `json:"-" yaml:"-"`
	FromPath                            string                     `json:"from_path,omitempty" yaml:"from_path,omitempty"`
	FromMethod                          string                     `json:"from_method,omitempty" yaml:"from_method,omitempty"`
	FromHeaders                         []string                   `json:"from_headers,omitempty" yaml:"from_headers,omitempty"`
	FromHeader                          []string                   `json:"from_header,omitempty" yaml:"from_header,omitempty"`
	FromBucketKey                       string                     `json:"from_bucket_key,omitempty" yaml:"from_bucket_key,omitempty"`
	FromGraphQLOperation                string                     `json:"from_graphql_operation,omitempty" yaml:"from_graphql_operation,omitempty"`
	FromOperationName                   string                     `json:"from_operation_name,omitempty" yaml:"from_operation_name,omitempty"`
	ToPath                              string                     `json:"to_path,omitempty" yaml:"to_path,omitempty"`
	ToMethod                            string                     `json:"to_method,omitempty" yaml:"to_method,omitempty"`
	ToHeaders                           []string                   `json:"to_headers,omitempty" yaml:"to_headers,omitempty"`
	ToHeader                            []string                   `json:"to_header,omitempty" yaml:"to_header,omitempty"`
	ToBucketKey                         string                     `json:"to_bucket_key,omitempty" yaml:"to_bucket_key,omitempty"`
	ToGraphQLOperation                  string                     `json:"to_graphql_operation,omitempty" yaml:"to_graphql_operation,omitempty"`
	ToOperationName                     string                     `json:"to_operation_name,omitempty" yaml:"to_operation_name,omitempty"`
	GateProfiles                        []string                   `json:"gate_profiles,omitempty" yaml:"gate_profiles,omitempty"`
	GateProfile                         []string                   `json:"gate_profile,omitempty" yaml:"gate_profile,omitempty"`
	FailOnChange                        bool                       `json:"fail_on_change,omitempty" yaml:"fail_on_change,omitempty"`
	FailOnGuardrailChange               bool                       `json:"fail_on_guardrail_change,omitempty" yaml:"fail_on_guardrail_change,omitempty"`
	FailOnIdentityProjectionChange      bool                       `json:"fail_on_identity_projection_change,omitempty" yaml:"fail_on_identity_projection_change,omitempty"`
	FailOnGraphQLOperationChange        bool                       `json:"fail_on_graphql_operation_change,omitempty" yaml:"fail_on_graphql_operation_change,omitempty"`
	FailOnUnmatchedGraphQLOperation     bool                       `json:"fail_on_unmatched_graphql_operation,omitempty" yaml:"fail_on_unmatched_graphql_operation,omitempty"`
	FailOnGraphQLOperationCatalogChange bool                       `json:"fail_on_graphql_operation_catalog_change,omitempty" yaml:"fail_on_graphql_operation_catalog_change,omitempty"`
	FailOnPresetCatalogChange           bool                       `json:"fail_on_preset_catalog_change,omitempty" yaml:"fail_on_preset_catalog_change,omitempty"`
	Waiver                              routePolicyDiffSuiteWaiver `json:"waiver,omitempty" yaml:"waiver,omitempty"`
	WaiverUntil                         string                     `json:"waiver_until,omitempty" yaml:"waiver_until,omitempty"`
	WaiverReason                        string                     `json:"waiver_reason,omitempty" yaml:"waiver_reason,omitempty"`
	WaiverBlockedReasons                []string                   `json:"waiver_blocked_reasons,omitempty" yaml:"waiver_blocked_reasons,omitempty"`
}

type routePolicyDiffSuiteWaiver struct {
	Until          string   `json:"until,omitempty" yaml:"until,omitempty"`
	Reason         string   `json:"reason,omitempty" yaml:"reason,omitempty"`
	BlockedReasons []string `json:"blocked_reasons,omitempty" yaml:"blocked_reasons,omitempty"`
}

type routePolicyDiffSuiteReport struct {
	Name                        string                                `json:"name,omitempty"`
	Total                       int                                   `json:"total"`
	Selected                    int                                   `json:"selected"`
	StrictCI                    bool                                  `json:"strict_ci,omitempty"`
	AdoptionCI                  bool                                  `json:"adoption_ci,omitempty"`
	MinSelected                 int                                   `json:"min_selected,omitempty"`
	FailOnExpiredWaiver         bool                                  `json:"fail_on_expired_waiver,omitempty"`
	FailOnWarning               bool                                  `json:"fail_on_warning,omitempty"`
	FailOnSkipped               bool                                  `json:"fail_on_skipped,omitempty"`
	FailOnUnusedSuiteProfile    bool                                  `json:"fail_on_unused_suite_profile,omitempty"`
	FailOnUnusedBaseline        bool                                  `json:"fail_on_unused_baseline,omitempty"`
	FailOnSuiteProfileError     bool                                  `json:"fail_on_suite_profile_error,omitempty"`
	FailOnDuplicateCaseName     bool                                  `json:"fail_on_duplicate_case_name,omitempty"`
	MaxWarnings                 *int                                  `json:"max_warnings,omitempty"`
	MaxWaivers                  *int                                  `json:"max_waivers,omitempty"`
	MaxSkipped                  *int                                  `json:"max_skipped,omitempty"`
	MinSuiteProfileCoverage     *int                                  `json:"min_suite_profile_coverage,omitempty"`
	FailOnWaiverExpiringWithin  string                                `json:"fail_on_waiver_expiring_within,omitempty"`
	RequireOwner                bool                                  `json:"require_owner,omitempty"`
	RequireTag                  bool                                  `json:"require_tag,omitempty"`
	RequireSuiteProfile         bool                                  `json:"require_suite_profile,omitempty"`
	RequireSuiteProfileOwner    bool                                  `json:"require_suite_profile_owner,omitempty"`
	RequireSuiteProfileTag      bool                                  `json:"require_suite_profile_tag,omitempty"`
	ValidationOnly              bool                                  `json:"validation_only,omitempty"`
	Passed                      int                                   `json:"passed"`
	Validated                   int                                   `json:"validated,omitempty"`
	Blocked                     int                                   `json:"blocked"`
	Warned                      int                                   `json:"warned"`
	Waived                      int                                   `json:"waived"`
	Skipped                     int                                   `json:"skipped"`
	ExpiredWaivers              int                                   `json:"expired_waivers"`
	ExpiringWaivers             int                                   `json:"expiring_waivers"`
	BaselineApplied             bool                                  `json:"baseline_applied,omitempty"`
	BaselineCases               int                                   `json:"baseline_cases,omitempty"`
	UnusedBaselineCount         int                                   `json:"unused_baseline_count,omitempty"`
	UnusedBaselineCases         []routePolicyDiffSuiteBaselineCase    `json:"unused_baseline_cases,omitempty"`
	Baselined                   int                                   `json:"baselined"`
	BaselineMisses              int                                   `json:"baseline_misses"`
	MetadataErrors              int                                   `json:"metadata_errors"`
	Errors                      int                                   `json:"errors"`
	ProfiledSelectedCases       int                                   `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                   `json:"unprofiled_selected_cases,omitempty"`
	UnprofiledSelectedCaseNames []string                              `json:"unprofiled_selected_case_names,omitempty"`
	SuiteProfileCoveragePercent float64                               `json:"suite_profile_coverage_percent,omitempty"`
	DefinedSuiteProfiles        []string                              `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                              `json:"unused_suite_profiles,omitempty"`
	DuplicateCaseCount          int                                   `json:"duplicate_case_count,omitempty"`
	DuplicateCaseNameCount      int                                   `json:"duplicate_case_name_count,omitempty"`
	DuplicateCaseNames          []string                              `json:"duplicate_case_names,omitempty"`
	DuplicateCaseNameDetails    []routePolicyDiffSuiteDuplicateName   `json:"duplicate_case_name_details,omitempty"`
	SuiteProfileErrorCount      int                                   `json:"suite_profile_error_count,omitempty"`
	SuiteProfileErrors          []string                              `json:"suite_profile_errors,omitempty"`
	SuiteProfileCatalog         []routePolicyDiffSuiteProfileCatalog  `json:"suite_profile_catalog,omitempty"`
	UnprofiledCases             []string                              `json:"unprofiled_cases,omitempty"`
	StatusSummary               []routePolicyDiffSuiteStatusSummary   `json:"status_summary,omitempty"`
	WaiverSummary               []routePolicyDiffSuiteWaiverSummary   `json:"waiver_summary,omitempty"`
	BaselineSummary             []routePolicyDiffSuiteBaselineSummary `json:"baseline_summary,omitempty"`
	ReasonSummary               []routePolicyDiffSuiteReasonSummary   `json:"reason_summary,omitempty"`
	OwnerSummary                []routePolicyDiffSuiteOwnerSummary    `json:"owner_summary,omitempty"`
	TagSummary                  []routePolicyDiffSuiteTagSummary      `json:"tag_summary,omitempty"`
	SeveritySummary             []routePolicyDiffSuiteSeveritySummary `json:"severity_summary,omitempty"`
	SuiteProfileSummary         []routePolicyDiffSuiteProfileSummary  `json:"suite_profile_summary,omitempty"`
	GateFailures                []string                              `json:"gate_failures,omitempty"`
	Cases                       []routePolicyDiffSuiteCaseReport      `json:"cases"`
}

type routePolicyDiffSuiteDuplicateName struct {
	Name  string `json:"name"`
	Cases int    `json:"cases"`
}

type routePolicyDiffSuiteProfileCatalog struct {
	Name                  string   `json:"name"`
	Owner                 string   `json:"owner,omitempty"`
	Tags                  []string `json:"tags,omitempty"`
	Severity              string   `json:"severity,omitempty"`
	SuiteProfiles         []string `json:"suite_profiles,omitempty"`
	ResolvedSuiteProfiles []string `json:"resolved_suite_profiles,omitempty"`
	CaseCount             int      `json:"case_count,omitempty"`
	SelectedCaseCount     int      `json:"selected_case_count,omitempty"`
	CaseNames             []string `json:"case_names,omitempty"`
	SelectedCaseNames     []string `json:"selected_case_names,omitempty"`
	Errors                []string `json:"errors,omitempty"`
}

type routePolicyDiffSuiteStatusSummary struct {
	Status          string `json:"status"`
	Cases           int    `json:"cases"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteWaiverSummary struct {
	State           string `json:"state"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteBaselineSummary struct {
	State           string `json:"state"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteReasonSummary struct {
	Reason          string `json:"reason"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteProfileSummary struct {
	Name            string `json:"name"`
	Total           int    `json:"total"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteOwnerSummary struct {
	Owner           string `json:"owner"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteTagSummary struct {
	Tag             string `json:"tag"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteSeveritySummary struct {
	Severity        string `json:"severity"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Skipped         int    `json:"skipped"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type routePolicyDiffSuiteCaseReport struct {
	Name                                string                            `json:"name,omitempty"`
	Owner                               string                            `json:"owner,omitempty"`
	Tags                                []string                          `json:"tags,omitempty"`
	Severity                            string                            `json:"severity,omitempty"`
	SuiteProfiles                       []string                          `json:"suite_profiles,omitempty"`
	FromPath                            string                            `json:"from_path,omitempty"`
	FromMethod                          string                            `json:"from_method,omitempty"`
	FromHeaders                         []string                          `json:"from_headers,omitempty"`
	FromBucketKey                       string                            `json:"from_bucket_key,omitempty"`
	FromGraphQLOperation                string                            `json:"from_graphql_operation,omitempty"`
	ToPath                              string                            `json:"to_path,omitempty"`
	ToMethod                            string                            `json:"to_method,omitempty"`
	ToHeaders                           []string                          `json:"to_headers,omitempty"`
	ToBucketKey                         string                            `json:"to_bucket_key,omitempty"`
	ToGraphQLOperation                  string                            `json:"to_graphql_operation,omitempty"`
	GateProfiles                        []string                          `json:"gate_profiles,omitempty"`
	FailOnChange                        bool                              `json:"fail_on_change,omitempty"`
	FailOnGuardrailChange               bool                              `json:"fail_on_guardrail_change,omitempty"`
	FailOnIdentityProjectionChange      bool                              `json:"fail_on_identity_projection_change,omitempty"`
	FailOnGraphQLOperationChange        bool                              `json:"fail_on_graphql_operation_change,omitempty"`
	FailOnUnmatchedGraphQLOperation     bool                              `json:"fail_on_unmatched_graphql_operation,omitempty"`
	FailOnGraphQLOperationCatalogChange bool                              `json:"fail_on_graphql_operation_catalog_change,omitempty"`
	FailOnPresetCatalogChange           bool                              `json:"fail_on_preset_catalog_change,omitempty"`
	Status                              string                            `json:"status"`
	HTTPStatus                          int                               `json:"http_status,omitempty"`
	Reason                              string                            `json:"reason,omitempty"`
	Path                                string                            `json:"path,omitempty"`
	BlockedReasons                      []string                          `json:"blocked_reasons,omitempty"`
	ChangeSummary                       routePolicyDiffGateChangeSummary  `json:"change_summary,omitempty"`
	Waiver                              *routePolicyDiffSuiteWaiverReport `json:"waiver,omitempty"`
	WaiverExpired                       bool                              `json:"waiver_expired,omitempty"`
	WaiverExpiring                      bool                              `json:"waiver_expiring,omitempty"`
	OriginalStatus                      string                            `json:"original_status,omitempty"`
	BaselineMatched                     bool                              `json:"baseline_matched,omitempty"`
	BaselineFingerprint                 string                            `json:"baseline_fingerprint,omitempty"`
	MetadataErrors                      []string                          `json:"metadata_errors,omitempty"`
	Error                               string                            `json:"error,omitempty"`
}

type routePolicyDiffSuiteWaiverReport struct {
	Until          string   `json:"until,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	BlockedReasons []string `json:"blocked_reasons,omitempty"`
}

type routePolicyDiffSuiteRequester func(path string) ([]byte, int, error)

type routePolicyDiffSuiteBaseline struct {
	Version     int                                `json:"version" yaml:"version"`
	Name        string                             `json:"name,omitempty" yaml:"name,omitempty"`
	GeneratedAt string                             `json:"generated_at,omitempty" yaml:"generated_at,omitempty"`
	Cases       []routePolicyDiffSuiteBaselineCase `json:"cases" yaml:"cases"`
}

type routePolicyDiffSuiteBaselineCase struct {
	Name           string   `json:"name" yaml:"name"`
	Status         string   `json:"status" yaml:"status"`
	Fingerprint    string   `json:"fingerprint" yaml:"fingerprint"`
	Owner          string   `json:"owner,omitempty" yaml:"owner,omitempty"`
	Tags           []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Severity       string   `json:"severity,omitempty" yaml:"severity,omitempty"`
	Path           string   `json:"path,omitempty" yaml:"path,omitempty"`
	Reason         string   `json:"reason,omitempty" yaml:"reason,omitempty"`
	BlockedReasons []string `json:"blocked_reasons,omitempty" yaml:"blocked_reasons,omitempty"`
}

type routePolicyDiffSuiteCaseExplain struct {
	Suite               string                               `json:"suite,omitempty"`
	Query               string                               `json:"query"`
	Case                routePolicyDiffSuiteCaseReport       `json:"case"`
	SuiteProfileCatalog []routePolicyDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                             `json:"suite_profile_errors,omitempty"`
}

type routePolicyDiffSuiteSelectionExplain struct {
	Suite               string                               `json:"suite,omitempty"`
	Query               string                               `json:"query"`
	Selected            bool                                 `json:"selected"`
	Status              string                               `json:"status"`
	Reason              string                               `json:"reason,omitempty"`
	IssueTitle          string                               `json:"issue_title,omitempty"`
	Filters             routePolicyDiffSuiteSelectionFilters `json:"filters"`
	Case                routePolicyDiffSuiteCaseReport       `json:"case"`
	SuiteProfileCatalog []routePolicyDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                             `json:"suite_profile_errors,omitempty"`
}

type routePolicyDiffSuiteSelectionFilters struct {
	IncludeTags          []string `json:"include_tags,omitempty"`
	ExcludeTags          []string `json:"exclude_tags,omitempty"`
	IncludeSuiteProfiles []string `json:"include_suite_profiles,omitempty"`
	ExcludeSuiteProfiles []string `json:"exclude_suite_profiles,omitempty"`
	Owners               []string `json:"owners,omitempty"`
	MinSelected          int      `json:"min_selected,omitempty"`
	RequireOwner         bool     `json:"require_owner,omitempty"`
	RequireTag           bool     `json:"require_tag,omitempty"`
	RequireSuiteProfile  bool     `json:"require_suite_profile,omitempty"`
}

type routePolicyDiffSuiteCIPresetExplain struct {
	Name                    string                            `json:"name"`
	Description             string                            `json:"description"`
	HonorsExplicitOverrides bool                              `json:"honors_explicit_overrides"`
	MutuallyExclusive       []string                          `json:"mutually_exclusive,omitempty"`
	Defaults                []routePolicyDiffSuiteCIPresetSet `json:"defaults"`
	UnsetByDefault          []string                          `json:"unset_by_default,omitempty"`
}

type routePolicyDiffSuiteCIPresetSet struct {
	Flag        string      `json:"flag"`
	Value       interface{} `json:"value"`
	Description string      `json:"description,omitempty"`
}

type routePolicyDiffSuiteGateFailureExplain struct {
	Suite            string                                       `json:"suite,omitempty"`
	ValidationOnly   bool                                         `json:"validation_only,omitempty"`
	StrictCI         bool                                         `json:"strict_ci,omitempty"`
	AdoptionCI       bool                                         `json:"adoption_ci,omitempty"`
	Total            int                                          `json:"total"`
	Selected         int                                          `json:"selected"`
	Skipped          int                                          `json:"skipped"`
	Blocked          int                                          `json:"blocked"`
	Warned           int                                          `json:"warned"`
	Waived           int                                          `json:"waived"`
	Errors           int                                          `json:"errors"`
	GateFailureCount int                                          `json:"gate_failure_count"`
	GateFailures     []routePolicyDiffSuiteGateFailureExplainItem `json:"gate_failures,omitempty"`
}

type routePolicyDiffSuiteGateFailureExplainItem struct {
	Gate            string   `json:"gate"`
	Scope           string   `json:"scope"`
	IssueTitle      string   `json:"issue_title"`
	Remediation     string   `json:"remediation"`
	CommandHint     string   `json:"command_hint,omitempty"`
	Current         *int     `json:"current,omitempty"`
	Limit           *int     `json:"limit,omitempty"`
	Required        *int     `json:"required,omitempty"`
	CoveragePercent *float64 `json:"coverage_percent,omitempty"`
	RequiredPercent *int     `json:"required_percent,omitempty"`
	Cases           []string `json:"cases,omitempty"`
	Profiles        []string `json:"profiles,omitempty"`
	BaselineCases   []string `json:"baseline_cases,omitempty"`
	Errors          []string `json:"errors,omitempty"`
}

type routePolicyDiffSuiteProfileExplain struct {
	Suite               string                               `json:"suite,omitempty"`
	Query               string                               `json:"query"`
	Profile             routePolicyDiffSuiteResolvedProfile  `json:"profile"`
	SuiteProfileCatalog []routePolicyDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                             `json:"suite_profile_errors,omitempty"`
}

type routePolicyDiffSuiteProfileDiff struct {
	Suite               string                               `json:"suite,omitempty"`
	FromQuery           string                               `json:"from_query,omitempty"`
	ToQuery             string                               `json:"to_query,omitempty"`
	From                routePolicyDiffSuiteResolvedProfile  `json:"from"`
	To                  routePolicyDiffSuiteResolvedProfile  `json:"to"`
	Changed             bool                                 `json:"changed"`
	ChangeCount         int                                  `json:"change_count"`
	Changes             []routePolicyDiffSuiteProfileChange  `json:"changes,omitempty"`
	SuiteProfileCatalog []routePolicyDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                             `json:"suite_profile_errors,omitempty"`
}

type routePolicyDiffSuiteProfileChange struct {
	Field string      `json:"field"`
	From  interface{} `json:"from"`
	To    interface{} `json:"to"`
}

type routePolicyDiffSuiteResolvedProfile struct {
	Name                                string   `json:"name"`
	Owner                               string   `json:"owner,omitempty"`
	Tags                                []string `json:"tags,omitempty"`
	Severity                            string   `json:"severity,omitempty"`
	SuiteProfiles                       []string `json:"suite_profiles,omitempty"`
	ResolvedSuiteProfiles               []string `json:"resolved_suite_profiles,omitempty"`
	FromPath                            string   `json:"from_path,omitempty"`
	FromMethod                          string   `json:"from_method,omitempty"`
	FromHeaders                         []string `json:"from_headers,omitempty"`
	FromBucketKey                       string   `json:"from_bucket_key,omitempty"`
	FromGraphQLOperation                string   `json:"from_graphql_operation,omitempty"`
	ToPath                              string   `json:"to_path,omitempty"`
	ToMethod                            string   `json:"to_method,omitempty"`
	ToHeaders                           []string `json:"to_headers,omitempty"`
	ToBucketKey                         string   `json:"to_bucket_key,omitempty"`
	ToGraphQLOperation                  string   `json:"to_graphql_operation,omitempty"`
	GateProfiles                        []string `json:"gate_profiles,omitempty"`
	FailOnChange                        bool     `json:"fail_on_change,omitempty"`
	FailOnGuardrailChange               bool     `json:"fail_on_guardrail_change,omitempty"`
	FailOnIdentityProjectionChange      bool     `json:"fail_on_identity_projection_change,omitempty"`
	FailOnGraphQLOperationChange        bool     `json:"fail_on_graphql_operation_change,omitempty"`
	FailOnUnmatchedGraphQLOperation     bool     `json:"fail_on_unmatched_graphql_operation,omitempty"`
	FailOnGraphQLOperationCatalogChange bool     `json:"fail_on_graphql_operation_catalog_change,omitempty"`
	FailOnPresetCatalogChange           bool     `json:"fail_on_preset_catalog_change,omitempty"`
	RequestPath                         string   `json:"request_path,omitempty"`
	WaiverUntil                         string   `json:"waiver_until,omitempty"`
	WaiverReason                        string   `json:"waiver_reason,omitempty"`
	WaiverBlockedReasons                []string `json:"waiver_blocked_reasons,omitempty"`
	Errors                              []string `json:"errors,omitempty"`
}

type routePolicyDiffSuiteProfileCatalogReport struct {
	Suite                       string                               `json:"suite,omitempty"`
	Total                       int                                  `json:"total"`
	ErrorCount                  int                                  `json:"error_count,omitempty"`
	Errors                      []string                             `json:"errors,omitempty"`
	DefinedSuiteProfiles        []string                             `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                             `json:"unused_suite_profiles,omitempty"`
	SuiteProfileSummary         []routePolicyDiffSuiteProfileSummary `json:"suite_profile_summary,omitempty"`
	SuiteProfileCatalog         []routePolicyDiffSuiteProfileCatalog `json:"suite_profile_catalog"`
	ProfiledSelectedCases       int                                  `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                  `json:"unprofiled_selected_cases,omitempty"`
	SuiteProfileCoveragePercent float64                              `json:"suite_profile_coverage_percent,omitempty"`
}

type routePolicyDiffSuiteCaseCatalog struct {
	Suite                       string                                 `json:"suite,omitempty"`
	Total                       int                                    `json:"total"`
	Selected                    int                                    `json:"selected"`
	Skipped                     int                                    `json:"skipped"`
	Validated                   int                                    `json:"validated,omitempty"`
	Errors                      int                                    `json:"errors,omitempty"`
	MetadataErrors              int                                    `json:"metadata_errors,omitempty"`
	SuiteProfileErrorCount      int                                    `json:"suite_profile_error_count,omitempty"`
	SuiteProfileErrors          []string                               `json:"suite_profile_errors,omitempty"`
	DefinedSuiteProfiles        []string                               `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                               `json:"unused_suite_profiles,omitempty"`
	DuplicateCaseCount          int                                    `json:"duplicate_case_count,omitempty"`
	DuplicateCaseNameCount      int                                    `json:"duplicate_case_name_count,omitempty"`
	DuplicateCaseNames          []string                               `json:"duplicate_case_names,omitempty"`
	ProfiledSelectedCases       int                                    `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                    `json:"unprofiled_selected_cases,omitempty"`
	UnprofiledSelectedCaseNames []string                               `json:"unprofiled_selected_case_names,omitempty"`
	SuiteProfileCoveragePercent float64                                `json:"suite_profile_coverage_percent,omitempty"`
	Cases                       []routePolicyDiffSuiteCaseCatalogEntry `json:"cases"`
	SuiteProfileCatalog         []routePolicyDiffSuiteProfileCatalog   `json:"suite_profile_catalog,omitempty"`
	StatusSummary               []routePolicyDiffSuiteStatusSummary    `json:"status_summary,omitempty"`
	OwnerSummary                []routePolicyDiffSuiteOwnerSummary     `json:"owner_summary,omitempty"`
	TagSummary                  []routePolicyDiffSuiteTagSummary       `json:"tag_summary,omitempty"`
	SeveritySummary             []routePolicyDiffSuiteSeveritySummary  `json:"severity_summary,omitempty"`
	SuiteProfileSummary         []routePolicyDiffSuiteProfileSummary   `json:"suite_profile_summary,omitempty"`
	WaiverSummary               []routePolicyDiffSuiteWaiverSummary    `json:"waiver_summary,omitempty"`
}

type routePolicyDiffSuiteCaseCatalogEntry struct {
	Name                                string   `json:"name"`
	Selected                            bool     `json:"selected"`
	Status                              string   `json:"status"`
	Reason                              string   `json:"reason,omitempty"`
	Owner                               string   `json:"owner,omitempty"`
	Tags                                []string `json:"tags,omitempty"`
	Severity                            string   `json:"severity,omitempty"`
	SuiteProfiles                       []string `json:"suite_profiles,omitempty"`
	FromPath                            string   `json:"from_path,omitempty"`
	FromMethod                          string   `json:"from_method,omitempty"`
	FromHeaders                         []string `json:"from_headers,omitempty"`
	FromBucketKey                       string   `json:"from_bucket_key,omitempty"`
	FromGraphQLOperation                string   `json:"from_graphql_operation,omitempty"`
	ToPath                              string   `json:"to_path,omitempty"`
	ToMethod                            string   `json:"to_method,omitempty"`
	ToHeaders                           []string `json:"to_headers,omitempty"`
	ToBucketKey                         string   `json:"to_bucket_key,omitempty"`
	ToGraphQLOperation                  string   `json:"to_graphql_operation,omitempty"`
	GateProfiles                        []string `json:"gate_profiles,omitempty"`
	FailOnChange                        bool     `json:"fail_on_change,omitempty"`
	FailOnGuardrailChange               bool     `json:"fail_on_guardrail_change,omitempty"`
	FailOnIdentityProjectionChange      bool     `json:"fail_on_identity_projection_change,omitempty"`
	FailOnGraphQLOperationChange        bool     `json:"fail_on_graphql_operation_change,omitempty"`
	FailOnUnmatchedGraphQLOperation     bool     `json:"fail_on_unmatched_graphql_operation,omitempty"`
	FailOnGraphQLOperationCatalogChange bool     `json:"fail_on_graphql_operation_catalog_change,omitempty"`
	FailOnPresetCatalogChange           bool     `json:"fail_on_preset_catalog_change,omitempty"`
	Path                                string   `json:"path,omitempty"`
	WaiverUntil                         string   `json:"waiver_until,omitempty"`
	WaiverExpiresAt                     string   `json:"waiver_expires_at,omitempty"`
	WaiverExpired                       bool     `json:"waiver_expired,omitempty"`
	WaiverExpiring                      bool     `json:"waiver_expiring,omitempty"`
	MetadataErrors                      []string `json:"metadata_errors,omitempty"`
	Error                               string   `json:"error,omitempty"`
}

type routePolicyDiffSuiteOptions struct {
	IncludeTags                     []string
	ExcludeTags                     []string
	IncludeSuiteProfiles            []string
	ExcludeSuiteProfiles            []string
	Owners                          []string
	MinSelected                     int
	FailOnExpiredWaiver             bool
	FailOnWarning                   bool
	FailOnSkipped                   bool
	FailOnUnusedSuiteProfile        bool
	FailOnUnusedBaseline            bool
	FailOnSuiteProfileError         bool
	FailOnDuplicateCaseName         bool
	MaxWarnings                     *int
	MaxWaivers                      *int
	MaxSkipped                      *int
	MinSuiteProfileCoverage         *int
	FailOnWaiverExpiringWithin      time.Duration
	FailOnWaiverExpiringWithinLabel string
	Baseline                        *routePolicyDiffSuiteBaseline
	RequireOwner                    bool
	RequireTag                      bool
	RequireSuiteProfile             bool
	RequireSuiteProfileOwner        bool
	RequireSuiteProfileTag          bool
	ValidateOnly                    bool
	StrictCI                        bool
	AdoptionCI                      bool
}

func initRoutePolicyDiffSuiteCmd(gatewayCmd *cobra.Command) {
	routePolicyDiffSuiteCmd := &cobra.Command{
		Use:   "route-policy-diff-suite",
		Short: "Run multiple route-policy-diff checks from a YAML or JSON suite",
		RunE: func(cmd *cobra.Command, args []string) error {
			writeSuiteTemplatePath := strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile)
			writeCIWorkflowTemplatePath := strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteCIWorkflowTemplateFile)
			writeCIWorkflowTemplateChanged := cmd.Flags().Changed("write-ci-workflow-template")
			if writeSuiteTemplatePath != "" && (writeCIWorkflowTemplateChanged || writeCIWorkflowTemplatePath != "") {
				return fmt.Errorf("--write-suite-template cannot be combined with --write-ci-workflow-template")
			}
			if writeSuiteTemplatePath != "" {
				if cmd.Flags().Changed("ci-workflow-preset") {
					return fmt.Errorf("--ci-workflow-preset cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-name") {
					return fmt.Errorf("--ci-workflow-name cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-run-name") {
					return fmt.Errorf("--ci-workflow-run-name cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-job-name") {
					return fmt.Errorf("--ci-workflow-job-name cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-branch") {
					return fmt.Errorf("--ci-workflow-branch cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-path") {
					return fmt.Errorf("--ci-workflow-path cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-manual-dispatch") {
					return fmt.Errorf("--ci-workflow-manual-dispatch cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-schedule") {
					return fmt.Errorf("--ci-workflow-schedule cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-runner") {
					return fmt.Errorf("--ci-workflow-runner cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-timeout-minutes") {
					return fmt.Errorf("--ci-workflow-timeout-minutes cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-environment") {
					return fmt.Errorf("--ci-workflow-environment cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-env") {
					return fmt.Errorf("--ci-workflow-env cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-secret-env") {
					return fmt.Errorf("--ci-workflow-secret-env cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-install-command") {
					return fmt.Errorf("--ci-workflow-install-command cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-baseline") {
					return fmt.Errorf("--ci-workflow-baseline cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-artifact-name") {
					return fmt.Errorf("--ci-workflow-artifact-name cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-artifact-retention-days") {
					return fmt.Errorf("--ci-workflow-artifact-retention-days cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-artifact-if-no-files-found") {
					return fmt.Errorf("--ci-workflow-artifact-if-no-files-found cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-concurrency-group") {
					return fmt.Errorf("--ci-workflow-concurrency-group cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-cancel-in-progress") {
					return fmt.Errorf("--ci-workflow-cancel-in-progress cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-skip-sarif-upload") {
					return fmt.Errorf("--ci-workflow-skip-sarif-upload cannot be combined with --write-suite-template")
				}
				for _, flagName := range routePolicyDiffSuiteCIWorkflowSelectorFlagNames() {
					if cmd.Flags().Changed(flagName) {
						return fmt.Errorf("--%s cannot be combined with --write-suite-template", flagName)
					}
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile) != "" {
					return fmt.Errorf("--write-suite-template cannot be combined with --write-effective-suite")
				}
				if gatewayRoutePolicyDiffSuiteExplainGateFailures {
					return fmt.Errorf("--write-suite-template cannot be combined with --explain-gate-failures")
				}
				if len(routePolicyDiffSuiteDiffProfileNamesRaw(gatewayRoutePolicyDiffSuiteDiffSuiteProfiles)) > 0 {
					return fmt.Errorf("--write-suite-template cannot be combined with --diff-suite-profiles")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSelection) != "" {
					return fmt.Errorf("--write-suite-template cannot be combined with --explain-selection")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCIPreset) != "" {
					return fmt.Errorf("--write-suite-template cannot be combined with --explain-ci-preset")
				}
				return writeRoutePolicyDiffSuiteTemplate(gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile, gatewayRoutePolicyDiffSuiteTemplateStyle)
			}
			if writeCIWorkflowTemplateChanged || writeCIWorkflowTemplatePath != "" {
				return runRoutePolicyDiffSuiteWriteCIWorkflowTemplate(cmd, writeCIWorkflowTemplatePath)
			}
			if cmd.Flags().Changed("ci-workflow-preset") {
				return fmt.Errorf("--ci-workflow-preset requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-name") {
				return fmt.Errorf("--ci-workflow-name requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-run-name") {
				return fmt.Errorf("--ci-workflow-run-name requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-job-name") {
				return fmt.Errorf("--ci-workflow-job-name requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-branch") {
				return fmt.Errorf("--ci-workflow-branch requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-path") {
				return fmt.Errorf("--ci-workflow-path requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-manual-dispatch") {
				return fmt.Errorf("--ci-workflow-manual-dispatch requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-schedule") {
				return fmt.Errorf("--ci-workflow-schedule requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-runner") {
				return fmt.Errorf("--ci-workflow-runner requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-timeout-minutes") {
				return fmt.Errorf("--ci-workflow-timeout-minutes requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-environment") {
				return fmt.Errorf("--ci-workflow-environment requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-env") {
				return fmt.Errorf("--ci-workflow-env requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-secret-env") {
				return fmt.Errorf("--ci-workflow-secret-env requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-install-command") {
				return fmt.Errorf("--ci-workflow-install-command requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-baseline") {
				return fmt.Errorf("--ci-workflow-baseline requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-artifact-name") {
				return fmt.Errorf("--ci-workflow-artifact-name requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-artifact-retention-days") {
				return fmt.Errorf("--ci-workflow-artifact-retention-days requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-artifact-if-no-files-found") {
				return fmt.Errorf("--ci-workflow-artifact-if-no-files-found requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-concurrency-group") {
				return fmt.Errorf("--ci-workflow-concurrency-group requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-cancel-in-progress") {
				return fmt.Errorf("--ci-workflow-cancel-in-progress requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-skip-sarif-upload") {
				return fmt.Errorf("--ci-workflow-skip-sarif-upload requires --write-ci-workflow-template")
			}
			for _, flagName := range routePolicyDiffSuiteCIWorkflowSelectorFlagNames() {
				if cmd.Flags().Changed(flagName) {
					return fmt.Errorf("--%s requires --write-ci-workflow-template", flagName)
				}
			}
			explainCIPreset := strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCIPreset)
			if explainCIPreset != "" {
				return runRoutePolicyDiffSuiteExplainCIPreset(cmd, explainCIPreset)
			}
			if cmd.Flags().Changed("template-style") {
				return fmt.Errorf("--template-style requires --write-suite-template")
			}
			suitePath := strings.TrimSpace(gatewayRoutePolicyDiffSuiteFile)
			if suitePath == "" {
				return fmt.Errorf("--file is required")
			}
			if gatewayRoutePolicyDiffSuiteStrictCI && gatewayRoutePolicyDiffSuiteAdoptionCI {
				return fmt.Errorf("--strict-ci cannot be combined with --adoption-ci")
			}
			applyRoutePolicyDiffSuiteStrictCIDefaults(cmd)
			applyRoutePolicyDiffSuiteAdoptionCIDefaults(cmd)
			if gatewayRoutePolicyDiffSuiteMinSelected < 0 {
				return fmt.Errorf("--min-selected must be zero or greater")
			}
			if gatewayRoutePolicyDiffSuiteMaxWarnings < -1 {
				return fmt.Errorf("--max-warnings must be -1 or greater")
			}
			if gatewayRoutePolicyDiffSuiteMaxWaivers < -1 {
				return fmt.Errorf("--max-waivers must be -1 or greater")
			}
			if gatewayRoutePolicyDiffSuiteMaxSkipped < -1 {
				return fmt.Errorf("--max-skipped must be -1 or greater")
			}
			if gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage < -1 || gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage > 100 {
				return fmt.Errorf("--min-suite-profile-coverage must be between 0 and 100, or -1 to disable")
			}
			waiverExpiringWithin, err := parseRoutePolicyDiffSuiteWaiverExpiringWithin(gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin)
			if err != nil {
				return err
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin) != "" && waiverExpiringWithin <= 0 {
				return fmt.Errorf("--fail-on-waiver-expiring-within must be greater than zero")
			}
			reportFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(gatewayRoutePolicyDiffSuiteReportFormat)
			if err != nil {
				return err
			}
			explainCase := strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCase)
			explainSelection := strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSelection)
			explainSuiteProfile := strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSuiteProfile)
			explainGateFailures := gatewayRoutePolicyDiffSuiteExplainGateFailures
			listCases := gatewayRoutePolicyDiffSuiteListCases
			listSuiteProfiles := gatewayRoutePolicyDiffSuiteListSuiteProfiles
			writeEffectiveSuite := strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile)
			diffSuiteProfiles, err := routePolicyDiffSuiteDiffProfileNames(gatewayRoutePolicyDiffSuiteDiffSuiteProfiles)
			if err != nil {
				return err
			}
			diffSuiteProfile := len(diffSuiteProfiles) > 0
			if listCases && explainCase != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-case")
			}
			if listCases && explainSelection != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-selection")
			}
			if listCases && explainSuiteProfile != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-suite-profile")
			}
			if listCases && listSuiteProfiles {
				return fmt.Errorf("--list-cases cannot be combined with --list-suite-profiles")
			}
			if listSuiteProfiles && explainCase != "" {
				return fmt.Errorf("--list-suite-profiles cannot be combined with --explain-case")
			}
			if listSuiteProfiles && explainSelection != "" {
				return fmt.Errorf("--list-suite-profiles cannot be combined with --explain-selection")
			}
			if listSuiteProfiles && explainSuiteProfile != "" {
				return fmt.Errorf("--list-suite-profiles cannot be combined with --explain-suite-profile")
			}
			if explainCase != "" && explainSuiteProfile != "" {
				return fmt.Errorf("--explain-case cannot be combined with --explain-suite-profile")
			}
			if explainCase != "" && explainSelection != "" {
				return fmt.Errorf("--explain-case cannot be combined with --explain-selection")
			}
			if explainSelection != "" && explainSuiteProfile != "" {
				return fmt.Errorf("--explain-selection cannot be combined with --explain-suite-profile")
			}
			if explainGateFailures {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-gate-failures supports --format json or markdown")
				}
				if explainCase != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --explain-case")
				}
				if explainSelection != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --explain-selection")
				}
				if explainSuiteProfile != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --explain-suite-profile")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --write-baseline")
				}
			}
			if diffSuiteProfile {
				if explainCase != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --explain-case")
				}
				if explainSelection != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --explain-selection")
				}
				if explainSuiteProfile != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --explain-suite-profile")
				}
				if explainGateFailures {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --explain-gate-failures")
				}
				if listCases {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --list-cases")
				}
				if listSuiteProfiles {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --list-suite-profiles")
				}
				if writeEffectiveSuite != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --write-effective-suite")
				}
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--diff-suite-profiles supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--diff-suite-profiles cannot be combined with --write-baseline")
				}
			}
			if writeEffectiveSuite != "" {
				if explainCase != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-case")
				}
				if explainSelection != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-selection")
				}
				if explainSuiteProfile != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-suite-profile")
				}
				if explainGateFailures {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-gate-failures")
				}
				if listCases {
					return fmt.Errorf("--write-effective-suite cannot be combined with --list-cases")
				}
				if listSuiteProfiles {
					return fmt.Errorf("--write-effective-suite cannot be combined with --list-suite-profiles")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --write-baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteOutput) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --output")
				}
				if writeEffectiveSuite == suitePath {
					return fmt.Errorf("--file and --write-effective-suite must use different paths")
				}
			}
			if explainCase != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-case supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-case cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-case cannot be combined with --write-baseline")
				}
			}
			if explainSelection != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-selection supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-selection cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-selection cannot be combined with --write-baseline")
				}
			}
			if explainSuiteProfile != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-suite-profile supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-suite-profile cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-suite-profile cannot be combined with --write-baseline")
				}
			}
			if listSuiteProfiles {
				if explainGateFailures {
					return fmt.Errorf("--list-suite-profiles cannot be combined with --explain-gate-failures")
				}
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--list-suite-profiles supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--list-suite-profiles cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--list-suite-profiles cannot be combined with --write-baseline")
				}
			}
			if listCases {
				if explainGateFailures {
					return fmt.Errorf("--list-cases cannot be combined with --explain-gate-failures")
				}
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--list-cases supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--list-cases cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--list-cases cannot be combined with --write-baseline")
				}
			}
			if strings.TrimSpace(gatewayRoutePolicyDiffSuiteOutput) != "" && strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" && strings.TrimSpace(gatewayRoutePolicyDiffSuiteOutput) == strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) {
				return fmt.Errorf("--output and --write-baseline must use different paths")
			}
			if gatewayRoutePolicyDiffSuiteValidateOnly && strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
				return fmt.Errorf("--validate-only cannot be combined with --baseline")
			}
			if gatewayRoutePolicyDiffSuiteValidateOnly && strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
				return fmt.Errorf("--validate-only cannot be combined with --write-baseline")
			}
			var baseline *routePolicyDiffSuiteBaseline
			if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
				loadedBaseline, err := loadRoutePolicyDiffSuiteBaseline(gatewayRoutePolicyDiffSuiteBaselineFile)
				if err != nil {
					return err
				}
				baseline = &loadedBaseline
			}
			manifest, err := loadRoutePolicyDiffSuiteManifest(suitePath)
			if err != nil {
				return err
			}
			options := routePolicyDiffSuiteOptions{
				IncludeTags:                     gatewayRoutePolicyDiffSuiteIncludeTags,
				ExcludeTags:                     gatewayRoutePolicyDiffSuiteExcludeTags,
				IncludeSuiteProfiles:            gatewayRoutePolicyDiffSuiteIncludeSuiteProfiles,
				ExcludeSuiteProfiles:            gatewayRoutePolicyDiffSuiteExcludeSuiteProfiles,
				Owners:                          gatewayRoutePolicyDiffSuiteOwners,
				MinSelected:                     gatewayRoutePolicyDiffSuiteMinSelected,
				FailOnExpiredWaiver:             gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver,
				FailOnWarning:                   gatewayRoutePolicyDiffSuiteFailOnWarning,
				FailOnSkipped:                   gatewayRoutePolicyDiffSuiteFailOnSkipped,
				FailOnUnusedSuiteProfile:        gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile,
				FailOnUnusedBaseline:            gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline,
				FailOnSuiteProfileError:         gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError,
				FailOnDuplicateCaseName:         gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName,
				FailOnWaiverExpiringWithin:      waiverExpiringWithin,
				FailOnWaiverExpiringWithinLabel: strings.TrimSpace(gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin),
				Baseline:                        baseline,
				RequireOwner:                    gatewayRoutePolicyDiffSuiteRequireOwner,
				RequireTag:                      gatewayRoutePolicyDiffSuiteRequireTag,
				RequireSuiteProfile:             gatewayRoutePolicyDiffSuiteRequireSuiteProfile,
				RequireSuiteProfileOwner:        gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner,
				RequireSuiteProfileTag:          gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag,
				ValidateOnly:                    gatewayRoutePolicyDiffSuiteValidateOnly || explainCase != "" || explainSelection != "" || explainSuiteProfile != "" || diffSuiteProfile || listCases || listSuiteProfiles || writeEffectiveSuite != "",
				StrictCI:                        gatewayRoutePolicyDiffSuiteStrictCI,
				AdoptionCI:                      gatewayRoutePolicyDiffSuiteAdoptionCI,
			}
			if gatewayRoutePolicyDiffSuiteMaxWarnings >= 0 {
				options.MaxWarnings = &gatewayRoutePolicyDiffSuiteMaxWarnings
			}
			if gatewayRoutePolicyDiffSuiteMaxWaivers >= 0 {
				options.MaxWaivers = &gatewayRoutePolicyDiffSuiteMaxWaivers
			}
			if gatewayRoutePolicyDiffSuiteMaxSkipped >= 0 {
				options.MaxSkipped = &gatewayRoutePolicyDiffSuiteMaxSkipped
			}
			if gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage >= 0 {
				options.MinSuiteProfileCoverage = &gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage
			}
			report := runRoutePolicyDiffSuiteWithOptions(manifest, doRoutePolicyDiffSuiteRequest, options)
			if writeEffectiveSuite != "" {
				if err := routePolicyDiffSuiteEffectiveManifestWritableError(report); err != nil {
					return err
				}
				effectiveManifest := routePolicyDiffSuiteEffectiveManifestFromReport(report)
				return writeRoutePolicyDiffSuiteEffectiveManifest(writeEffectiveSuite, effectiveManifest)
			}
			if diffSuiteProfile {
				diff, err := routePolicyDiffSuiteDiffProfiles(manifest, report, diffSuiteProfiles[0], diffSuiteProfiles[1], options)
				if err != nil {
					return err
				}
				out, err := formatRoutePolicyDiffSuiteProfileDiff(diff, reportFormat)
				if err != nil {
					return err
				}
				return emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput)
			}
			if explainSelection != "" {
				explain, err := routePolicyDiffSuiteExplainSelectionFromReport(report, explainSelection, options)
				if err != nil {
					return err
				}
				out, err := formatRoutePolicyDiffSuiteSelectionExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput)
			}
			if explainCase != "" {
				explain, err := routePolicyDiffSuiteExplainCaseFromReport(report, explainCase)
				if err != nil {
					return err
				}
				out, err := formatRoutePolicyDiffSuiteCaseExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput)
			}
			if explainSuiteProfile != "" {
				explain, err := routePolicyDiffSuiteExplainProfile(manifest, report, explainSuiteProfile, options)
				if err != nil {
					return err
				}
				out, err := formatRoutePolicyDiffSuiteProfileExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput)
			}
			var out []byte
			if explainGateFailures {
				explain := routePolicyDiffSuiteExplainGateFailuresFromReport(report)
				out, err = formatRoutePolicyDiffSuiteGateFailureExplain(explain, reportFormat)
				if err != nil {
					return err
				}
			} else if listSuiteProfiles {
				out, err = formatRoutePolicyDiffSuiteProfileCatalogReport(report, reportFormat)
				if err != nil {
					return err
				}
			} else if listCases {
				out, err = formatRoutePolicyDiffSuiteCaseCatalog(report, reportFormat)
				if err != nil {
					return err
				}
			} else {
				if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
					baseline := routePolicyDiffSuiteBaselineFromReportAt(report, time.Now().UTC())
					if err := writeRoutePolicyDiffSuiteBaseline(gatewayRoutePolicyDiffSuiteWriteBaselineFile, baseline); err != nil {
						return err
					}
				}
				out, err = formatRoutePolicyDiffSuiteReport(report, reportFormat)
				if err != nil {
					return err
				}
			}
			if err := emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput); err != nil {
				return err
			}
			if routePolicyDiffSuiteSuiteProfileErrorGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d suite profile catalog error(s)\n", report.SuiteProfileErrorCount)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if report.Errors > 0 {
				return fmt.Errorf("route-policy-diff-suite completed with %d error(s)", report.Errors)
			}
			if err := routePolicyDiffSuiteMinSelectedError(report); err != nil {
				return err
			}
			if routePolicyDiffSuiteUnusedSuiteProfileGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d unused suite profile(s)\n", len(report.UnusedSuiteProfiles))
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteUnusedBaselineGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d unused baseline case(s)\n", report.UnusedBaselineCount)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteDuplicateCaseNameGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d duplicate case name(s): %s\n", report.DuplicateCaseNameCount, strings.Join(report.DuplicateCaseNames, ", "))
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteProfileCoverageGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite suite profile coverage %.2f%% is below --min-suite-profile-coverage %d\n", report.SuiteProfileCoveragePercent, *report.MinSuiteProfileCoverage)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d expired waiver(s)\n", report.ExpiredWaivers)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d waiver(s) expiring within %s\n", report.ExpiringWaivers, report.FailOnWaiverExpiringWithin)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteWarningGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d warning(s)\n", report.Warned)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteWarningBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d warning(s), above --max-warnings %d\n", report.Warned, *report.MaxWarnings)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteWaiverBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d active waiver(s), above --max-waivers %d\n", report.Waived, *report.MaxWaivers)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteSkippedGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d skipped case(s)\n", report.Skipped)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if routePolicyDiffSuiteSkippedBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d skipped case(s), above --max-skipped %d\n", report.Skipped, *report.MaxSkipped)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if report.Blocked > 0 {
				return cliExitError{Code: routePolicyGateExitCode}
			}
			return nil
		},
	}
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteFile, "file", "", "YAML or JSON route-policy-diff suite manifest")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteIncludeTags, "include-tag", nil, "Run only suite cases with at least one matching tag; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteExcludeTags, "exclude-tag", nil, "Skip suite cases with a matching tag; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteIncludeSuiteProfiles, "include-suite-profile", nil, "Run only suite cases that resolved at least one matching suite profile; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteExcludeSuiteProfiles, "exclude-suite-profile", nil, "Skip suite cases that resolved a matching suite profile; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteOwners, "owner", nil, "Run only suite cases owned by this owner/team; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteMinSelected, "min-selected", 0, "Fail when fewer than this many cases are selected after filters")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver, "fail-on-expired-waiver", false, "Exit with the route-policy gate code when any selected case has an expired waiver")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnWarning, "fail-on-warning", false, "Exit with the route-policy gate code when any selected case reports warning status")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnSkipped, "fail-on-skipped", false, "Exit with the route-policy gate code when any suite case is skipped after filters")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile, "fail-on-unused-suite-profile", false, "Exit with the route-policy gate code when the manifest defines suite profiles that no case resolves")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline, "fail-on-unused-baseline", false, "Exit with the route-policy gate code when the supplied baseline contains findings unused by the current run")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError, "fail-on-suite-profile-error", false, "Exit with the route-policy gate code when the full suite profile catalog has invalid references, cycles, duplicate names, or empty names")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName, "fail-on-duplicate-case-name", false, "Exit with the route-policy gate code when selected or skipped suite cases resolve duplicate names")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteMaxWarnings, "max-warnings", -1, "Exit with the route-policy gate code when selected warning cases exceed this budget; -1 disables the budget")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteMaxWaivers, "max-waivers", -1, "Exit with the route-policy gate code when active waiver cases exceed this budget; -1 disables the budget")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteMaxSkipped, "max-skipped", -1, "Exit with the route-policy gate code when skipped suite cases exceed this budget; -1 disables the budget")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage, "min-suite-profile-coverage", -1, "Exit with the route-policy gate code when selected cases with suite profiles fall below this percentage; -1 disables the gate")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin, "fail-on-waiver-expiring-within", "", "Exit with the route-policy gate code when active selected waivers expire within this duration, for example 168h or 7d")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteReportFormat, "format", "json", "Report format: json, junit, sarif, or markdown")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteOutput, "output", "", "Write the suite report to this path instead of stdout; use - for stdout")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteBaselineFile, "baseline", "", "Read a route-policy-diff-suite baseline and mark matching blocked or warned findings as baselined")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteWriteBaselineFile, "write-baseline", "", "Write current blocked and warned findings to a baseline file")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteWriteSuiteTemplateFile, "write-suite-template", "", "Write a starter route-policy-diff suite manifest to this path and exit; use - for stdout")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile, "write-effective-suite", "", "Write selected resolved suite cases to a standalone YAML manifest and exit without calling the gateway API; use - for stdout")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteTemplateStyle, "template-style", "governed", "Suite template style for --write-suite-template: minimal, governed, or migration")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteWriteCIWorkflowTemplateFile, "write-ci-workflow-template", "", "Write a starter GitHub Actions workflow for this suite command to this path and exit; use - for stdout")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowPreset, "ci-workflow-preset", "adoption", "CI preset for --write-ci-workflow-template: adoption or strict")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowName, "ci-workflow-name", "", "GitHub Actions workflow name to embed in generated route-policy suite workflow")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowRunName, "ci-workflow-run-name", "", "GitHub Actions run-name to embed in generated route-policy suite workflow")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowJobName, "ci-workflow-job-name", "", "GitHub Actions job display name to embed in generated route-policy suite workflow")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowBranches, "ci-workflow-branch", nil, "GitHub Actions trigger branch to embed in generated route-policy suite workflow; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowPaths, "ci-workflow-path", nil, "GitHub Actions trigger path to embed in generated route-policy suite workflow; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteCIWorkflowManualDispatch, "ci-workflow-manual-dispatch", false, "Embed workflow_dispatch in generated route-policy suite workflow triggers")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowSchedules, "ci-workflow-schedule", nil, "GitHub Actions cron schedule to embed in generated route-policy suite workflow; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowRunner, "ci-workflow-runner", "", "GitHub Actions runner label to embed in generated route-policy suite workflow; empty uses ubuntu-latest")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteCIWorkflowTimeoutMinutes, "ci-workflow-timeout-minutes", 0, "Job timeout minutes to embed in generated route-policy suite workflow; 0 uses GitHub defaults")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowEnvironment, "ci-workflow-environment", "", "GitHub Actions protected environment name to attach to the generated route-policy suite job")
	routePolicyDiffSuiteCmd.Flags().StringArrayVar(&gatewayRoutePolicyDiffSuiteCIWorkflowEnv, "ci-workflow-env", nil, "Job-level GitHub Actions environment variable to embed as KEY=VALUE; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringArrayVar(&gatewayRoutePolicyDiffSuiteCIWorkflowSecretEnv, "ci-workflow-secret-env", nil, "Job-level GitHub Actions secret-backed environment variable to embed as KEY=SECRET_NAME; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowInstallCommand, "ci-workflow-install-command", "", "Command block to embed in --write-ci-workflow-template before the generated workflow verifies iket is available")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowBaselineFile, "ci-workflow-baseline", "", "Baseline file path to embed in generated route-policy suite workflow run steps")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowArtifactName, "ci-workflow-artifact-name", "", "Artifact name to embed in generated route-policy suite workflow report upload step")
	routePolicyDiffSuiteCmd.Flags().IntVar(&gatewayRoutePolicyDiffSuiteCIWorkflowArtifactRetentionDays, "ci-workflow-artifact-retention-days", 0, "Artifact retention days to embed in generated route-policy suite workflow report upload step; 0 uses repository defaults")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound, "ci-workflow-artifact-if-no-files-found", "", "GitHub artifact upload behavior when report files are missing: warn, error, or ignore; empty uses action defaults")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteCIWorkflowConcurrencyGroup, "ci-workflow-concurrency-group", "", "GitHub Actions concurrency group to embed in generated route-policy suite workflow; empty disables concurrency unless --ci-workflow-cancel-in-progress is set")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteCIWorkflowCancelInProgress, "ci-workflow-cancel-in-progress", false, "Embed cancel-in-progress: true in generated route-policy suite workflow concurrency settings")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteCIWorkflowSkipSARIFUpload, "ci-workflow-skip-sarif-upload", false, "Omit GitHub code-scanning SARIF upload permissions and step from generated route-policy suite workflow")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowIncludeTags, "ci-workflow-include-tag", nil, "Embed --include-tag in generated route-policy suite workflow run steps; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowExcludeTags, "ci-workflow-exclude-tag", nil, "Embed --exclude-tag in generated route-policy suite workflow run steps; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowOwners, "ci-workflow-owner", nil, "Embed --owner in generated route-policy suite workflow run steps; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowIncludeSuiteProfiles, "ci-workflow-include-suite-profile", nil, "Embed --include-suite-profile in generated route-policy suite workflow run steps; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteCIWorkflowExcludeSuiteProfiles, "ci-workflow-exclude-suite-profile", nil, "Embed --exclude-suite-profile in generated route-policy suite workflow run steps; repeat as needed")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteExplainCIPreset, "explain-ci-preset", "", "Explain strict or adoption CI preset defaults without requiring a suite file")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteExplainGateFailures, "explain-gate-failures", false, "Emit structured gate failure remediation details as JSON or Markdown")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteExplainSelection, "explain-selection", "", "Explain why one resolved suite case is selected or skipped after filters without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteExplainCase, "explain-case", "", "Explain one resolved suite case after defaults and suite profiles are applied without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().StringVar(&gatewayRoutePolicyDiffSuiteExplainSuiteProfile, "explain-suite-profile", "", "Explain one resolved suite profile after profile composition without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().StringSliceVar(&gatewayRoutePolicyDiffSuiteDiffSuiteProfiles, "diff-suite-profiles", nil, "Compare two resolved suite profiles without calling the gateway API; pass from,to")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteListCases, "list-cases", false, "List resolved suite cases after filters and profile composition without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteListSuiteProfiles, "list-suite-profiles", false, "List resolved suite profiles and catalog errors without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteRequireOwner, "require-owner", false, "Fail selected suite cases without an owner after defaults are applied")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteRequireTag, "require-tag", false, "Fail selected suite cases without at least one tag after defaults are applied")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteRequireSuiteProfile, "require-suite-profile", false, "Fail selected suite cases without at least one resolved suite profile")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner, "require-suite-profile-owner", false, "Fail when any defined suite profile lacks a resolved owner after profile composition")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag, "require-suite-profile-tag", false, "Fail when any defined suite profile lacks at least one resolved tag after profile composition")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteValidateOnly, "validate-only", false, "Validate suite manifest filters, profiles, metadata, selectors, and waivers without calling the gateway API")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteStrictCI, "strict-ci", false, "Apply strict CI defaults for common suite governance gates while honoring explicitly supplied flag values")
	routePolicyDiffSuiteCmd.Flags().BoolVar(&gatewayRoutePolicyDiffSuiteAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for selection, ownership, catalog, duplicate-name, stale-baseline, and waiver-expiry gates")
	gatewayCmd.AddCommand(routePolicyDiffSuiteCmd)
}

type routePolicyDiffSuiteCIWorkflowTemplateOptions struct {
	PresetName             string
	WorkflowName           string
	RunName                string
	JobName                string
	SuitePath              string
	TriggerBranches        []string
	TriggerPaths           []string
	ManualDispatch         bool
	Schedules              []string
	Runner                 string
	TimeoutMinutes         int
	Environment            string
	Env                    []string
	SecretEnv              []string
	InstallCommand         string
	BaselinePath           string
	ArtifactName           string
	ArtifactRetentionDays  int
	ArtifactIfNoFilesFound string
	ConcurrencyGroup       string
	CancelInProgress       bool
	SkipSARIFUpload        bool
	IncludeTags            []string
	ExcludeTags            []string
	Owners                 []string
	IncludeSuiteProfiles   []string
	ExcludeSuiteProfiles   []string
}

func runRoutePolicyDiffSuiteWriteCIWorkflowTemplate(cmd *cobra.Command, path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("--write-ci-workflow-template requires a path or -")
	}
	if cmd != nil && cmd.Flags().Changed("template-style") {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --template-style")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteOutput) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --output")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --write-effective-suite")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --baseline")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --write-baseline")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCase) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-case")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSelection) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-selection")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSuiteProfile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-suite-profile")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCIPreset) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-ci-preset")
	}
	if gatewayRoutePolicyDiffSuiteExplainGateFailures {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-gate-failures")
	}
	if len(routePolicyDiffSuiteDiffProfileNamesRaw(gatewayRoutePolicyDiffSuiteDiffSuiteProfiles)) > 0 {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --diff-suite-profiles")
	}
	if gatewayRoutePolicyDiffSuiteListCases {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --list-cases")
	}
	if gatewayRoutePolicyDiffSuiteListSuiteProfiles {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --list-suite-profiles")
	}
	if gatewayRoutePolicyDiffSuiteValidateOnly {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --validate-only")
	}
	if gatewayRoutePolicyDiffSuiteStrictCI {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --strict-ci")
	}
	if gatewayRoutePolicyDiffSuiteAdoptionCI {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --adoption-ci")
	}
	presetName, err := normalizeRoutePolicyDiffSuiteCIWorkflowPreset(gatewayRoutePolicyDiffSuiteCIWorkflowPreset)
	if err != nil {
		return err
	}
	options := routePolicyDiffSuiteCIWorkflowTemplateOptions{
		PresetName:             presetName,
		WorkflowName:           gatewayRoutePolicyDiffSuiteCIWorkflowName,
		RunName:                gatewayRoutePolicyDiffSuiteCIWorkflowRunName,
		JobName:                gatewayRoutePolicyDiffSuiteCIWorkflowJobName,
		SuitePath:              gatewayRoutePolicyDiffSuiteFile,
		TriggerBranches:        gatewayRoutePolicyDiffSuiteCIWorkflowBranches,
		TriggerPaths:           gatewayRoutePolicyDiffSuiteCIWorkflowPaths,
		ManualDispatch:         gatewayRoutePolicyDiffSuiteCIWorkflowManualDispatch,
		Schedules:              gatewayRoutePolicyDiffSuiteCIWorkflowSchedules,
		Runner:                 gatewayRoutePolicyDiffSuiteCIWorkflowRunner,
		TimeoutMinutes:         gatewayRoutePolicyDiffSuiteCIWorkflowTimeoutMinutes,
		Environment:            gatewayRoutePolicyDiffSuiteCIWorkflowEnvironment,
		Env:                    gatewayRoutePolicyDiffSuiteCIWorkflowEnv,
		SecretEnv:              gatewayRoutePolicyDiffSuiteCIWorkflowSecretEnv,
		InstallCommand:         gatewayRoutePolicyDiffSuiteCIWorkflowInstallCommand,
		BaselinePath:           gatewayRoutePolicyDiffSuiteCIWorkflowBaselineFile,
		ArtifactName:           gatewayRoutePolicyDiffSuiteCIWorkflowArtifactName,
		ArtifactRetentionDays:  gatewayRoutePolicyDiffSuiteCIWorkflowArtifactRetentionDays,
		ArtifactIfNoFilesFound: gatewayRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound,
		ConcurrencyGroup:       gatewayRoutePolicyDiffSuiteCIWorkflowConcurrencyGroup,
		CancelInProgress:       gatewayRoutePolicyDiffSuiteCIWorkflowCancelInProgress,
		SkipSARIFUpload:        gatewayRoutePolicyDiffSuiteCIWorkflowSkipSARIFUpload,
		IncludeTags:            gatewayRoutePolicyDiffSuiteCIWorkflowIncludeTags,
		ExcludeTags:            gatewayRoutePolicyDiffSuiteCIWorkflowExcludeTags,
		Owners:                 gatewayRoutePolicyDiffSuiteCIWorkflowOwners,
		IncludeSuiteProfiles:   gatewayRoutePolicyDiffSuiteCIWorkflowIncludeSuiteProfiles,
		ExcludeSuiteProfiles:   gatewayRoutePolicyDiffSuiteCIWorkflowExcludeSuiteProfiles,
	}
	return writeRoutePolicyDiffSuiteCIWorkflowTemplate(path, options)
}

func normalizeRoutePolicyDiffSuiteCIWorkflowPreset(presetName string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(presetName)) {
	case "", "adoption", "adoption-ci":
		return "adoption", nil
	case "strict", "strict-ci":
		return "strict", nil
	default:
		return "", fmt.Errorf("unsupported --ci-workflow-preset %q; choose adoption or strict", strings.TrimSpace(presetName))
	}
}

func normalizeRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return "", nil
	case "warn", "error", "ignore":
		return strings.ToLower(strings.TrimSpace(value)), nil
	default:
		return "", fmt.Errorf("--ci-workflow-artifact-if-no-files-found must be warn, error, or ignore")
	}
}

type routePolicyDiffSuiteCIWorkflowEnvEntry struct {
	Key   string
	Value string
}

func routePolicyDiffSuiteCIWorkflowEnvEntries(values []string, secretValues []string) ([]routePolicyDiffSuiteCIWorkflowEnvEntry, error) {
	var entries []routePolicyDiffSuiteCIWorkflowEnvEntry
	seen := map[string]struct{}{}
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, fmt.Errorf("--ci-workflow-env must be KEY=VALUE")
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !routePolicyDiffSuiteCIWorkflowEnvNameValid(key) {
			return nil, fmt.Errorf("--ci-workflow-env key %q must start with a letter or underscore and contain only letters, numbers, and underscores", key)
		}
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("duplicate CI workflow env key %q", key)
		}
		seen[key] = struct{}{}
		entries = append(entries, routePolicyDiffSuiteCIWorkflowEnvEntry{
			Key:   key,
			Value: value,
		})
	}
	for _, raw := range secretValues {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key, secretName, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, fmt.Errorf("--ci-workflow-secret-env must be KEY=SECRET_NAME")
		}
		key = strings.TrimSpace(key)
		secretName = strings.TrimSpace(secretName)
		if !routePolicyDiffSuiteCIWorkflowEnvNameValid(key) {
			return nil, fmt.Errorf("--ci-workflow-secret-env key %q must start with a letter or underscore and contain only letters, numbers, and underscores", key)
		}
		if !routePolicyDiffSuiteCIWorkflowEnvNameValid(secretName) {
			return nil, fmt.Errorf("--ci-workflow-secret-env secret name %q must start with a letter or underscore and contain only letters, numbers, and underscores", secretName)
		}
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("duplicate CI workflow env key %q", key)
		}
		seen[key] = struct{}{}
		entries = append(entries, routePolicyDiffSuiteCIWorkflowEnvEntry{
			Key:   key,
			Value: fmt.Sprintf("${{ secrets.%s }}", secretName),
		})
	}
	return entries, nil
}

func routePolicyDiffSuiteCIWorkflowEnvNameValid(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '_' || index > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

func writeRoutePolicyDiffSuiteCIWorkflowTemplate(path string, options routePolicyDiffSuiteCIWorkflowTemplateOptions) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("--write-ci-workflow-template requires a path or -")
	}
	data, err := formatRoutePolicyDiffSuiteCIWorkflowTemplate(options)
	if err != nil {
		return err
	}
	if trimmed == "-" {
		printResponse(data)
		return nil
	}
	if err := os.WriteFile(trimmed, data, 0o644); err != nil {
		return fmt.Errorf("failed to write route-policy-diff-suite CI workflow template: %w", err)
	}
	return nil
}

func formatRoutePolicyDiffSuiteCIWorkflowTemplate(options routePolicyDiffSuiteCIWorkflowTemplateOptions) ([]byte, error) {
	normalizedPreset, err := normalizeRoutePolicyDiffSuiteCIWorkflowPreset(options.PresetName)
	if err != nil {
		return nil, err
	}
	trimmedSuitePath := strings.TrimSpace(options.SuitePath)
	if trimmedSuitePath == "" {
		trimmedSuitePath = "route-policy-suite.yaml"
	}
	workflowName := strings.TrimSpace(options.WorkflowName)
	if workflowName == "" {
		workflowName = "Iket Route Policy Diff Suite"
	}
	runName := strings.TrimSpace(options.RunName)
	jobName := strings.TrimSpace(options.JobName)
	if jobName == "" {
		jobName = fmt.Sprintf("Route policy diff suite (%s)", normalizedPreset)
	}
	runner := strings.TrimSpace(options.Runner)
	if runner == "" {
		runner = "ubuntu-latest"
	}
	if options.TimeoutMinutes < 0 {
		return nil, fmt.Errorf("--ci-workflow-timeout-minutes must be greater than or equal to 0")
	}
	environment := strings.TrimSpace(options.Environment)
	envEntries, err := routePolicyDiffSuiteCIWorkflowEnvEntries(options.Env, options.SecretEnv)
	if err != nil {
		return nil, err
	}
	presetFlag := "--adoption-ci"
	if normalizedPreset == "strict" {
		presetFlag = "--strict-ci"
	}
	triggerBranches := routePolicyDiffSuiteNonEmptyStrings(options.TriggerBranches)
	pushBranches := append([]string(nil), triggerBranches...)
	if len(pushBranches) == 0 {
		pushBranches = []string{"main"}
	}
	triggerPaths := routePolicyDiffSuiteNonEmptyStrings(options.TriggerPaths)
	schedules := routePolicyDiffSuiteNonEmptyStrings(options.Schedules)
	quotedSuitePath := routePolicyDiffSuiteShellQuote(trimmedSuitePath)
	trimmedBaselinePath := strings.TrimSpace(options.BaselinePath)
	quotedBaselinePath := ""
	if trimmedBaselinePath != "" {
		quotedBaselinePath = routePolicyDiffSuiteShellQuote(trimmedBaselinePath)
	}
	artifactName := strings.TrimSpace(options.ArtifactName)
	if artifactName == "" {
		artifactName = "iket-route-policy-diff-suite"
	}
	if options.ArtifactRetentionDays < 0 {
		return nil, fmt.Errorf("--ci-workflow-artifact-retention-days must be greater than or equal to 0")
	}
	artifactIfNoFilesFound, err := normalizeRoutePolicyDiffSuiteCIWorkflowArtifactIfNoFilesFound(options.ArtifactIfNoFilesFound)
	if err != nil {
		return nil, err
	}
	concurrencyGroup := strings.TrimSpace(options.ConcurrencyGroup)
	if concurrencyGroup == "" && options.CancelInProgress {
		concurrencyGroup = "${{ github.workflow }}-${{ github.ref }}"
	}
	selectorArgs := routePolicyDiffSuiteCIWorkflowSelectorArgs(options)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Generated by: iket gateway route-policy-diff-suite --write-ci-workflow-template\n")
	fmt.Fprintf(&builder, "name: %s\n", routePolicyDiffSuiteYAMLSingleQuote(workflowName))
	if runName != "" {
		fmt.Fprintf(&builder, "run-name: %s\n", routePolicyDiffSuiteYAMLSingleQuote(runName))
	}
	fmt.Fprintf(&builder, "\n")
	fmt.Fprintf(&builder, "on:\n")
	fmt.Fprintf(&builder, "  pull_request:\n")
	routePolicyDiffSuiteWriteCIWorkflowYAMLList(&builder, "    ", "branches", triggerBranches)
	routePolicyDiffSuiteWriteCIWorkflowYAMLList(&builder, "    ", "paths", triggerPaths)
	fmt.Fprintf(&builder, "  push:\n")
	routePolicyDiffSuiteWriteCIWorkflowYAMLList(&builder, "    ", "branches", pushBranches)
	routePolicyDiffSuiteWriteCIWorkflowYAMLList(&builder, "    ", "paths", triggerPaths)
	if options.ManualDispatch {
		fmt.Fprintf(&builder, "  workflow_dispatch:\n")
	}
	routePolicyDiffSuiteWriteCIWorkflowScheduleList(&builder, schedules)
	fmt.Fprintf(&builder, "\n")
	if concurrencyGroup != "" {
		fmt.Fprintf(&builder, "concurrency:\n")
		fmt.Fprintf(&builder, "  group: %s\n", routePolicyDiffSuiteYAMLSingleQuote(concurrencyGroup))
		if options.CancelInProgress {
			fmt.Fprintf(&builder, "  cancel-in-progress: true\n")
		}
		fmt.Fprintf(&builder, "\n")
	}
	fmt.Fprintf(&builder, "permissions:\n")
	fmt.Fprintf(&builder, "  contents: read\n")
	if !options.SkipSARIFUpload {
		fmt.Fprintf(&builder, "  security-events: write\n")
	}
	fmt.Fprintf(&builder, "\n")
	fmt.Fprintf(&builder, "jobs:\n")
	fmt.Fprintf(&builder, "  route-policy-diff-suite:\n")
	fmt.Fprintf(&builder, "    name: %s\n", routePolicyDiffSuiteYAMLSingleQuote(jobName))
	fmt.Fprintf(&builder, "    runs-on: %s\n", routePolicyDiffSuiteYAMLSingleQuote(runner))
	if environment != "" {
		fmt.Fprintf(&builder, "    environment: %s\n", routePolicyDiffSuiteYAMLSingleQuote(environment))
	}
	if options.TimeoutMinutes > 0 {
		fmt.Fprintf(&builder, "    timeout-minutes: %d\n", options.TimeoutMinutes)
	}
	if len(envEntries) > 0 {
		fmt.Fprintf(&builder, "    env:\n")
		for _, entry := range envEntries {
			fmt.Fprintf(&builder, "      %s: %s\n", entry.Key, routePolicyDiffSuiteYAMLSingleQuote(entry.Value))
		}
	}
	fmt.Fprintf(&builder, "    steps:\n")
	fmt.Fprintf(&builder, "      - name: Checkout\n")
	fmt.Fprintf(&builder, "        uses: actions/checkout@v4\n\n")
	fmt.Fprintf(&builder, "      - name: Install iket command\n")
	fmt.Fprintf(&builder, "        run: |\n")
	if strings.TrimSpace(options.InstallCommand) != "" {
		builder.WriteString(routePolicyDiffSuiteIndentWorkflowRunBlock(options.InstallCommand))
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"iket command was not found after --ci-workflow-install-command.\"\n")
	} else {
		fmt.Fprintf(&builder, "          # Replace this step with your team's Iket install command if iket is not preinstalled.\n")
		fmt.Fprintf(&builder, "          if ! command -v iket >/dev/null 2>&1; then\n")
		fmt.Fprintf(&builder, "            echo \"Install the iket command before enabling this workflow.\"\n")
	}
	fmt.Fprintf(&builder, "            exit 1\n")
	fmt.Fprintf(&builder, "          fi\n\n")
	fmt.Fprintf(&builder, "      - name: Explain CI preset\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --explain-ci-preset %s \\\n", normalizedPreset)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy-ci-preset.md\n\n")
	fmt.Fprintf(&builder, "      - name: List selected cases\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            --list-cases \\\n")
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy-cases.md\n\n")
	fmt.Fprintf(&builder, "      - name: Validate suite\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            --validate-only \\\n")
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy-validation.md\n\n")
	fmt.Fprintf(&builder, "      - name: Run suite SARIF\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	routePolicyDiffSuiteWriteCIWorkflowBaselineArg(&builder, quotedBaselinePath)
	fmt.Fprintf(&builder, "            --format sarif \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy.sarif\n\n")
	fmt.Fprintf(&builder, "      - name: Run suite JUnit\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	routePolicyDiffSuiteWriteCIWorkflowBaselineArg(&builder, quotedBaselinePath)
	fmt.Fprintf(&builder, "            --format junit \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy.junit.xml\n\n")
	fmt.Fprintf(&builder, "      - name: Explain gate failures\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	routePolicyDiffSuiteWriteCIWorkflowBaselineArg(&builder, quotedBaselinePath)
	fmt.Fprintf(&builder, "            --explain-gate-failures \\\n")
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy-gates.md\n\n")
	fmt.Fprintf(&builder, "      - name: Enforce suite gates\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway route-policy-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	routePolicyDiffSuiteWriteCIWorkflowArgs(&builder, selectorArgs)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	routePolicyDiffSuiteWriteCIWorkflowBaselineArg(&builder, quotedBaselinePath)
	fmt.Fprintf(&builder, "            --format json \\\n")
	fmt.Fprintf(&builder, "            --output iket-route-policy-final.json\n\n")
	fmt.Fprintf(&builder, "      - name: Publish job summary\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          {\n")
	fmt.Fprintf(&builder, "            echo \"## Iket route policy diff suite\"\n")
	fmt.Fprintf(&builder, "            echo\n")
	fmt.Fprintf(&builder, "            for report in \\\n")
	fmt.Fprintf(&builder, "              iket-route-policy-ci-preset.md \\\n")
	fmt.Fprintf(&builder, "              iket-route-policy-cases.md \\\n")
	fmt.Fprintf(&builder, "              iket-route-policy-validation.md \\\n")
	fmt.Fprintf(&builder, "              iket-route-policy-gates.md; do\n")
	fmt.Fprintf(&builder, "              if [ -f \"$report\" ]; then\n")
	fmt.Fprintf(&builder, "                echo\n")
	fmt.Fprintf(&builder, "                echo \"### $report\"\n")
	fmt.Fprintf(&builder, "                cat \"$report\"\n")
	fmt.Fprintf(&builder, "              fi\n")
	fmt.Fprintf(&builder, "            done\n")
	fmt.Fprintf(&builder, "          } >> \"$GITHUB_STEP_SUMMARY\"\n\n")
	fmt.Fprintf(&builder, "      - name: Upload reports\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
	fmt.Fprintf(&builder, "        with:\n")
	fmt.Fprintf(&builder, "          name: %s\n", routePolicyDiffSuiteYAMLSingleQuote(artifactName))
	if options.ArtifactRetentionDays > 0 {
		fmt.Fprintf(&builder, "          retention-days: %d\n", options.ArtifactRetentionDays)
	}
	if artifactIfNoFilesFound != "" {
		fmt.Fprintf(&builder, "          if-no-files-found: %s\n", routePolicyDiffSuiteYAMLSingleQuote(artifactIfNoFilesFound))
	}
	fmt.Fprintf(&builder, "          path: |\n")
	fmt.Fprintf(&builder, "            iket-route-policy-ci-preset.md\n")
	fmt.Fprintf(&builder, "            iket-route-policy-cases.md\n")
	fmt.Fprintf(&builder, "            iket-route-policy-validation.md\n")
	fmt.Fprintf(&builder, "            iket-route-policy.sarif\n")
	fmt.Fprintf(&builder, "            iket-route-policy.junit.xml\n")
	fmt.Fprintf(&builder, "            iket-route-policy-gates.md\n")
	fmt.Fprintf(&builder, "            iket-route-policy-final.json\n\n")
	if !options.SkipSARIFUpload {
		fmt.Fprintf(&builder, "      - name: Upload SARIF\n")
		fmt.Fprintf(&builder, "        if: always()\n")
		fmt.Fprintf(&builder, "        uses: github/codeql-action/upload-sarif@v3\n")
		fmt.Fprintf(&builder, "        with:\n")
		fmt.Fprintf(&builder, "          sarif_file: iket-route-policy.sarif\n")
	}
	return []byte(builder.String()), nil
}

func routePolicyDiffSuiteCIWorkflowSelectorFlagNames() []string {
	return []string{
		"ci-workflow-include-tag",
		"ci-workflow-exclude-tag",
		"ci-workflow-owner",
		"ci-workflow-include-suite-profile",
		"ci-workflow-exclude-suite-profile",
	}
}

func routePolicyDiffSuiteCIWorkflowSelectorArgs(options routePolicyDiffSuiteCIWorkflowTemplateOptions) []string {
	var args []string
	appendArgs := func(flagName string, values []string) {
		for _, value := range values {
			trimmed := strings.TrimSpace(value)
			if trimmed == "" {
				continue
			}
			args = append(args, fmt.Sprintf("--%s %s", flagName, routePolicyDiffSuiteShellQuote(trimmed)))
		}
	}
	appendArgs("include-tag", options.IncludeTags)
	appendArgs("exclude-tag", options.ExcludeTags)
	appendArgs("owner", options.Owners)
	appendArgs("include-suite-profile", options.IncludeSuiteProfiles)
	appendArgs("exclude-suite-profile", options.ExcludeSuiteProfiles)
	return args
}

func routePolicyDiffSuiteNonEmptyStrings(values []string) []string {
	var filtered []string
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		filtered = append(filtered, trimmed)
	}
	return filtered
}

func routePolicyDiffSuiteWriteCIWorkflowYAMLList(builder *strings.Builder, indent string, key string, values []string) {
	if len(values) == 0 {
		return
	}
	fmt.Fprintf(builder, "%s%s:\n", indent, key)
	for _, value := range values {
		fmt.Fprintf(builder, "%s  - %s\n", indent, routePolicyDiffSuiteYAMLSingleQuote(value))
	}
}

func routePolicyDiffSuiteWriteCIWorkflowScheduleList(builder *strings.Builder, schedules []string) {
	if len(schedules) == 0 {
		return
	}
	fmt.Fprintf(builder, "  schedule:\n")
	for _, schedule := range schedules {
		fmt.Fprintf(builder, "    - cron: %s\n", routePolicyDiffSuiteYAMLSingleQuote(schedule))
	}
}

func routePolicyDiffSuiteWriteCIWorkflowArgs(builder *strings.Builder, args []string) {
	for _, arg := range args {
		fmt.Fprintf(builder, "            %s \\\n", arg)
	}
}

func routePolicyDiffSuiteWriteCIWorkflowBaselineArg(builder *strings.Builder, quotedBaselinePath string) {
	if strings.TrimSpace(quotedBaselinePath) == "" {
		return
	}
	fmt.Fprintf(builder, "            --baseline %s \\\n", quotedBaselinePath)
}

func routePolicyDiffSuiteShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func routePolicyDiffSuiteYAMLSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func routePolicyDiffSuiteIndentWorkflowRunBlock(value string) string {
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

type routePolicyDiffSuiteJUnitTestSuites struct {
	XMLName  xml.Name                             `xml:"testsuites"`
	Name     string                               `xml:"name,attr,omitempty"`
	Tests    int                                  `xml:"tests,attr"`
	Failures int                                  `xml:"failures,attr"`
	Errors   int                                  `xml:"errors,attr"`
	Skipped  int                                  `xml:"skipped,attr"`
	Suites   []routePolicyDiffSuiteJUnitTestSuite `xml:"testsuite"`
}

type routePolicyDiffSuiteJUnitTestSuite struct {
	Name      string                              `xml:"name,attr"`
	Tests     int                                 `xml:"tests,attr"`
	Failures  int                                 `xml:"failures,attr"`
	Errors    int                                 `xml:"errors,attr"`
	Skipped   int                                 `xml:"skipped,attr"`
	TestCases []routePolicyDiffSuiteJUnitTestCase `xml:"testcase"`
}

type routePolicyDiffSuiteJUnitTestCase struct {
	Name      string                            `xml:"name,attr"`
	ClassName string                            `xml:"classname,attr,omitempty"`
	Failure   *routePolicyDiffSuiteJUnitProblem `xml:"failure,omitempty"`
	Error     *routePolicyDiffSuiteJUnitProblem `xml:"error,omitempty"`
	Skipped   *routePolicyDiffSuiteJUnitSkipped `xml:"skipped,omitempty"`
	SystemOut string                            `xml:"system-out,omitempty"`
}

type routePolicyDiffSuiteJUnitProblem struct {
	Message string `xml:"message,attr,omitempty"`
	Type    string `xml:"type,attr,omitempty"`
	Text    string `xml:",chardata"`
}

type routePolicyDiffSuiteJUnitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
	Text    string `xml:",chardata"`
}

func normalizeRoutePolicyDiffSuiteReportFormat(value string) (string, error) {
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
		return "", fmt.Errorf("unsupported route-policy-diff-suite report format %q; choose json, junit, sarif, or markdown", value)
	}
}

func formatRoutePolicyDiffSuiteReport(report routePolicyDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(report, "", "  ")
	case "junit":
		return formatRoutePolicyDiffSuiteJUnit(report)
	case "sarif":
		return formatRoutePolicyDiffSuiteSARIF(report)
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported route-policy-diff-suite report format %q", format)
	}
}

func emitRoutePolicyDiffSuiteReport(report []byte, outputPath string) error {
	path := strings.TrimSpace(outputPath)
	if path == "" || path == "-" {
		printResponse(report)
		return nil
	}
	if len(report) == 0 || report[len(report)-1] != '\n' {
		report = append(append([]byte(nil), report...), '\n')
	}
	if err := os.WriteFile(path, report, 0o644); err != nil {
		return fmt.Errorf("failed to write route-policy-diff-suite report: %w", err)
	}
	return nil
}

func runRoutePolicyDiffSuiteExplainCIPreset(cmd *cobra.Command, presetName string) error {
	reportFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(gatewayRoutePolicyDiffSuiteReportFormat)
	if err != nil {
		return err
	}
	if reportFormat != "json" && reportFormat != "markdown" {
		return fmt.Errorf("--explain-ci-preset supports --format json or markdown")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --file")
	}
	if cmd != nil && cmd.Flags().Changed("template-style") {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --template-style")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteEffectiveSuiteFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --write-effective-suite")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteBaselineFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --baseline")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteWriteBaselineFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --write-baseline")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSelection) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-selection")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainCase) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-case")
	}
	if strings.TrimSpace(gatewayRoutePolicyDiffSuiteExplainSuiteProfile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-suite-profile")
	}
	if len(routePolicyDiffSuiteDiffProfileNamesRaw(gatewayRoutePolicyDiffSuiteDiffSuiteProfiles)) > 0 {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --diff-suite-profiles")
	}
	if gatewayRoutePolicyDiffSuiteListCases {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --list-cases")
	}
	if gatewayRoutePolicyDiffSuiteListSuiteProfiles {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --list-suite-profiles")
	}
	if gatewayRoutePolicyDiffSuiteExplainGateFailures {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-gate-failures")
	}
	if gatewayRoutePolicyDiffSuiteStrictCI {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --strict-ci")
	}
	if gatewayRoutePolicyDiffSuiteAdoptionCI {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --adoption-ci")
	}
	explain, err := routePolicyDiffSuiteExplainCIPreset(presetName)
	if err != nil {
		return err
	}
	out, err := formatRoutePolicyDiffSuiteCIPresetExplain(explain, reportFormat)
	if err != nil {
		return err
	}
	return emitRoutePolicyDiffSuiteReport(out, gatewayRoutePolicyDiffSuiteOutput)
}

func routePolicyDiffSuiteExplainCIPreset(presetName string) (routePolicyDiffSuiteCIPresetExplain, error) {
	switch strings.ToLower(strings.TrimSpace(presetName)) {
	case "strict", "strict-ci":
		return routePolicyDiffSuiteCIPresetExplain{
			Name:                    "strict",
			Description:             "Mature blocking CI preset for fully governed route-policy-diff suites.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--adoption-ci"},
			Defaults: []routePolicyDiffSuiteCIPresetSet{
				{Flag: "--min-selected", Value: 1, Description: "Fail filtered jobs that select no cases."},
				{Flag: "--max-warnings", Value: 0, Description: "Fail when any selected case remains in warning mode."},
				{Flag: "--max-waivers", Value: 0, Description: "Fail when any selected finding is actively waived."},
				{Flag: "--max-skipped", Value: 0, Description: "Fail when filters skip any suite case."},
				{Flag: "--min-suite-profile-coverage", Value: 100, Description: "Require every selected case to resolve at least one suite profile."},
				{Flag: "--fail-on-expired-waiver", Value: true, Description: "Fail selected cases with expired waivers."},
				{Flag: "--fail-on-waiver-expiring-within", Value: "7d", Description: "Fail before active waivers expire soon."},
				{Flag: "--fail-on-unused-suite-profile", Value: true, Description: "Fail stale suite-profile catalog entries."},
				{Flag: "--fail-on-unused-baseline", Value: true, Description: "Fail stale baseline findings."},
				{Flag: "--fail-on-suite-profile-error", Value: true, Description: "Fail invalid reusable suite profiles, including unused or staged profiles."},
				{Flag: "--fail-on-duplicate-case-name", Value: true, Description: "Fail ambiguous case identity."},
				{Flag: "--require-owner", Value: true, Description: "Require selected cases to resolve owner metadata."},
				{Flag: "--require-tag", Value: true, Description: "Require selected cases to resolve tag metadata."},
				{Flag: "--require-suite-profile", Value: true, Description: "Require selected cases to resolve a suite profile."},
				{Flag: "--require-suite-profile-owner", Value: true, Description: "Require reusable profiles to resolve owner metadata."},
				{Flag: "--require-suite-profile-tag", Value: true, Description: "Require reusable profiles to resolve tag metadata."},
			},
		}, nil
	case "adoption", "adoption-ci":
		return routePolicyDiffSuiteCIPresetExplain{
			Name:                    "adoption",
			Description:             "Softer rollout CI preset for onboarding route-policy governance without forcing every budget to zero.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--strict-ci"},
			Defaults: []routePolicyDiffSuiteCIPresetSet{
				{Flag: "--min-selected", Value: 1, Description: "Fail filtered jobs that select no cases."},
				{Flag: "--fail-on-expired-waiver", Value: true, Description: "Fail selected cases with expired waivers."},
				{Flag: "--fail-on-waiver-expiring-within", Value: "7d", Description: "Fail before active waivers expire soon."},
				{Flag: "--fail-on-unused-baseline", Value: true, Description: "Fail stale baseline findings."},
				{Flag: "--fail-on-suite-profile-error", Value: true, Description: "Fail invalid reusable suite profiles, including unused or staged profiles."},
				{Flag: "--fail-on-duplicate-case-name", Value: true, Description: "Fail ambiguous case identity."},
				{Flag: "--require-owner", Value: true, Description: "Require selected cases to resolve owner metadata."},
				{Flag: "--require-tag", Value: true, Description: "Require selected cases to resolve tag metadata."},
			},
			UnsetByDefault: []string{
				"--fail-on-warning",
				"--max-warnings",
				"--max-waivers",
				"--fail-on-skipped",
				"--max-skipped",
				"--fail-on-unused-suite-profile",
				"--require-suite-profile",
				"--require-suite-profile-owner",
				"--require-suite-profile-tag",
				"--min-suite-profile-coverage",
			},
		}, nil
	default:
		return routePolicyDiffSuiteCIPresetExplain{}, fmt.Errorf("unsupported --explain-ci-preset %q; choose strict or adoption", strings.TrimSpace(presetName))
	}
}

func applyRoutePolicyDiffSuiteStrictCIDefaults(cmd *cobra.Command) {
	if !gatewayRoutePolicyDiffSuiteStrictCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if !flagChanged("min-selected") {
		gatewayRoutePolicyDiffSuiteMinSelected = 1
	}
	if !flagChanged("max-warnings") {
		gatewayRoutePolicyDiffSuiteMaxWarnings = 0
	}
	if !flagChanged("max-waivers") {
		gatewayRoutePolicyDiffSuiteMaxWaivers = 0
	}
	if !flagChanged("max-skipped") {
		gatewayRoutePolicyDiffSuiteMaxSkipped = 0
	}
	if !flagChanged("min-suite-profile-coverage") {
		gatewayRoutePolicyDiffSuiteMinSuiteProfileCoverage = 100
	}
	if !flagChanged("fail-on-expired-waiver") {
		gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver = true
	}
	if !flagChanged("fail-on-waiver-expiring-within") {
		gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin = "7d"
	}
	if !flagChanged("fail-on-unused-suite-profile") {
		gatewayRoutePolicyDiffSuiteFailOnUnusedSuiteProfile = true
	}
	if !flagChanged("fail-on-unused-baseline") {
		gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline = true
	}
	if !flagChanged("fail-on-suite-profile-error") {
		gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError = true
	}
	if !flagChanged("fail-on-duplicate-case-name") {
		gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName = true
	}
	if !flagChanged("require-owner") {
		gatewayRoutePolicyDiffSuiteRequireOwner = true
	}
	if !flagChanged("require-tag") {
		gatewayRoutePolicyDiffSuiteRequireTag = true
	}
	if !flagChanged("require-suite-profile") {
		gatewayRoutePolicyDiffSuiteRequireSuiteProfile = true
	}
	if !flagChanged("require-suite-profile-owner") {
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileOwner = true
	}
	if !flagChanged("require-suite-profile-tag") {
		gatewayRoutePolicyDiffSuiteRequireSuiteProfileTag = true
	}
}

func applyRoutePolicyDiffSuiteAdoptionCIDefaults(cmd *cobra.Command) {
	if !gatewayRoutePolicyDiffSuiteAdoptionCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if !flagChanged("min-selected") {
		gatewayRoutePolicyDiffSuiteMinSelected = 1
	}
	if !flagChanged("fail-on-expired-waiver") {
		gatewayRoutePolicyDiffSuiteFailOnExpiredWaiver = true
	}
	if !flagChanged("fail-on-waiver-expiring-within") {
		gatewayRoutePolicyDiffSuiteFailOnWaiverExpiringWithin = "7d"
	}
	if !flagChanged("fail-on-unused-baseline") {
		gatewayRoutePolicyDiffSuiteFailOnUnusedBaseline = true
	}
	if !flagChanged("fail-on-suite-profile-error") {
		gatewayRoutePolicyDiffSuiteFailOnSuiteProfileError = true
	}
	if !flagChanged("fail-on-duplicate-case-name") {
		gatewayRoutePolicyDiffSuiteFailOnDuplicateCaseName = true
	}
	if !flagChanged("require-owner") {
		gatewayRoutePolicyDiffSuiteRequireOwner = true
	}
	if !flagChanged("require-tag") {
		gatewayRoutePolicyDiffSuiteRequireTag = true
	}
}

func routePolicyDiffSuiteExplainSelectionFromReport(report routePolicyDiffSuiteReport, caseName string, options routePolicyDiffSuiteOptions) (routePolicyDiffSuiteSelectionExplain, error) {
	trimmed := strings.TrimSpace(caseName)
	if trimmed == "" {
		return routePolicyDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection requires a case name")
	}
	matches := []routePolicyDiffSuiteCaseReport{}
	for _, caseReport := range report.Cases {
		if strings.EqualFold(routePolicyDiffSuiteCaseReportName(caseReport), trimmed) {
			matches = append(matches, caseReport)
		}
	}
	if len(matches) == 0 {
		return routePolicyDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection %q did not match any suite case", trimmed)
	}
	if len(matches) > 1 {
		return routePolicyDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection %q matched %d suite cases; case names must be unique for selection explain mode", trimmed, len(matches))
	}
	caseReport := matches[0]
	return routePolicyDiffSuiteSelectionExplain{
		Suite:               strings.TrimSpace(report.Name),
		Query:               trimmed,
		Selected:            caseReport.Status != "skipped",
		Status:              strings.TrimSpace(caseReport.Status),
		Reason:              strings.TrimSpace(caseReport.Reason),
		IssueTitle:          routePolicyDiffSuiteCaseIssueTitle(caseReport),
		Filters:             routePolicyDiffSuiteSelectionFiltersFromOptions(options),
		Case:                caseReport,
		SuiteProfileCatalog: routePolicyDiffSuiteExplainCaseCatalogEntries(report, caseReport),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func routePolicyDiffSuiteSelectionFiltersFromOptions(options routePolicyDiffSuiteOptions) routePolicyDiffSuiteSelectionFilters {
	return routePolicyDiffSuiteSelectionFilters{
		IncludeTags:          normalizedRoutePolicyDiffSuiteTags(options.IncludeTags),
		ExcludeTags:          normalizedRoutePolicyDiffSuiteTags(options.ExcludeTags),
		IncludeSuiteProfiles: normalizedRoutePolicyDiffSuiteTags(options.IncludeSuiteProfiles),
		ExcludeSuiteProfiles: normalizedRoutePolicyDiffSuiteTags(options.ExcludeSuiteProfiles),
		Owners:               normalizedRoutePolicyDiffSuiteTags(options.Owners),
		MinSelected:          options.MinSelected,
		RequireOwner:         options.RequireOwner,
		RequireTag:           options.RequireTag,
		RequireSuiteProfile:  options.RequireSuiteProfile,
	}
}

func formatRoutePolicyDiffSuiteCIPresetExplain(explain routePolicyDiffSuiteCIPresetExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteCIPresetExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-ci-preset supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteCIPresetExplainMarkdown(explain routePolicyDiffSuiteCIPresetExplain) string {
	name := strings.TrimSpace(explain.Name)
	if name == "" {
		name = "ci-preset"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite CI Preset: %s\n\n", name)
	fmt.Fprintf(&builder, "- description: %s\n", explain.Description)
	fmt.Fprintf(&builder, "- honors_explicit_overrides: %t\n", explain.HonorsExplicitOverrides)
	if len(explain.MutuallyExclusive) > 0 {
		fmt.Fprintf(&builder, "- mutually_exclusive: %s\n", strings.Join(explain.MutuallyExclusive, ", "))
	}
	builder.WriteString("\n## Defaults\n\n")
	builder.WriteString("| flag | value | description |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, setting := range explain.Defaults {
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s |\n",
			routePolicyDiffSuiteMarkdownCell(setting.Flag),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteCIPresetValueText(setting.Value)),
			routePolicyDiffSuiteMarkdownCell(setting.Description),
		)
	}
	if len(explain.UnsetByDefault) > 0 {
		builder.WriteString("\n## Unset By Default\n\n")
		for _, flag := range explain.UnsetByDefault {
			fmt.Fprintf(&builder, "- %s\n", flag)
		}
	}
	return builder.String()
}

func routePolicyDiffSuiteCIPresetValueText(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func routePolicyDiffSuiteExplainGateFailuresFromReport(report routePolicyDiffSuiteReport) routePolicyDiffSuiteGateFailureExplain {
	failures := make([]routePolicyDiffSuiteGateFailureExplainItem, 0, len(report.GateFailures))
	for _, gateFailure := range report.GateFailures {
		gateFailure = strings.TrimSpace(gateFailure)
		if gateFailure == "" {
			continue
		}
		failures = append(failures, routePolicyDiffSuiteExplainGateFailure(report, gateFailure))
	}
	return routePolicyDiffSuiteGateFailureExplain{
		Suite:            strings.TrimSpace(report.Name),
		ValidationOnly:   report.ValidationOnly,
		StrictCI:         report.StrictCI,
		AdoptionCI:       report.AdoptionCI,
		Total:            report.Total,
		Selected:         report.Selected,
		Skipped:          report.Skipped,
		Blocked:          report.Blocked,
		Warned:           report.Warned,
		Waived:           report.Waived,
		Errors:           report.Errors,
		GateFailureCount: len(failures),
		GateFailures:     failures,
	}
}

func routePolicyDiffSuiteExplainGateFailure(report routePolicyDiffSuiteReport, gateFailure string) routePolicyDiffSuiteGateFailureExplainItem {
	item := routePolicyDiffSuiteGateFailureExplainItem{
		Gate:        strings.TrimSpace(gateFailure),
		Scope:       routePolicyDiffSuiteGateFailureScope(gateFailure),
		IssueTitle:  routePolicyDiffSuiteGateFailureIssueTitle(report, gateFailure),
		Remediation: routePolicyDiffSuiteGateFailureRemediation(gateFailure),
		CommandHint: routePolicyDiffSuiteGateFailureCommandHint(gateFailure),
	}
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error":
		count := report.SuiteProfileErrorCount
		if count == 0 {
			count = len(report.SuiteProfileErrors)
		}
		item.Current = routePolicyDiffSuiteIntPtr(count)
		item.Errors = append([]string(nil), report.SuiteProfileErrors...)
	case "min_selected":
		item.Current = routePolicyDiffSuiteIntPtr(report.Selected)
		item.Required = routePolicyDiffSuiteIntPtr(report.MinSelected)
	case "expired_waiver":
		item.Current = routePolicyDiffSuiteIntPtr(report.ExpiredWaivers)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.WaiverExpired
		})
	case "waiver_expiring":
		item.Current = routePolicyDiffSuiteIntPtr(report.ExpiringWaivers)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.WaiverExpiring
		})
	case "fail_on_warning":
		item.Current = routePolicyDiffSuiteIntPtr(report.Warned)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "warned"
		})
	case "max_warnings":
		item.Current = routePolicyDiffSuiteIntPtr(report.Warned)
		item.Limit = routePolicyDiffSuiteOptionalLimit(report.MaxWarnings)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "warned"
		})
	case "max_waivers":
		item.Current = routePolicyDiffSuiteIntPtr(report.Waived)
		item.Limit = routePolicyDiffSuiteOptionalLimit(report.MaxWaivers)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "waived"
		})
	case "fail_on_skipped":
		item.Current = routePolicyDiffSuiteIntPtr(report.Skipped)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "skipped"
		})
	case "max_skipped":
		item.Current = routePolicyDiffSuiteIntPtr(report.Skipped)
		item.Limit = routePolicyDiffSuiteOptionalLimit(report.MaxSkipped)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "skipped"
		})
	case "unused_suite_profile":
		item.Current = routePolicyDiffSuiteIntPtr(len(report.UnusedSuiteProfiles))
		item.Profiles = append([]string(nil), report.UnusedSuiteProfiles...)
	case "unused_baseline":
		item.Current = routePolicyDiffSuiteIntPtr(report.UnusedBaselineCount)
		item.BaselineCases = routePolicyDiffSuiteBaselineCaseNames(report.UnusedBaselineCases)
	case "duplicate_case_name":
		item.Current = routePolicyDiffSuiteIntPtr(report.DuplicateCaseNameCount)
		item.Cases = append([]string(nil), report.DuplicateCaseNames...)
	case "suite_profile_coverage":
		item.CoveragePercent = routePolicyDiffSuiteFloat64Ptr(report.SuiteProfileCoveragePercent)
		item.RequiredPercent = routePolicyDiffSuiteOptionalLimit(report.MinSuiteProfileCoverage)
		item.Cases = append([]string(nil), report.UnprofiledSelectedCaseNames...)
	case "blocked":
		item.Current = routePolicyDiffSuiteIntPtr(report.Blocked)
		item.Cases = routePolicyDiffSuiteCaseNamesWhere(report, func(caseReport routePolicyDiffSuiteCaseReport) bool {
			return caseReport.Status == "blocked"
		})
	}
	return item
}

func formatRoutePolicyDiffSuiteGateFailureExplain(explain routePolicyDiffSuiteGateFailureExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteGateFailureExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-gate-failures supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteGateFailureExplainMarkdown(explain routePolicyDiffSuiteGateFailureExplain) string {
	name := strings.TrimSpace(explain.Suite)
	if name == "" {
		name = "route-policy-diff-suite"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite Gate Failure Explain: %s\n\n", name)
	if explain.ValidationOnly {
		builder.WriteString("- validation_only: true\n")
	}
	if explain.StrictCI {
		builder.WriteString("- strict_ci: true\n")
	}
	if explain.AdoptionCI {
		builder.WriteString("- adoption_ci: true\n")
	}
	fmt.Fprintf(&builder, "- total: %d\n", explain.Total)
	fmt.Fprintf(&builder, "- selected: %d\n", explain.Selected)
	fmt.Fprintf(&builder, "- skipped: %d\n", explain.Skipped)
	fmt.Fprintf(&builder, "- blocked: %d\n", explain.Blocked)
	fmt.Fprintf(&builder, "- warned: %d\n", explain.Warned)
	fmt.Fprintf(&builder, "- waived: %d\n", explain.Waived)
	fmt.Fprintf(&builder, "- errors: %d\n", explain.Errors)
	fmt.Fprintf(&builder, "- gate_failure_count: %d\n", explain.GateFailureCount)
	if len(explain.GateFailures) == 0 {
		builder.WriteString("\nNo gate failures.\n")
		return builder.String()
	}
	builder.WriteString("\n| Gate | Scope | Issue | Current | Limit | Required | Cases | Profiles | Baseline Cases | Errors | Remediation | Command Hint |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, gateFailure := range explain.GateFailures {
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			routePolicyDiffSuiteMarkdownCell(gateFailure.Gate),
			routePolicyDiffSuiteMarkdownCell(gateFailure.Scope),
			routePolicyDiffSuiteMarkdownCell(gateFailure.IssueTitle),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteOptionalIntText(gateFailure.Current)),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteOptionalLimitText(gateFailure.Limit, gateFailure.CoveragePercent, gateFailure.RequiredPercent)),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteOptionalIntText(gateFailure.Required)),
			routePolicyDiffSuiteMarkdownCell(strings.Join(gateFailure.Cases, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(gateFailure.Profiles, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(gateFailure.BaselineCases, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(gateFailure.Errors, "; ")),
			routePolicyDiffSuiteMarkdownCell(gateFailure.Remediation),
			routePolicyDiffSuiteMarkdownCell(gateFailure.CommandHint),
		)
	}
	return builder.String()
}

func routePolicyDiffSuiteGateFailureIssueTitle(report routePolicyDiffSuiteReport, gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error":
		count := report.SuiteProfileErrorCount
		if count == 0 {
			count = len(report.SuiteProfileErrors)
		}
		return fmt.Sprintf("%d suite profile catalog error(s)", count)
	case "expired_waiver":
		return fmt.Sprintf("%d expired waiver(s)", report.ExpiredWaivers)
	case "waiver_expiring":
		return fmt.Sprintf("%d waiver(s) expiring within %s", report.ExpiringWaivers, report.FailOnWaiverExpiringWithin)
	case "fail_on_warning":
		return fmt.Sprintf("%d warning case(s) with --fail-on-warning", report.Warned)
	case "max_warnings":
		if report.MaxWarnings != nil {
			return fmt.Sprintf("%d warning case(s), above --max-warnings %d", report.Warned, *report.MaxWarnings)
		}
		return fmt.Sprintf("%d warning case(s), above warning budget", report.Warned)
	case "fail_on_skipped":
		return fmt.Sprintf("%d skipped case(s) with --fail-on-skipped", report.Skipped)
	case "max_skipped":
		if report.MaxSkipped != nil {
			return fmt.Sprintf("%d skipped case(s), above --max-skipped %d", report.Skipped, *report.MaxSkipped)
		}
		return fmt.Sprintf("%d skipped case(s), above skipped budget", report.Skipped)
	case "blocked":
		return fmt.Sprintf("%d blocked case(s)", report.Blocked)
	default:
		return routePolicyDiffSuiteSuiteGateIssueTitle(report, gateFailure)
	}
}

func routePolicyDiffSuiteGateFailureScope(gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error", "unused_suite_profile", "suite_profile_coverage":
		return "profile"
	case "unused_baseline":
		return "baseline"
	case "blocked", "expired_waiver", "waiver_expiring", "fail_on_warning", "max_warnings", "max_waivers", "fail_on_skipped", "max_skipped", "duplicate_case_name":
		return "case"
	default:
		return "suite"
	}
}

func routePolicyDiffSuiteGateFailureRemediation(gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error":
		return "Fix invalid profile references, cycles, duplicate names, empty names, or missing required profile metadata."
	case "min_selected":
		return "Loosen filters or add matching suite cases so the CI job proves the intended policy surface."
	case "expired_waiver":
		return "Remove the expired waiver by fixing the drift, or renew it with a reviewed future waiver_until."
	case "waiver_expiring":
		return "Close the finding or renew the waiver before the configured expiry window trips production CI."
	case "fail_on_warning", "max_warnings":
		return "Promote or fix warning-mode cases, or raise the warning budget only for a planned rollout window."
	case "max_waivers":
		return "Retire active waivers by fixing accepted drift, or raise the waiver budget temporarily for migration."
	case "fail_on_skipped", "max_skipped":
		return "Review include/exclude filters and skipped case ownership, then adjust filters or the skipped budget deliberately."
	case "unused_suite_profile":
		return "Attach the profile to at least one case, remove the stale profile, or disable the unused-profile gate for staged bundles."
	case "unused_baseline":
		return "Regenerate the baseline after confirming old findings are resolved, or remove stale baseline entries."
	case "duplicate_case_name":
		return "Rename duplicate cases so baselines, explanations, and ownership reports have stable identities."
	case "suite_profile_coverage":
		return "Add suite_profiles to unprofiled selected cases or lower the coverage threshold during migration."
	case "blocked":
		return "Review blocked route-policy diffs, fix unexpected drift, or add a time-boxed waiver for accepted drift."
	default:
		return "Inspect the suite report and adjust the manifest or CI gate configuration deliberately."
	}
}

func routePolicyDiffSuiteGateFailureCommandHint(gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error", "unused_suite_profile", "suite_profile_coverage":
		return "iket gateway route-policy-diff-suite --file <suite> --list-suite-profiles --format markdown"
	case "min_selected", "fail_on_skipped", "max_skipped":
		return "iket gateway route-policy-diff-suite --file <suite> --explain-selection <case> --format markdown"
	case "blocked", "expired_waiver", "waiver_expiring", "fail_on_warning", "max_warnings", "max_waivers":
		return "iket gateway route-policy-diff-suite --file <suite> --explain-case <case> --format markdown"
	default:
		return "iket gateway route-policy-diff-suite --file <suite> --format markdown"
	}
}

func routePolicyDiffSuiteCaseNamesWhere(report routePolicyDiffSuiteReport, matches func(routePolicyDiffSuiteCaseReport) bool) []string {
	names := []string{}
	for _, caseReport := range report.Cases {
		if matches(caseReport) {
			names = append(names, routePolicyDiffSuiteCaseReportName(caseReport))
		}
	}
	return names
}

func routePolicyDiffSuiteBaselineCaseNames(cases []routePolicyDiffSuiteBaselineCase) []string {
	names := make([]string, 0, len(cases))
	for _, baselineCase := range cases {
		name := strings.TrimSpace(baselineCase.Name)
		if name == "" {
			name = strings.TrimSpace(baselineCase.Fingerprint)
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func routePolicyDiffSuiteIntPtr(value int) *int {
	return &value
}

func routePolicyDiffSuiteFloat64Ptr(value float64) *float64 {
	return &value
}

func routePolicyDiffSuiteOptionalLimit(value *int) *int {
	if value == nil {
		return nil
	}
	return routePolicyDiffSuiteIntPtr(*value)
}

func routePolicyDiffSuiteOptionalIntText(value *int) string {
	if value == nil {
		return ""
	}
	return fmt.Sprintf("%d", *value)
}

func routePolicyDiffSuiteOptionalLimitText(limit *int, coverage *float64, requiredPercent *int) string {
	switch {
	case limit != nil:
		return fmt.Sprintf("%d", *limit)
	case coverage != nil && requiredPercent != nil:
		return fmt.Sprintf("%.2f%% / %d%%", *coverage, *requiredPercent)
	case coverage != nil:
		return fmt.Sprintf("%.2f%%", *coverage)
	case requiredPercent != nil:
		return fmt.Sprintf("%d%%", *requiredPercent)
	default:
		return ""
	}
}

func formatRoutePolicyDiffSuiteSelectionExplain(explain routePolicyDiffSuiteSelectionExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteSelectionExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-selection supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteSelectionExplainMarkdown(explain routePolicyDiffSuiteSelectionExplain) string {
	caseReport := explain.Case
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite Selection Explain: %s\n\n", routePolicyDiffSuiteCaseReportName(caseReport))
	if explain.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", explain.Suite)
	}
	fmt.Fprintf(&builder, "- query: %s\n", explain.Query)
	fmt.Fprintf(&builder, "- selected: %t\n", explain.Selected)
	fmt.Fprintf(&builder, "- status: %s\n", explain.Status)
	if explain.Reason != "" {
		fmt.Fprintf(&builder, "- reason: %s\n", explain.Reason)
	}
	if explain.IssueTitle != "" {
		fmt.Fprintf(&builder, "- issue: %s\n", explain.IssueTitle)
	}
	if len(explain.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(explain.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Active Selection\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "include_tags", strings.Join(explain.Filters.IncludeTags, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "exclude_tags", strings.Join(explain.Filters.ExcludeTags, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "include_suite_profiles", strings.Join(explain.Filters.IncludeSuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "exclude_suite_profiles", strings.Join(explain.Filters.ExcludeSuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "owners", strings.Join(explain.Filters.Owners, ", "))
	if explain.Filters.MinSelected > 0 {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "min_selected", fmt.Sprintf("%d", explain.Filters.MinSelected))
	}
	routePolicyDiffSuiteExplainMarkdownBoolRow(&builder, "require_owner", explain.Filters.RequireOwner)
	routePolicyDiffSuiteExplainMarkdownBoolRow(&builder, "require_tag", explain.Filters.RequireTag)
	routePolicyDiffSuiteExplainMarkdownBoolRow(&builder, "require_suite_profile", explain.Filters.RequireSuiteProfile)
	builder.WriteString("\n## Resolved Case\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "owner", caseReport.Owner)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(caseReport.Tags, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(caseReport.SuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "severity", caseReport.Severity)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_path", caseReport.FromPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_method", caseReport.FromMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_graphql_operation", caseReport.FromGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_path", caseReport.ToPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_method", caseReport.ToMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_graphql_operation", caseReport.ToGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "gate_profiles", strings.Join(caseReport.GateProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "path", caseReport.Path)
	if len(caseReport.MetadataErrors) > 0 {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "metadata_errors", strings.Join(caseReport.MetadataErrors, ", "))
	}
	if caseReport.Error != "" {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "error", caseReport.Error)
	}
	if len(explain.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Profile Chain\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range explain.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(entry.Name),
				routePolicyDiffSuiteMarkdownCell(entry.Owner),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func routePolicyDiffSuiteExplainMarkdownBoolRow(builder *strings.Builder, field string, value bool) {
	if !value {
		return
	}
	routePolicyDiffSuiteExplainMarkdownRow(builder, field, "true")
}

func routePolicyDiffSuiteExplainCaseFromReport(report routePolicyDiffSuiteReport, caseName string) (routePolicyDiffSuiteCaseExplain, error) {
	trimmed := strings.TrimSpace(caseName)
	if trimmed == "" {
		return routePolicyDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case requires a case name")
	}
	matches := []routePolicyDiffSuiteCaseReport{}
	for _, caseReport := range report.Cases {
		if strings.EqualFold(routePolicyDiffSuiteCaseReportName(caseReport), trimmed) {
			matches = append(matches, caseReport)
		}
	}
	if len(matches) == 0 {
		return routePolicyDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case %q did not match any suite case", trimmed)
	}
	if len(matches) > 1 {
		return routePolicyDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case %q matched %d suite cases; case names must be unique for explain mode", trimmed, len(matches))
	}
	return routePolicyDiffSuiteCaseExplain{
		Suite:               strings.TrimSpace(report.Name),
		Query:               trimmed,
		Case:                matches[0],
		SuiteProfileCatalog: routePolicyDiffSuiteExplainCaseCatalogEntries(report, matches[0]),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func routePolicyDiffSuiteExplainCaseCatalogEntries(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteProfileCatalog {
	if len(caseReport.SuiteProfiles) == 0 || len(report.SuiteProfileCatalog) == 0 {
		return nil
	}
	return routePolicyDiffSuiteProfileCatalogEntriesByNames(report, caseReport.SuiteProfiles)
}

func routePolicyDiffSuiteProfileCatalogEntriesByNames(report routePolicyDiffSuiteReport, names []string) []routePolicyDiffSuiteProfileCatalog {
	if len(names) == 0 || len(report.SuiteProfileCatalog) == 0 {
		return nil
	}
	profileNames := map[string]struct{}{}
	for _, profileName := range names {
		trimmed := strings.TrimSpace(profileName)
		if trimmed == "" {
			continue
		}
		profileNames[strings.ToLower(trimmed)] = struct{}{}
	}
	entries := []routePolicyDiffSuiteProfileCatalog{}
	for _, entry := range report.SuiteProfileCatalog {
		if _, ok := profileNames[strings.ToLower(strings.TrimSpace(entry.Name))]; ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func routePolicyDiffSuiteDiffProfileNames(raw []string) ([]string, error) {
	names := routePolicyDiffSuiteDiffProfileNamesRaw(raw)
	if len(names) == 0 {
		return nil, nil
	}
	if len(names) != 2 {
		return nil, fmt.Errorf("--diff-suite-profiles requires exactly two profile names, for example --diff-suite-profiles prod-agent,prod-agent-v2")
	}
	return names, nil
}

func routePolicyDiffSuiteDiffProfileNamesRaw(raw []string) []string {
	names := []string{}
	for _, value := range raw {
		for _, part := range strings.Split(value, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				names = append(names, trimmed)
			}
		}
	}
	return names
}

func routePolicyDiffSuiteExplainProfile(manifest routePolicyDiffSuiteManifest, report routePolicyDiffSuiteReport, profileName string, options routePolicyDiffSuiteOptions) (routePolicyDiffSuiteProfileExplain, error) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return routePolicyDiffSuiteProfileExplain{}, fmt.Errorf("--explain-suite-profile requires a profile name")
	}
	matches := routePolicyDiffSuiteMatchingProfileNames(manifest.Profiles, trimmed)
	if len(matches) == 0 {
		return routePolicyDiffSuiteProfileExplain{}, fmt.Errorf("--explain-suite-profile %q did not match any suite profile", trimmed)
	}
	if len(matches) > 1 {
		return routePolicyDiffSuiteProfileExplain{}, fmt.Errorf("--explain-suite-profile %q matched %d suite profiles; profile names must be unique for explain mode", trimmed, len(matches))
	}
	name := matches[0]
	sourceProfile, _ := routePolicyDiffSuiteProfileByName(manifest.Profiles, name)
	resolvedProfile, resolvedProfiles, profileErrors := mergeRoutePolicyDiffSuiteProfile(routePolicyDiffSuiteCase{}, manifest.Profiles, name, nil, nil, nil)
	profileErrors = append(profileErrors, routePolicyDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
	resolved := routePolicyDiffSuiteResolvedProfileFromCase(name, sourceProfile, resolvedProfile, resolvedProfiles, profileErrors)
	return routePolicyDiffSuiteProfileExplain{
		Suite:               strings.TrimSpace(report.Name),
		Query:               trimmed,
		Profile:             resolved,
		SuiteProfileCatalog: routePolicyDiffSuiteProfileCatalogEntriesByNames(report, resolved.ResolvedSuiteProfiles),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func routePolicyDiffSuiteMatchingProfileNames(profiles map[string]routePolicyDiffSuiteCase, query string) []string {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return nil
	}
	matches := []string{}
	for _, name := range routePolicyDiffSuiteDefinedProfileNames(profiles) {
		if strings.EqualFold(strings.TrimSpace(name), trimmed) {
			matches = append(matches, name)
		}
	}
	return matches
}

func routePolicyDiffSuiteResolvedProfileFromCase(name string, sourceProfile routePolicyDiffSuiteCase, resolvedProfile routePolicyDiffSuiteCase, resolvedProfiles []string, profileErrors []string) routePolicyDiffSuiteResolvedProfile {
	errors := append([]string(nil), profileErrors...)
	severity := strings.TrimSpace(resolvedProfile.Severity)
	if severity != "" {
		normalizedSeverity, err := normalizeRoutePolicyDiffSuiteSeverity(severity)
		if err != nil {
			errors = append(errors, err.Error())
		} else {
			severity = normalizedSeverity
		}
	}
	requestPath := ""
	if strings.TrimSpace(resolvedProfile.FromPath) != "" && strings.TrimSpace(resolvedProfile.ToPath) != "" {
		if path, err := routePolicyDiffSuiteCasePath(resolvedProfile); err == nil {
			requestPath = path
		} else {
			errors = append(errors, err.Error())
		}
	}
	waiver := resolvedProfile.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) != "" {
		if strings.TrimSpace(waiver.Reason) == "" {
			errors = append(errors, "waiver_reason is required when waiver_until is set")
		}
		if _, err := parseRoutePolicyDiffSuiteWaiverUntil(waiver.Until); err != nil {
			errors = append(errors, err.Error())
		}
	}
	return routePolicyDiffSuiteResolvedProfile{
		Name:                                strings.TrimSpace(name),
		Owner:                               strings.TrimSpace(resolvedProfile.Owner),
		Tags:                                normalizedRoutePolicyDiffSuiteTags(resolvedProfile.normalizedTags()),
		Severity:                            severity,
		SuiteProfiles:                       normalizedRoutePolicyDiffSuiteTags(sourceProfile.normalizedSuiteProfiles()),
		ResolvedSuiteProfiles:               normalizedRoutePolicyDiffSuiteTags(resolvedProfiles),
		FromPath:                            strings.TrimSpace(resolvedProfile.FromPath),
		FromMethod:                          routePolicyDiffSuiteProfileMethod(resolvedProfile.FromMethod),
		FromHeaders:                         normalizedRoutePolicyDiffSuiteTags(resolvedProfile.normalizedFromHeaders()),
		FromBucketKey:                       strings.TrimSpace(resolvedProfile.FromBucketKey),
		FromGraphQLOperation:                strings.TrimSpace(resolvedProfile.fromGraphQLOperation()),
		ToPath:                              strings.TrimSpace(resolvedProfile.ToPath),
		ToMethod:                            routePolicyDiffSuiteProfileMethod(resolvedProfile.ToMethod),
		ToHeaders:                           normalizedRoutePolicyDiffSuiteTags(resolvedProfile.normalizedToHeaders()),
		ToBucketKey:                         strings.TrimSpace(resolvedProfile.ToBucketKey),
		ToGraphQLOperation:                  strings.TrimSpace(resolvedProfile.toGraphQLOperation()),
		GateProfiles:                        normalizedRoutePolicyDiffSuiteTags(resolvedProfile.normalizedGateProfiles()),
		FailOnChange:                        resolvedProfile.FailOnChange,
		FailOnGuardrailChange:               resolvedProfile.FailOnGuardrailChange,
		FailOnIdentityProjectionChange:      resolvedProfile.FailOnIdentityProjectionChange,
		FailOnGraphQLOperationChange:        resolvedProfile.FailOnGraphQLOperationChange,
		FailOnUnmatchedGraphQLOperation:     resolvedProfile.FailOnUnmatchedGraphQLOperation,
		FailOnGraphQLOperationCatalogChange: resolvedProfile.FailOnGraphQLOperationCatalogChange,
		FailOnPresetCatalogChange:           resolvedProfile.FailOnPresetCatalogChange,
		RequestPath:                         requestPath,
		WaiverUntil:                         strings.TrimSpace(waiver.Until),
		WaiverReason:                        strings.TrimSpace(waiver.Reason),
		WaiverBlockedReasons:                normalizedRoutePolicyDiffSuiteBlockedReasons(waiver.BlockedReasons),
		Errors:                              uniqueSortedRoutePolicyDiffSuiteErrors(errors),
	}
}

func routePolicyDiffSuiteProfileMethod(method string) string {
	if strings.TrimSpace(method) == "" {
		return ""
	}
	return routePolicyDiffSuiteEffectiveMethod(method)
}

func routePolicyDiffSuiteDiffProfiles(manifest routePolicyDiffSuiteManifest, report routePolicyDiffSuiteReport, fromProfile string, toProfile string, options routePolicyDiffSuiteOptions) (routePolicyDiffSuiteProfileDiff, error) {
	from, err := routePolicyDiffSuiteResolvedProfileForDiff(manifest, fromProfile, options)
	if err != nil {
		return routePolicyDiffSuiteProfileDiff{}, err
	}
	to, err := routePolicyDiffSuiteResolvedProfileForDiff(manifest, toProfile, options)
	if err != nil {
		return routePolicyDiffSuiteProfileDiff{}, err
	}
	changes := routePolicyDiffSuiteProfileDiffChanges(from, to)
	profileNames := append([]string(nil), from.ResolvedSuiteProfiles...)
	profileNames = append(profileNames, to.ResolvedSuiteProfiles...)
	return routePolicyDiffSuiteProfileDiff{
		Suite:               strings.TrimSpace(report.Name),
		FromQuery:           strings.TrimSpace(fromProfile),
		ToQuery:             strings.TrimSpace(toProfile),
		From:                from,
		To:                  to,
		Changed:             len(changes) > 0,
		ChangeCount:         len(changes),
		Changes:             changes,
		SuiteProfileCatalog: routePolicyDiffSuiteProfileCatalogEntriesByNames(report, profileNames),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func routePolicyDiffSuiteResolvedProfileForDiff(manifest routePolicyDiffSuiteManifest, profileName string, options routePolicyDiffSuiteOptions) (routePolicyDiffSuiteResolvedProfile, error) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return routePolicyDiffSuiteResolvedProfile{}, fmt.Errorf("--diff-suite-profiles requires non-empty profile names")
	}
	matches := routePolicyDiffSuiteMatchingProfileNames(manifest.Profiles, trimmed)
	if len(matches) == 0 {
		return routePolicyDiffSuiteResolvedProfile{}, fmt.Errorf("--diff-suite-profiles profile %q did not match any suite profile", trimmed)
	}
	if len(matches) > 1 {
		return routePolicyDiffSuiteResolvedProfile{}, fmt.Errorf("--diff-suite-profiles profile %q matched %d suite profiles; profile names must be unique for diff mode", trimmed, len(matches))
	}
	name := matches[0]
	sourceProfile, _ := routePolicyDiffSuiteProfileByName(manifest.Profiles, name)
	resolvedProfile, resolvedProfiles, profileErrors := mergeRoutePolicyDiffSuiteProfile(routePolicyDiffSuiteCase{}, manifest.Profiles, name, nil, nil, nil)
	profileErrors = append(profileErrors, routePolicyDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
	return routePolicyDiffSuiteResolvedProfileFromCase(name, sourceProfile, resolvedProfile, resolvedProfiles, profileErrors), nil
}

func routePolicyDiffSuiteProfileDiffChanges(from routePolicyDiffSuiteResolvedProfile, to routePolicyDiffSuiteResolvedProfile) []routePolicyDiffSuiteProfileChange {
	changes := []routePolicyDiffSuiteProfileChange{}
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "owner", from.Owner, to.Owner)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "tags", from.Tags, to.Tags)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "severity", from.Severity, to.Severity)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "suite_profiles", from.SuiteProfiles, to.SuiteProfiles)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "resolved_suite_profiles", from.ResolvedSuiteProfiles, to.ResolvedSuiteProfiles)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "from_path", from.FromPath, to.FromPath)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "from_method", from.FromMethod, to.FromMethod)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "from_headers", from.FromHeaders, to.FromHeaders)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "from_bucket_key", from.FromBucketKey, to.FromBucketKey)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "from_graphql_operation", from.FromGraphQLOperation, to.FromGraphQLOperation)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "to_path", from.ToPath, to.ToPath)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "to_method", from.ToMethod, to.ToMethod)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "to_headers", from.ToHeaders, to.ToHeaders)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "to_bucket_key", from.ToBucketKey, to.ToBucketKey)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "to_graphql_operation", from.ToGraphQLOperation, to.ToGraphQLOperation)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "gate_profiles", from.GateProfiles, to.GateProfiles)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_change", from.FailOnChange, to.FailOnChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_guardrail_change", from.FailOnGuardrailChange, to.FailOnGuardrailChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_identity_projection_change", from.FailOnIdentityProjectionChange, to.FailOnIdentityProjectionChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_graphql_operation_change", from.FailOnGraphQLOperationChange, to.FailOnGraphQLOperationChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_unmatched_graphql_operation", from.FailOnUnmatchedGraphQLOperation, to.FailOnUnmatchedGraphQLOperation)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_graphql_operation_catalog_change", from.FailOnGraphQLOperationCatalogChange, to.FailOnGraphQLOperationCatalogChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "fail_on_preset_catalog_change", from.FailOnPresetCatalogChange, to.FailOnPresetCatalogChange)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "request_path", from.RequestPath, to.RequestPath)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "waiver_until", from.WaiverUntil, to.WaiverUntil)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "waiver_reason", from.WaiverReason, to.WaiverReason)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "waiver_blocked_reasons", from.WaiverBlockedReasons, to.WaiverBlockedReasons)
	changes = routePolicyDiffSuiteAppendProfileChange(changes, "errors", from.Errors, to.Errors)
	return changes
}

func routePolicyDiffSuiteAppendProfileChange(changes []routePolicyDiffSuiteProfileChange, field string, from interface{}, to interface{}) []routePolicyDiffSuiteProfileChange {
	if reflect.DeepEqual(from, to) {
		return changes
	}
	return append(changes, routePolicyDiffSuiteProfileChange{
		Field: field,
		From:  from,
		To:    to,
	})
}

func formatRoutePolicyDiffSuiteProfileDiff(diff routePolicyDiffSuiteProfileDiff, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(diff, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteProfileDiffMarkdown(diff)), nil
	default:
		return nil, fmt.Errorf("--diff-suite-profiles supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteProfileDiffMarkdown(diff routePolicyDiffSuiteProfileDiff) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite Profile Diff: %s -> %s\n\n", diff.From.Name, diff.To.Name)
	if diff.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", diff.Suite)
	}
	if diff.FromQuery != "" || diff.ToQuery != "" {
		fmt.Fprintf(&builder, "- query: %s -> %s\n", diff.FromQuery, diff.ToQuery)
	}
	fmt.Fprintf(&builder, "- changed: %t\n", diff.Changed)
	fmt.Fprintf(&builder, "- change_count: %d\n", diff.ChangeCount)
	if len(diff.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(diff.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Changes\n\n")
	if len(diff.Changes) == 0 {
		builder.WriteString("No resolved profile changes.\n")
	} else {
		builder.WriteString("| Field | From | To |\n")
		builder.WriteString("| --- | --- | --- |\n")
		for _, change := range diff.Changes {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(change.Field),
				routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteProfileDiffValue(change.From)),
				routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteProfileDiffValue(change.To)),
			)
		}
	}
	if len(diff.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Profile Chain\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range diff.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(entry.Name),
				routePolicyDiffSuiteMarkdownCell(entry.Owner),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func routePolicyDiffSuiteProfileDiffValue(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case bool:
		return fmt.Sprintf("%t", typed)
	case []string:
		return strings.Join(typed, ", ")
	default:
		if value == nil {
			return ""
		}
		return fmt.Sprintf("%v", value)
	}
}

func formatRoutePolicyDiffSuiteProfileExplain(explain routePolicyDiffSuiteProfileExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteProfileExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-suite-profile supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteProfileExplainMarkdown(explain routePolicyDiffSuiteProfileExplain) string {
	profile := explain.Profile
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite Profile Explain: %s\n\n", profile.Name)
	if explain.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", explain.Suite)
	}
	fmt.Fprintf(&builder, "- query: %s\n", explain.Query)
	if len(profile.Errors) > 0 {
		fmt.Fprintf(&builder, "- errors: %s\n", strings.Join(profile.Errors, "; "))
	}
	if len(explain.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(explain.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Resolved Profile\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "owner", profile.Owner)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(profile.Tags, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(profile.SuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "resolved_suite_profiles", strings.Join(profile.ResolvedSuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "severity", profile.Severity)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_path", profile.FromPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_method", profile.FromMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_headers", strings.Join(profile.FromHeaders, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_bucket_key", profile.FromBucketKey)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_graphql_operation", profile.FromGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_path", profile.ToPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_method", profile.ToMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_headers", strings.Join(profile.ToHeaders, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_bucket_key", profile.ToBucketKey)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_graphql_operation", profile.ToGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "gate_profiles", strings.Join(profile.GateProfiles, ", "))
	for _, gate := range routePolicyDiffSuiteProfileExplainGateRows(profile) {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, gate, "true")
	}
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "request_path", profile.RequestPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_until", profile.WaiverUntil)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_reason", profile.WaiverReason)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_blocked_reasons", strings.Join(profile.WaiverBlockedReasons, ", "))
	if len(explain.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Profile Chain\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range explain.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(entry.Name),
				routePolicyDiffSuiteMarkdownCell(entry.Owner),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func routePolicyDiffSuiteProfileExplainGateRows(profile routePolicyDiffSuiteResolvedProfile) []string {
	rows := []string{}
	if profile.FailOnChange {
		rows = append(rows, "fail_on_change")
	}
	if profile.FailOnGuardrailChange {
		rows = append(rows, "fail_on_guardrail_change")
	}
	if profile.FailOnIdentityProjectionChange {
		rows = append(rows, "fail_on_identity_projection_change")
	}
	if profile.FailOnGraphQLOperationChange {
		rows = append(rows, "fail_on_graphql_operation_change")
	}
	if profile.FailOnUnmatchedGraphQLOperation {
		rows = append(rows, "fail_on_unmatched_graphql_operation")
	}
	if profile.FailOnGraphQLOperationCatalogChange {
		rows = append(rows, "fail_on_graphql_operation_catalog_change")
	}
	if profile.FailOnPresetCatalogChange {
		rows = append(rows, "fail_on_preset_catalog_change")
	}
	return rows
}

func routePolicyDiffSuiteProfileCatalogReportFromReport(report routePolicyDiffSuiteReport) routePolicyDiffSuiteProfileCatalogReport {
	return routePolicyDiffSuiteProfileCatalogReport{
		Suite:                       strings.TrimSpace(report.Name),
		Total:                       len(report.SuiteProfileCatalog),
		ErrorCount:                  report.SuiteProfileErrorCount,
		Errors:                      append([]string(nil), report.SuiteProfileErrors...),
		DefinedSuiteProfiles:        append([]string(nil), report.DefinedSuiteProfiles...),
		UnusedSuiteProfiles:         append([]string(nil), report.UnusedSuiteProfiles...),
		SuiteProfileSummary:         append([]routePolicyDiffSuiteProfileSummary(nil), report.SuiteProfileSummary...),
		SuiteProfileCatalog:         append([]routePolicyDiffSuiteProfileCatalog(nil), report.SuiteProfileCatalog...),
		ProfiledSelectedCases:       report.ProfiledSelectedCases,
		UnprofiledSelectedCases:     report.UnprofiledSelectedCases,
		SuiteProfileCoveragePercent: report.SuiteProfileCoveragePercent,
	}
}

func formatRoutePolicyDiffSuiteProfileCatalogReport(report routePolicyDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	catalog := routePolicyDiffSuiteProfileCatalogReportFromReport(report)
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(catalog, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteProfileCatalogMarkdown(catalog)), nil
	default:
		return nil, fmt.Errorf("--list-suite-profiles supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteProfileCatalogMarkdown(catalog routePolicyDiffSuiteProfileCatalogReport) string {
	var builder strings.Builder
	builder.WriteString("# Iket Route Policy Diff Suite Profile Catalog\n\n")
	if catalog.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", catalog.Suite)
	}
	fmt.Fprintf(&builder, "- total: %d\n", catalog.Total)
	if catalog.ErrorCount > 0 {
		fmt.Fprintf(&builder, "- errors: %d\n", catalog.ErrorCount)
	}
	if len(catalog.UnusedSuiteProfiles) > 0 {
		fmt.Fprintf(&builder, "- unused_suite_profiles: %s\n", strings.Join(catalog.UnusedSuiteProfiles, ", "))
	}
	if catalog.ProfiledSelectedCases > 0 || catalog.UnprofiledSelectedCases > 0 {
		fmt.Fprintf(&builder, "- profiled_selected_cases: %d\n", catalog.ProfiledSelectedCases)
		fmt.Fprintf(&builder, "- unprofiled_selected_cases: %d\n", catalog.UnprofiledSelectedCases)
		fmt.Fprintf(&builder, "- suite_profile_coverage_percent: %.2f\n", catalog.SuiteProfileCoveragePercent)
	}
	if len(catalog.Errors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(catalog.Errors, "; "))
	}
	builder.WriteString("\n| Suite Profile | Owner | Tags | Severity | Includes | Resolved | Cases | Selected | Case Names | Selected Case Names | Errors |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	summaryByName := map[string]routePolicyDiffSuiteProfileSummary{}
	for _, summary := range catalog.SuiteProfileSummary {
		summaryByName[strings.ToLower(strings.TrimSpace(summary.Name))] = summary
	}
	for _, entry := range catalog.SuiteProfileCatalog {
		summary := summaryByName[strings.ToLower(strings.TrimSpace(entry.Name))]
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s | %s | %s | %s | %d | %d | %s | %s | %s |\n",
			routePolicyDiffSuiteMarkdownCell(entry.Name),
			routePolicyDiffSuiteMarkdownCell(entry.Owner),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
			routePolicyDiffSuiteMarkdownCell(entry.Severity),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
			summary.Total,
			summary.Selected,
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.CaseNames, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SelectedCaseNames, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
		)
	}
	return builder.String()
}

func routePolicyDiffSuiteCaseCatalogFromReport(report routePolicyDiffSuiteReport) routePolicyDiffSuiteCaseCatalog {
	catalog := routePolicyDiffSuiteCaseCatalog{
		Suite:                       strings.TrimSpace(report.Name),
		Total:                       report.Total,
		Selected:                    report.Selected,
		Skipped:                     report.Skipped,
		Validated:                   report.Validated,
		Errors:                      report.Errors,
		MetadataErrors:              report.MetadataErrors,
		SuiteProfileErrorCount:      report.SuiteProfileErrorCount,
		SuiteProfileErrors:          append([]string(nil), report.SuiteProfileErrors...),
		DefinedSuiteProfiles:        append([]string(nil), report.DefinedSuiteProfiles...),
		UnusedSuiteProfiles:         append([]string(nil), report.UnusedSuiteProfiles...),
		DuplicateCaseCount:          report.DuplicateCaseCount,
		DuplicateCaseNameCount:      report.DuplicateCaseNameCount,
		DuplicateCaseNames:          append([]string(nil), report.DuplicateCaseNames...),
		ProfiledSelectedCases:       report.ProfiledSelectedCases,
		UnprofiledSelectedCases:     report.UnprofiledSelectedCases,
		UnprofiledSelectedCaseNames: append([]string(nil), report.UnprofiledSelectedCaseNames...),
		SuiteProfileCoveragePercent: report.SuiteProfileCoveragePercent,
		Cases:                       make([]routePolicyDiffSuiteCaseCatalogEntry, 0, len(report.Cases)),
		SuiteProfileCatalog:         append([]routePolicyDiffSuiteProfileCatalog(nil), report.SuiteProfileCatalog...),
		StatusSummary:               append([]routePolicyDiffSuiteStatusSummary(nil), report.StatusSummary...),
		OwnerSummary:                append([]routePolicyDiffSuiteOwnerSummary(nil), report.OwnerSummary...),
		TagSummary:                  append([]routePolicyDiffSuiteTagSummary(nil), report.TagSummary...),
		SeveritySummary:             append([]routePolicyDiffSuiteSeveritySummary(nil), report.SeveritySummary...),
		SuiteProfileSummary:         append([]routePolicyDiffSuiteProfileSummary(nil), report.SuiteProfileSummary...),
		WaiverSummary:               append([]routePolicyDiffSuiteWaiverSummary(nil), report.WaiverSummary...),
	}
	for _, caseReport := range report.Cases {
		entry := routePolicyDiffSuiteCaseCatalogEntry{
			Name:                                routePolicyDiffSuiteCaseReportName(caseReport),
			Selected:                            caseReport.Status != "skipped",
			Status:                              strings.TrimSpace(caseReport.Status),
			Reason:                              strings.TrimSpace(caseReport.Reason),
			Owner:                               strings.TrimSpace(caseReport.Owner),
			Tags:                                append([]string(nil), caseReport.Tags...),
			Severity:                            strings.TrimSpace(caseReport.Severity),
			SuiteProfiles:                       append([]string(nil), caseReport.SuiteProfiles...),
			FromPath:                            strings.TrimSpace(caseReport.FromPath),
			FromMethod:                          strings.TrimSpace(caseReport.FromMethod),
			FromHeaders:                         append([]string(nil), caseReport.FromHeaders...),
			FromBucketKey:                       strings.TrimSpace(caseReport.FromBucketKey),
			FromGraphQLOperation:                strings.TrimSpace(caseReport.FromGraphQLOperation),
			ToPath:                              strings.TrimSpace(caseReport.ToPath),
			ToMethod:                            strings.TrimSpace(caseReport.ToMethod),
			ToHeaders:                           append([]string(nil), caseReport.ToHeaders...),
			ToBucketKey:                         strings.TrimSpace(caseReport.ToBucketKey),
			ToGraphQLOperation:                  strings.TrimSpace(caseReport.ToGraphQLOperation),
			GateProfiles:                        append([]string(nil), caseReport.GateProfiles...),
			FailOnChange:                        caseReport.FailOnChange,
			FailOnGuardrailChange:               caseReport.FailOnGuardrailChange,
			FailOnIdentityProjectionChange:      caseReport.FailOnIdentityProjectionChange,
			FailOnGraphQLOperationChange:        caseReport.FailOnGraphQLOperationChange,
			FailOnUnmatchedGraphQLOperation:     caseReport.FailOnUnmatchedGraphQLOperation,
			FailOnGraphQLOperationCatalogChange: caseReport.FailOnGraphQLOperationCatalogChange,
			FailOnPresetCatalogChange:           caseReport.FailOnPresetCatalogChange,
			Path:                                strings.TrimSpace(caseReport.Path),
			WaiverExpired:                       caseReport.WaiverExpired,
			WaiverExpiring:                      caseReport.WaiverExpiring,
			MetadataErrors:                      append([]string(nil), caseReport.MetadataErrors...),
			Error:                               strings.TrimSpace(caseReport.Error),
		}
		if caseReport.Waiver != nil {
			entry.WaiverUntil = strings.TrimSpace(caseReport.Waiver.Until)
			entry.WaiverExpiresAt = strings.TrimSpace(caseReport.Waiver.ExpiresAt)
		}
		catalog.Cases = append(catalog.Cases, entry)
	}
	return catalog
}

func formatRoutePolicyDiffSuiteCaseCatalog(report routePolicyDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	catalog := routePolicyDiffSuiteCaseCatalogFromReport(report)
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(catalog, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteCaseCatalogMarkdown(catalog)), nil
	default:
		return nil, fmt.Errorf("--list-cases supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteCaseCatalogMarkdown(catalog routePolicyDiffSuiteCaseCatalog) string {
	var builder strings.Builder
	builder.WriteString("# Iket Route Policy Diff Suite Case Catalog\n\n")
	if catalog.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", catalog.Suite)
	}
	fmt.Fprintf(&builder, "- total: %d\n", catalog.Total)
	fmt.Fprintf(&builder, "- selected: %d\n", catalog.Selected)
	fmt.Fprintf(&builder, "- skipped: %d\n", catalog.Skipped)
	if catalog.Validated > 0 {
		fmt.Fprintf(&builder, "- validated: %d\n", catalog.Validated)
	}
	if catalog.Errors > 0 {
		fmt.Fprintf(&builder, "- errors: %d\n", catalog.Errors)
	}
	if catalog.MetadataErrors > 0 {
		fmt.Fprintf(&builder, "- metadata_errors: %d\n", catalog.MetadataErrors)
	}
	if catalog.SuiteProfileErrorCount > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %d\n", catalog.SuiteProfileErrorCount)
	}
	if catalog.DuplicateCaseNameCount > 0 {
		fmt.Fprintf(&builder, "- duplicate_case_names: %s\n", strings.Join(catalog.DuplicateCaseNames, ", "))
	}
	if catalog.Selected > 0 {
		fmt.Fprintf(&builder, "- suite_profile_coverage_percent: %.2f\n", catalog.SuiteProfileCoveragePercent)
	}
	builder.WriteString("\n| Case | Selected | Status | Owner | Tags | Suite Profiles | Severity | From | To | Gate Profiles | Waiver | Reason |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, entry := range catalog.Cases {
		reason := entry.Reason
		if reason == "" && entry.Error != "" {
			reason = entry.Error
		}
		if reason == "" && len(entry.MetadataErrors) > 0 {
			reason = strings.Join(entry.MetadataErrors, ", ")
		}
		waiver := entry.WaiverUntil
		if entry.WaiverExpired {
			waiver += " (expired)"
		} else if entry.WaiverExpiring {
			waiver += " (expiring)"
		}
		fmt.Fprintf(
			&builder,
			"| %s | %t | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			routePolicyDiffSuiteMarkdownCell(entry.Name),
			entry.Selected,
			routePolicyDiffSuiteMarkdownCell(entry.Status),
			routePolicyDiffSuiteMarkdownCell(entry.Owner),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
			routePolicyDiffSuiteMarkdownCell(entry.Severity),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteCaseCatalogEndpoint(entry.FromMethod, entry.FromPath, entry.FromGraphQLOperation)),
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteCaseCatalogEndpoint(entry.ToMethod, entry.ToPath, entry.ToGraphQLOperation)),
			routePolicyDiffSuiteMarkdownCell(strings.Join(entry.GateProfiles, ", ")),
			routePolicyDiffSuiteMarkdownCell(waiver),
			routePolicyDiffSuiteMarkdownCell(reason),
		)
	}
	return builder.String()
}

func routePolicyDiffSuiteCaseCatalogEndpoint(method string, path string, operation string) string {
	parts := []string{}
	if trimmedMethod := strings.TrimSpace(method); trimmedMethod != "" {
		parts = append(parts, trimmedMethod)
	}
	if trimmedPath := strings.TrimSpace(path); trimmedPath != "" {
		parts = append(parts, trimmedPath)
	}
	result := strings.Join(parts, " ")
	if trimmedOperation := strings.TrimSpace(operation); trimmedOperation != "" {
		if result == "" {
			return trimmedOperation
		}
		return result + "#" + trimmedOperation
	}
	return result
}

func formatRoutePolicyDiffSuiteCaseExplain(explain routePolicyDiffSuiteCaseExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeRoutePolicyDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatRoutePolicyDiffSuiteCaseExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-case supports --format json or markdown")
	}
}

func formatRoutePolicyDiffSuiteCaseExplainMarkdown(explain routePolicyDiffSuiteCaseExplain) string {
	caseReport := explain.Case
	name := routePolicyDiffSuiteCaseReportName(caseReport)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite Case Explain: %s\n\n", name)
	if explain.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", explain.Suite)
	}
	fmt.Fprintf(&builder, "- query: %s\n", explain.Query)
	fmt.Fprintf(&builder, "- status: %s\n", caseReport.Status)
	if caseReport.Reason != "" {
		fmt.Fprintf(&builder, "- reason: %s\n", caseReport.Reason)
	}
	if caseReport.Error != "" {
		fmt.Fprintf(&builder, "- error: %s\n", caseReport.Error)
	}
	if len(caseReport.MetadataErrors) > 0 {
		fmt.Fprintf(&builder, "- metadata_errors: %s\n", strings.Join(caseReport.MetadataErrors, ", "))
	}
	if len(explain.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(explain.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Resolved Case\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "owner", caseReport.Owner)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(caseReport.Tags, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(caseReport.SuiteProfiles, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "severity", caseReport.Severity)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_path", caseReport.FromPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_method", caseReport.FromMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_headers", strings.Join(caseReport.FromHeaders, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_bucket_key", caseReport.FromBucketKey)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "from_graphql_operation", caseReport.FromGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_path", caseReport.ToPath)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_method", caseReport.ToMethod)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_headers", strings.Join(caseReport.ToHeaders, ", "))
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_bucket_key", caseReport.ToBucketKey)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "to_graphql_operation", caseReport.ToGraphQLOperation)
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "gate_profiles", strings.Join(caseReport.GateProfiles, ", "))
	for _, gate := range routePolicyDiffSuiteExplainGateRows(caseReport) {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, gate, "true")
	}
	routePolicyDiffSuiteExplainMarkdownRow(&builder, "path", caseReport.Path)
	if caseReport.Waiver != nil {
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_until", caseReport.Waiver.Until)
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_reason", caseReport.Waiver.Reason)
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_blocked_reasons", strings.Join(caseReport.Waiver.BlockedReasons, ", "))
		if caseReport.Waiver.ExpiresAt != "" {
			routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_expires_at", caseReport.Waiver.ExpiresAt)
		}
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_expired", fmt.Sprintf("%t", caseReport.WaiverExpired))
		routePolicyDiffSuiteExplainMarkdownRow(&builder, "waiver_expiring", fmt.Sprintf("%t", caseReport.WaiverExpiring))
	}
	if len(explain.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Resolved Suite Profiles\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range explain.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(entry.Name),
				routePolicyDiffSuiteMarkdownCell(entry.Owner),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func routePolicyDiffSuiteExplainGateRows(caseReport routePolicyDiffSuiteCaseReport) []string {
	rows := []string{}
	if caseReport.FailOnChange {
		rows = append(rows, "fail_on_change")
	}
	if caseReport.FailOnGuardrailChange {
		rows = append(rows, "fail_on_guardrail_change")
	}
	if caseReport.FailOnIdentityProjectionChange {
		rows = append(rows, "fail_on_identity_projection_change")
	}
	if caseReport.FailOnGraphQLOperationChange {
		rows = append(rows, "fail_on_graphql_operation_change")
	}
	if caseReport.FailOnUnmatchedGraphQLOperation {
		rows = append(rows, "fail_on_unmatched_graphql_operation")
	}
	if caseReport.FailOnGraphQLOperationCatalogChange {
		rows = append(rows, "fail_on_graphql_operation_catalog_change")
	}
	if caseReport.FailOnPresetCatalogChange {
		rows = append(rows, "fail_on_preset_catalog_change")
	}
	return rows
}

func routePolicyDiffSuiteExplainMarkdownRow(builder *strings.Builder, field string, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	fmt.Fprintf(builder, "| %s | %s |\n", routePolicyDiffSuiteMarkdownCell(field), routePolicyDiffSuiteMarkdownCell(value))
}

func loadRoutePolicyDiffSuiteBaseline(path string) (routePolicyDiffSuiteBaseline, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return routePolicyDiffSuiteBaseline{}, fmt.Errorf("failed to read route-policy-diff-suite baseline: %w", err)
	}
	var baseline routePolicyDiffSuiteBaseline
	if err := yaml.Unmarshal(data, &baseline); err != nil {
		return routePolicyDiffSuiteBaseline{}, fmt.Errorf("failed to parse route-policy-diff-suite baseline: %w", err)
	}
	if baseline.Version != 0 && baseline.Version != 1 {
		return routePolicyDiffSuiteBaseline{}, fmt.Errorf("unsupported route-policy-diff-suite baseline version %d", baseline.Version)
	}
	return baseline, nil
}

func writeRoutePolicyDiffSuiteBaseline(path string, baseline routePolicyDiffSuiteBaseline) error {
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if err := os.WriteFile(strings.TrimSpace(path), data, 0o644); err != nil {
		return fmt.Errorf("failed to write route-policy-diff-suite baseline: %w", err)
	}
	return nil
}

func routePolicyDiffSuiteBaselineFromReportAt(report routePolicyDiffSuiteReport, now time.Time) routePolicyDiffSuiteBaseline {
	baseline := routePolicyDiffSuiteBaseline{
		Version:     1,
		Name:        strings.TrimSpace(report.Name),
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Cases:       []routePolicyDiffSuiteBaselineCase{},
	}
	for _, caseReport := range report.Cases {
		status := routePolicyDiffSuiteCaseBaselineStatus(caseReport)
		if !routePolicyDiffSuiteStatusBaselineEligible(status) {
			continue
		}
		fingerprint := caseReport.BaselineFingerprint
		if fingerprint == "" {
			fingerprint = routePolicyDiffSuiteCaseBaselineFingerprint(caseReport)
		}
		baseline.Cases = append(baseline.Cases, routePolicyDiffSuiteBaselineCase{
			Name:           routePolicyDiffSuiteCaseReportName(caseReport),
			Status:         status,
			Fingerprint:    fingerprint,
			Owner:          strings.TrimSpace(caseReport.Owner),
			Tags:           append([]string(nil), caseReport.Tags...),
			Severity:       strings.TrimSpace(caseReport.Severity),
			Path:           strings.TrimSpace(caseReport.Path),
			Reason:         strings.TrimSpace(caseReport.Reason),
			BlockedReasons: normalizedRoutePolicyDiffSuiteBlockedReasons(caseReport.BlockedReasons),
		})
	}
	return baseline
}

func formatRoutePolicyDiffSuiteJUnit(report routePolicyDiffSuiteReport) ([]byte, error) {
	suiteName := strings.TrimSpace(report.Name)
	if suiteName == "" {
		suiteName = "route-policy-diff-suite"
	}
	suiteGateFailures := routePolicyDiffSuiteStructuredSuiteGateFailures(report)
	suite := routePolicyDiffSuiteJUnitTestSuite{
		Name:      suiteName,
		Tests:     len(report.Cases) + len(report.SuiteProfileErrors) + len(suiteGateFailures),
		TestCases: make([]routePolicyDiffSuiteJUnitTestCase, 0, len(report.Cases)+len(report.SuiteProfileErrors)+len(suiteGateFailures)),
	}
	for _, suiteProfileError := range report.SuiteProfileErrors {
		profileName, errorDetail := routePolicyDiffSuiteProfileCatalogErrorParts(suiteProfileError)
		testName := "suite-profile-catalog"
		textLines := []string{
			"suite=" + suiteName,
			"status=error",
			"suite_profile_error=" + suiteProfileError,
		}
		if profileName != "" {
			testName += "/" + profileName
			textLines = append(textLines, "suite_profile="+profileName)
		}
		if errorDetail != "" && errorDetail != suiteProfileError {
			textLines = append(textLines, "suite_profile_error_detail="+errorDetail)
		}
		suite.Errors++
		suite.TestCases = append(suite.TestCases, routePolicyDiffSuiteJUnitTestCase{
			Name:      testName,
			ClassName: "iket.route_policy_diff_suite",
			Error: &routePolicyDiffSuiteJUnitProblem{
				Message: suiteProfileError,
				Type:    "route-policy-diff-suite-profile-catalog",
				Text:    strings.Join(textLines, "\n"),
			},
		})
	}
	for _, caseReport := range report.Cases {
		testCase := routePolicyDiffSuiteJUnitTestCase{
			Name:      routePolicyDiffSuiteCaseReportName(caseReport),
			ClassName: "iket.route_policy_diff_suite",
			SystemOut: routePolicyDiffSuiteCaseCIMessage(report, caseReport),
		}
		switch {
		case caseReport.Status == "error":
			suite.Errors++
			testCase.Error = &routePolicyDiffSuiteJUnitProblem{
				Message: routePolicyDiffSuiteCaseIssueTitle(caseReport),
				Type:    "route-policy-diff-suite-error",
				Text:    routePolicyDiffSuiteCaseCIMessage(report, caseReport),
			}
		case routePolicyDiffSuiteCaseGateFailed(report, caseReport):
			suite.Failures++
			testCase.Failure = &routePolicyDiffSuiteJUnitProblem{
				Message: routePolicyDiffSuiteCaseIssueTitle(caseReport),
				Type:    "route-policy-diff-suite-gate",
				Text:    routePolicyDiffSuiteCaseCIMessage(report, caseReport),
			}
		case caseReport.Status == "skipped":
			suite.Skipped++
			testCase.Skipped = &routePolicyDiffSuiteJUnitSkipped{
				Message: routePolicyDiffSuiteCaseIssueTitle(caseReport),
				Text:    routePolicyDiffSuiteCaseCIMessage(report, caseReport),
			}
		}
		suite.TestCases = append(suite.TestCases, testCase)
	}
	for _, gateFailure := range suiteGateFailures {
		suite.Failures++
		suite.TestCases = append(suite.TestCases, routePolicyDiffSuiteJUnitSuiteGateTestCase(report, gateFailure))
	}
	testSuites := routePolicyDiffSuiteJUnitTestSuites{
		Name:     suiteName,
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Errors:   suite.Errors,
		Skipped:  suite.Skipped,
		Suites:   []routePolicyDiffSuiteJUnitTestSuite{suite},
	}
	data, err := xml.MarshalIndent(testSuites, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), data...), nil
}

func routePolicyDiffSuiteStructuredSuiteGateFailures(report routePolicyDiffSuiteReport) []string {
	if len(report.GateFailures) == 0 {
		return nil
	}
	caseLevel := map[string]struct{}{
		"blocked":             {},
		"expired_waiver":      {},
		"fail_on_skipped":     {},
		"fail_on_warning":     {},
		"max_skipped":         {},
		"max_warnings":        {},
		"suite_profile_error": {},
		"waiver_expiring":     {},
	}
	failures := []string{}
	for _, gateFailure := range report.GateFailures {
		normalized := strings.TrimSpace(gateFailure)
		if normalized == "" {
			continue
		}
		if _, ok := caseLevel[normalized]; ok {
			continue
		}
		failures = append(failures, normalized)
	}
	return failures
}

func routePolicyDiffSuiteJUnitSuiteGateTestCase(report routePolicyDiffSuiteReport, gateFailure string) routePolicyDiffSuiteJUnitTestCase {
	text := routePolicyDiffSuiteSuiteGateCIMessage(report, gateFailure)
	return routePolicyDiffSuiteJUnitTestCase{
		Name:      "suite-gate/" + strings.TrimSpace(gateFailure),
		ClassName: "iket.route_policy_diff_suite.gate",
		Failure: &routePolicyDiffSuiteJUnitProblem{
			Message: routePolicyDiffSuiteSuiteGateIssueTitle(report, gateFailure),
			Type:    "route-policy-diff-suite-gate",
			Text:    text,
		},
		SystemOut: text,
	}
}

func formatRoutePolicyDiffSuiteSARIF(report routePolicyDiffSuiteReport) ([]byte, error) {
	payload := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []interface{}{
			map[string]interface{}{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":            "iket route-policy-diff-suite",
						"semanticVersion": "1.0.0",
						"rules":           routePolicyDiffSuiteSARIFRules(),
					},
				},
				"results": routePolicyDiffSuiteSARIFResults(report),
			},
		},
	}
	return json.MarshalIndent(payload, "", "  ")
}

func routePolicyDiffSuiteSARIFRules() []interface{} {
	return []interface{}{
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.blocked", "Blocked route policy diff", "A route policy diff failed an enforcing gate."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.warning", "Warning route policy diff", "A route policy diff matched warning severity."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.error", "Suite execution error", "A route policy diff suite case could not be evaluated."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.metadata", "Suite metadata error", "A selected route policy diff suite case is missing required governance metadata."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.skipped", "Skipped case gate", "A route policy diff suite skipped case violated skipped-case governance."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.expired-waiver", "Expired waiver", "A selected route policy diff suite case contains an expired waiver."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.expiring-waiver", "Expiring waiver", "An active selected route policy diff suite waiver is close to expiry."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.baseline-miss", "Unbaselined route policy diff", "A route policy diff finding is new or changed compared with the supplied baseline."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.profile-catalog", "Suite profile catalog error", "A route policy diff suite profile catalog contains an invalid profile reference, cycle, duplicate, or empty name."),
		routePolicyDiffSuiteSARIFRule("route-policy-diff-suite.gate", "Suite gate failure", "A route policy diff suite-level governance gate failed."),
	}
}

func routePolicyDiffSuiteSARIFRule(id, name, text string) map[string]interface{} {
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

func routePolicyDiffSuiteSARIFResults(report routePolicyDiffSuiteReport) []interface{} {
	results := []interface{}{}
	for _, suiteProfileError := range report.SuiteProfileErrors {
		results = append(results, routePolicyDiffSuiteSARIFCatalogResult(report, suiteProfileError))
	}
	for _, caseReport := range report.Cases {
		switch {
		case len(caseReport.MetadataErrors) > 0:
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, "route-policy-diff-suite.metadata", "error"))
		case caseReport.Status == "error":
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, "route-policy-diff-suite.error", "error"))
		}
		if caseReport.Status == "blocked" {
			ruleID := "route-policy-diff-suite.blocked"
			if report.BaselineApplied && !caseReport.BaselineMatched {
				ruleID = "route-policy-diff-suite.baseline-miss"
			}
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, ruleID, "error"))
		}
		if caseReport.Status == "warned" {
			level := "warning"
			ruleID := "route-policy-diff-suite.warning"
			if report.BaselineApplied && !caseReport.BaselineMatched {
				ruleID = "route-policy-diff-suite.baseline-miss"
			}
			if routePolicyDiffSuiteCaseGateFailed(report, caseReport) {
				level = "error"
			}
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, ruleID, level))
		}
		if routePolicyDiffSuiteSkippedCaseGateFailed(report, caseReport) {
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, "route-policy-diff-suite.skipped", "error"))
		}
		if caseReport.WaiverExpired {
			level := "warning"
			if routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
				level = "error"
			}
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, "route-policy-diff-suite.expired-waiver", level))
		}
		if caseReport.WaiverExpiring {
			level := "warning"
			if routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
				level = "error"
			}
			results = append(results, routePolicyDiffSuiteSARIFResult(report, caseReport, "route-policy-diff-suite.expiring-waiver", level))
		}
	}
	for _, gateFailure := range routePolicyDiffSuiteStructuredSuiteGateFailures(report) {
		results = append(results, routePolicyDiffSuiteSARIFSuiteGateResult(report, gateFailure))
	}
	return results
}

func routePolicyDiffSuiteSARIFCatalogResult(report routePolicyDiffSuiteReport, suiteProfileError string) map[string]interface{} {
	profileName, errorDetail := routePolicyDiffSuiteProfileCatalogErrorParts(suiteProfileError)
	locationName := "suite-profile-catalog"
	fullyQualifiedName := routePolicyDiffSuiteReportName(report) + ".suite-profile-catalog"
	if profileName != "" {
		locationName = "suite-profile:" + profileName
		fullyQualifiedName += "." + profileName
	}
	properties := map[string]interface{}{
		"suite":               routePolicyDiffSuiteReportName(report),
		"suite_profile_error": suiteProfileError,
	}
	if profileName != "" {
		properties["suite_profile"] = profileName
	}
	if errorDetail != "" && errorDetail != suiteProfileError {
		properties["suite_profile_error_detail"] = errorDetail
	}
	result := map[string]interface{}{
		"ruleId": "route-policy-diff-suite.profile-catalog",
		"level":  "error",
		"message": map[string]interface{}{
			"text": suiteProfileError,
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               locationName,
						"fullyQualifiedName": fullyQualifiedName,
						"kind":               "configuration",
					},
				},
			},
		},
		"properties": properties,
	}
	result["partialFingerprints"] = map[string]interface{}{
		"suiteProfileCatalogError": routePolicyDiffSuiteProfileCatalogErrorFingerprint(suiteProfileError),
	}
	return result
}

func routePolicyDiffSuiteProfileCatalogErrorParts(suiteProfileError string) (string, string) {
	trimmed := strings.TrimSpace(suiteProfileError)
	const prefix = "suite_profile:"
	if !strings.HasPrefix(trimmed, prefix) {
		return "", trimmed
	}
	remaining := strings.TrimPrefix(trimmed, prefix)
	profileName, detail, ok := strings.Cut(remaining, ":")
	if !ok {
		return strings.TrimSpace(profileName), ""
	}
	return strings.TrimSpace(profileName), strings.TrimSpace(detail)
}

func routePolicyDiffSuiteProfileCatalogErrorFingerprint(suiteProfileError string) string {
	profileName, errorDetail := routePolicyDiffSuiteProfileCatalogErrorParts(suiteProfileError)
	payload := struct {
		Profile string `json:"profile,omitempty"`
		Detail  string `json:"detail,omitempty"`
		Error   string `json:"error"`
	}{
		Profile: strings.TrimSpace(profileName),
		Detail:  strings.TrimSpace(errorDetail),
		Error:   strings.TrimSpace(suiteProfileError),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func routePolicyDiffSuiteSARIFSuiteGateResult(report routePolicyDiffSuiteReport, gateFailure string) map[string]interface{} {
	gateFailure = strings.TrimSpace(gateFailure)
	return map[string]interface{}{
		"ruleId": "route-policy-diff-suite.gate",
		"level":  "error",
		"message": map[string]interface{}{
			"text": routePolicyDiffSuiteSuiteGateCIMessage(report, gateFailure),
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               gateFailure,
						"fullyQualifiedName": "route-policy-diff-suite.gate." + gateFailure,
						"kind":               "configuration",
					},
				},
			},
		},
		"partialFingerprints": map[string]interface{}{
			"suiteGate": routePolicyDiffSuiteSuiteGateFingerprint(report, gateFailure),
		},
		"properties": routePolicyDiffSuiteSARIFSuiteGateProperties(report, gateFailure),
	}
}

func routePolicyDiffSuiteSuiteGateFingerprint(report routePolicyDiffSuiteReport, gateFailure string) string {
	payload := struct {
		Suite   string `json:"suite"`
		Gate    string `json:"gate"`
		Message string `json:"message"`
	}{
		Suite:   routePolicyDiffSuiteReportName(report),
		Gate:    strings.TrimSpace(gateFailure),
		Message: routePolicyDiffSuiteSuiteGateIssueTitle(report, gateFailure),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func routePolicyDiffSuiteSARIFResult(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport, ruleID, level string) map[string]interface{} {
	result := map[string]interface{}{
		"ruleId": ruleID,
		"level":  level,
		"message": map[string]interface{}{
			"text": routePolicyDiffSuiteCaseCIMessage(report, caseReport),
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               routePolicyDiffSuiteCaseReportName(caseReport),
						"fullyQualifiedName": "route-policy-diff-suite." + routePolicyDiffSuiteCaseReportName(caseReport),
						"kind":               "test",
					},
				},
			},
		},
		"properties": routePolicyDiffSuiteSARIFProperties(caseReport),
	}
	if partialFingerprints := routePolicyDiffSuiteSARIFPartialFingerprints(report, caseReport, ruleID); len(partialFingerprints) > 0 {
		result["partialFingerprints"] = partialFingerprints
	}
	return result
}

func routePolicyDiffSuiteSARIFPartialFingerprints(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport, ruleID string) map[string]interface{} {
	switch ruleID {
	case "route-policy-diff-suite.skipped":
		return map[string]interface{}{
			"skippedGate": routePolicyDiffSuiteSkippedGateFingerprint(report, caseReport),
		}
	default:
		return map[string]interface{}{
			"routePolicyFinding": routePolicyDiffSuiteSARIFCaseFingerprint(report, caseReport, ruleID),
		}
	}
}

func routePolicyDiffSuiteSkippedGateFingerprint(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport) string {
	payload := struct {
		Suite  string `json:"suite"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Reason string `json:"reason,omitempty"`
	}{
		Suite:  routePolicyDiffSuiteReportName(report),
		Name:   routePolicyDiffSuiteCaseReportName(caseReport),
		Status: strings.TrimSpace(caseReport.Status),
		Reason: strings.TrimSpace(caseReport.Reason),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func routePolicyDiffSuiteSARIFCaseFingerprint(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport, ruleID string) string {
	blockedReasons := normalizedRoutePolicyDiffSuiteBlockedReasons(caseReport.BlockedReasons)
	sort.Strings(blockedReasons)
	metadataErrors := uniqueSortedRoutePolicyDiffSuiteErrors(caseReport.MetadataErrors)
	payload := struct {
		Suite           string   `json:"suite"`
		RuleID          string   `json:"rule_id"`
		Name            string   `json:"name"`
		Status          string   `json:"status"`
		Path            string   `json:"path,omitempty"`
		Reason          string   `json:"reason,omitempty"`
		Issue           string   `json:"issue,omitempty"`
		BlockedReasons  []string `json:"blocked_reasons,omitempty"`
		MetadataErrors  []string `json:"metadata_errors,omitempty"`
		WaiverExpired   bool     `json:"waiver_expired,omitempty"`
		WaiverExpiring  bool     `json:"waiver_expiring,omitempty"`
		BaselineMatched bool     `json:"baseline_matched,omitempty"`
	}{
		Suite:           routePolicyDiffSuiteReportName(report),
		RuleID:          strings.TrimSpace(ruleID),
		Name:            routePolicyDiffSuiteCaseReportName(caseReport),
		Status:          strings.TrimSpace(caseReport.Status),
		Path:            strings.TrimSpace(caseReport.Path),
		Reason:          strings.TrimSpace(caseReport.Reason),
		Issue:           routePolicyDiffSuiteCaseIssueTitle(caseReport),
		BlockedReasons:  blockedReasons,
		MetadataErrors:  metadataErrors,
		WaiverExpired:   caseReport.WaiverExpired,
		WaiverExpiring:  caseReport.WaiverExpiring,
		BaselineMatched: caseReport.BaselineMatched,
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func routePolicyDiffSuiteSARIFProperties(caseReport routePolicyDiffSuiteCaseReport) map[string]interface{} {
	properties := map[string]interface{}{
		"status": caseReport.Status,
	}
	if caseReport.Owner != "" {
		properties["owner"] = caseReport.Owner
	}
	if len(caseReport.Tags) > 0 {
		properties["tags"] = caseReport.Tags
	}
	if len(caseReport.SuiteProfiles) > 0 {
		properties["suite_profiles"] = caseReport.SuiteProfiles
	}
	if caseReport.Severity != "" {
		properties["severity"] = caseReport.Severity
	}
	if caseReport.OriginalStatus != "" {
		properties["original_status"] = caseReport.OriginalStatus
	}
	if caseReport.BaselineMatched {
		properties["baseline_matched"] = true
	}
	if caseReport.BaselineFingerprint != "" {
		properties["baseline_fingerprint"] = caseReport.BaselineFingerprint
	}
	if caseReport.Path != "" {
		properties["path"] = caseReport.Path
	}
	if caseReport.HTTPStatus > 0 {
		properties["http_status"] = caseReport.HTTPStatus
	}
	if len(caseReport.BlockedReasons) > 0 {
		properties["blocked_reasons"] = caseReport.BlockedReasons
	}
	if len(caseReport.MetadataErrors) > 0 {
		properties["metadata_errors"] = caseReport.MetadataErrors
	}
	if caseReport.Waiver != nil {
		properties["waiver_until"] = caseReport.Waiver.Until
		properties["waiver_expires_at"] = caseReport.Waiver.ExpiresAt
	}
	return properties
}

func routePolicyDiffSuiteSARIFSuiteGateProperties(report routePolicyDiffSuiteReport, gateFailure string) map[string]interface{} {
	properties := map[string]interface{}{
		"gate_failure": strings.TrimSpace(gateFailure),
		"total":        report.Total,
		"selected":     report.Selected,
		"skipped":      report.Skipped,
		"blocked":      report.Blocked,
		"warned":       report.Warned,
		"waived":       report.Waived,
		"errors":       report.Errors,
	}
	if report.MinSelected > 0 {
		properties["min_selected"] = report.MinSelected
	}
	if report.MaxWaivers != nil {
		properties["max_waivers"] = *report.MaxWaivers
	}
	if len(report.UnusedSuiteProfiles) > 0 {
		properties["unused_suite_profiles"] = report.UnusedSuiteProfiles
	}
	if report.UnusedBaselineCount > 0 {
		properties["unused_baseline_count"] = report.UnusedBaselineCount
		properties["unused_baseline_cases"] = routePolicyDiffSuiteBaselineCasesText(report.UnusedBaselineCases)
	}
	if len(report.DuplicateCaseNames) > 0 {
		properties["duplicate_case_name_count"] = report.DuplicateCaseNameCount
		properties["duplicate_case_names"] = report.DuplicateCaseNames
	}
	if report.MinSuiteProfileCoverage != nil {
		properties["min_suite_profile_coverage"] = *report.MinSuiteProfileCoverage
		properties["suite_profile_coverage_percent"] = report.SuiteProfileCoveragePercent
	}
	return properties
}

func formatRoutePolicyDiffSuiteMarkdown(report routePolicyDiffSuiteReport) string {
	name := strings.TrimSpace(report.Name)
	if name == "" {
		name = "route-policy-diff-suite"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Route Policy Diff Suite: %s\n\n", name)
	if report.ValidationOnly {
		builder.WriteString("- validation_only: true\n")
	}
	if report.StrictCI {
		builder.WriteString("- strict_ci: true\n")
	}
	if report.AdoptionCI {
		builder.WriteString("- adoption_ci: true\n")
	}
	if report.FailOnSkipped {
		builder.WriteString("- fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	fmt.Fprintf(&builder, "- total: %d\n", report.Total)
	fmt.Fprintf(&builder, "- selected: %d\n", report.Selected)
	if report.Selected > 0 || report.MinSuiteProfileCoverage != nil {
		fmt.Fprintf(&builder, "- profiled_selected_cases: %d\n", report.ProfiledSelectedCases)
		fmt.Fprintf(&builder, "- unprofiled_selected_cases: %d\n", report.UnprofiledSelectedCases)
		if len(report.UnprofiledSelectedCaseNames) > 0 {
			fmt.Fprintf(&builder, "- unprofiled_selected_case_names: %s\n", strings.Join(report.UnprofiledSelectedCaseNames, ", "))
		}
		fmt.Fprintf(&builder, "- suite_profile_coverage_percent: %.2f\n", report.SuiteProfileCoveragePercent)
	}
	fmt.Fprintf(&builder, "- passed: %d\n", report.Passed)
	if report.ValidationOnly || report.Validated > 0 {
		fmt.Fprintf(&builder, "- validated: %d\n", report.Validated)
	}
	fmt.Fprintf(&builder, "- blocked: %d\n", report.Blocked)
	fmt.Fprintf(&builder, "- warned: %d\n", report.Warned)
	fmt.Fprintf(&builder, "- waived: %d\n", report.Waived)
	fmt.Fprintf(&builder, "- skipped: %d\n", report.Skipped)
	if report.BaselineApplied || report.Baselined > 0 || report.BaselineMisses > 0 {
		fmt.Fprintf(&builder, "- baselined: %d\n", report.Baselined)
		fmt.Fprintf(&builder, "- baseline_misses: %d\n", report.BaselineMisses)
		if report.UnusedBaselineCount > 0 {
			fmt.Fprintf(&builder, "- unused_baseline_count: %d\n", report.UnusedBaselineCount)
			fmt.Fprintf(&builder, "- unused_baseline_cases: %s\n", routePolicyDiffSuiteBaselineCasesText(report.UnusedBaselineCases))
		}
	}
	fmt.Fprintf(&builder, "- errors: %d\n", report.Errors)
	if report.ExpiredWaivers > 0 || report.ExpiringWaivers > 0 {
		fmt.Fprintf(&builder, "- expired_waivers: %d\n", report.ExpiredWaivers)
		fmt.Fprintf(&builder, "- expiring_waivers: %d\n", report.ExpiringWaivers)
	}
	if report.MetadataErrors > 0 {
		fmt.Fprintf(&builder, "- metadata_errors: %d\n", report.MetadataErrors)
	}
	if len(report.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_error_count: %d\n", report.SuiteProfileErrorCount)
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(report.SuiteProfileErrors, "; "))
	}
	if len(report.DefinedSuiteProfiles) > 0 {
		fmt.Fprintf(&builder, "- defined_suite_profiles: %s\n", strings.Join(report.DefinedSuiteProfiles, ", "))
	}
	if len(report.UnusedSuiteProfiles) > 0 {
		fmt.Fprintf(&builder, "- unused_suite_profiles: %s\n", strings.Join(report.UnusedSuiteProfiles, ", "))
	}
	if len(report.DuplicateCaseNames) > 0 {
		fmt.Fprintf(&builder, "- duplicate_case_count: %d\n", report.DuplicateCaseCount)
		fmt.Fprintf(&builder, "- duplicate_case_name_count: %d\n", report.DuplicateCaseNameCount)
		fmt.Fprintf(&builder, "- duplicate_case_names: %s\n", strings.Join(report.DuplicateCaseNames, ", "))
		if len(report.DuplicateCaseNameDetails) > 0 {
			fmt.Fprintf(&builder, "- duplicate_case_name_details: %s\n", routePolicyDiffSuiteDuplicateNameDetailsText(report.DuplicateCaseNameDetails))
		}
	}
	if len(report.UnprofiledCases) > 0 {
		fmt.Fprintf(&builder, "- unprofiled_cases: %s\n", strings.Join(report.UnprofiledCases, ", "))
	}
	if len(report.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Suite Profile Catalog\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range report.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s |\n",
				routePolicyDiffSuiteMarkdownCell(entry.Name),
				routePolicyDiffSuiteMarkdownCell(entry.Owner),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				routePolicyDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	if len(report.StatusSummary) > 0 {
		builder.WriteString("\n## Status Summary\n\n")
		builder.WriteString("| Status | Cases | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, status := range report.StatusSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(status.Status),
				status.Cases,
				status.MetadataErrors,
				status.ExpiredWaivers,
				status.ExpiringWaivers,
			)
		}
	}
	if len(report.WaiverSummary) > 0 {
		builder.WriteString("\n## Waiver Summary\n\n")
		builder.WriteString("| Waiver State | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, waiver := range report.WaiverSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(waiver.State),
				waiver.Cases,
				waiver.Selected,
				waiver.Passed,
				waiver.Validated,
				waiver.Blocked,
				waiver.Warned,
				waiver.Waived,
				waiver.Baselined,
				waiver.Skipped,
				waiver.Errors,
				waiver.MetadataErrors,
				waiver.ExpiredWaivers,
				waiver.ExpiringWaivers,
			)
		}
	}
	if len(report.BaselineSummary) > 0 {
		builder.WriteString("\n## Baseline Summary\n\n")
		builder.WriteString("| Baseline State | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, baseline := range report.BaselineSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(baseline.State),
				baseline.Cases,
				baseline.Selected,
				baseline.Passed,
				baseline.Validated,
				baseline.Blocked,
				baseline.Warned,
				baseline.Waived,
				baseline.Baselined,
				baseline.Skipped,
				baseline.Errors,
				baseline.MetadataErrors,
				baseline.ExpiredWaivers,
				baseline.ExpiringWaivers,
			)
		}
	}
	if len(report.ReasonSummary) > 0 {
		builder.WriteString("\n## Reason Summary\n\n")
		builder.WriteString("| Reason | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, reason := range report.ReasonSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(reason.Reason),
				reason.Cases,
				reason.Selected,
				reason.Passed,
				reason.Validated,
				reason.Blocked,
				reason.Warned,
				reason.Waived,
				reason.Baselined,
				reason.Skipped,
				reason.Errors,
				reason.MetadataErrors,
				reason.ExpiredWaivers,
				reason.ExpiringWaivers,
			)
		}
	}
	if len(report.OwnerSummary) > 0 {
		builder.WriteString("\n## Owner Summary\n\n")
		builder.WriteString("| Owner | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, owner := range report.OwnerSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(owner.Owner),
				owner.Cases,
				owner.Selected,
				owner.Passed,
				owner.Validated,
				owner.Blocked,
				owner.Warned,
				owner.Waived,
				owner.Baselined,
				owner.Skipped,
				owner.Errors,
				owner.MetadataErrors,
				owner.ExpiredWaivers,
				owner.ExpiringWaivers,
			)
		}
	}
	if len(report.TagSummary) > 0 {
		builder.WriteString("\n## Tag Summary\n\n")
		builder.WriteString("| Tag | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, tag := range report.TagSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(tag.Tag),
				tag.Cases,
				tag.Selected,
				tag.Passed,
				tag.Validated,
				tag.Blocked,
				tag.Warned,
				tag.Waived,
				tag.Baselined,
				tag.Skipped,
				tag.Errors,
				tag.MetadataErrors,
				tag.ExpiredWaivers,
				tag.ExpiringWaivers,
			)
		}
	}
	if len(report.SeveritySummary) > 0 {
		builder.WriteString("\n## Severity Summary\n\n")
		builder.WriteString("| Severity | Cases | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, severity := range report.SeveritySummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(severity.Severity),
				severity.Cases,
				severity.Selected,
				severity.Passed,
				severity.Validated,
				severity.Blocked,
				severity.Warned,
				severity.Waived,
				severity.Baselined,
				severity.Skipped,
				severity.Errors,
				severity.MetadataErrors,
				severity.ExpiredWaivers,
				severity.ExpiringWaivers,
			)
		}
	}
	if len(report.SuiteProfileSummary) > 0 {
		builder.WriteString("\n## Suite Profile Summary\n\n")
		builder.WriteString("| Suite Profile | Total | Selected | Passed | Validated | Blocked | Warned | Waived | Baselined | Skipped | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, summary := range report.SuiteProfileSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				routePolicyDiffSuiteMarkdownCell(summary.Name),
				summary.Total,
				summary.Selected,
				summary.Passed,
				summary.Validated,
				summary.Blocked,
				summary.Warned,
				summary.Waived,
				summary.Baselined,
				summary.Skipped,
				summary.Errors,
				summary.MetadataErrors,
				summary.ExpiredWaivers,
				summary.ExpiringWaivers,
			)
		}
	}
	builder.WriteString("\n| Case | Owner | Tags | Suite Profiles | Severity | Status | Reason | Waiver |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, caseReport := range report.Cases {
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
		reason := routePolicyDiffSuiteCaseIssueTitle(caseReport)
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			routePolicyDiffSuiteMarkdownCell(routePolicyDiffSuiteCaseReportName(caseReport)),
			routePolicyDiffSuiteMarkdownCell(caseReport.Owner),
			routePolicyDiffSuiteMarkdownCell(strings.Join(caseReport.Tags, ", ")),
			routePolicyDiffSuiteMarkdownCell(strings.Join(caseReport.SuiteProfiles, ", ")),
			routePolicyDiffSuiteMarkdownCell(caseReport.Severity),
			routePolicyDiffSuiteMarkdownCell(caseReport.Status),
			routePolicyDiffSuiteMarkdownCell(reason),
			routePolicyDiffSuiteMarkdownCell(waiver),
		)
	}
	return builder.String()
}

func routePolicyDiffSuiteMarkdownCell(value string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(value, "\n", "<br>"))
	if trimmed == "" {
		return "-"
	}
	return strings.ReplaceAll(trimmed, "|", "\\|")
}

func routePolicyDiffSuiteCaseReportName(caseReport routePolicyDiffSuiteCaseReport) string {
	name := strings.TrimSpace(caseReport.Name)
	if name == "" {
		return "unnamed-case"
	}
	return name
}

func routePolicyDiffSuiteCaseIssueTitle(caseReport routePolicyDiffSuiteCaseReport) string {
	switch {
	case caseReport.Error != "":
		return caseReport.Error
	case len(caseReport.MetadataErrors) > 0:
		return "metadata_errors=" + strings.Join(caseReport.MetadataErrors, ",")
	case caseReport.BaselineMatched:
		return "baselined=" + routePolicyDiffSuiteCaseBaselineStatus(caseReport)
	case caseReport.WaiverExpired:
		return "waiver expired"
	case caseReport.WaiverExpiring:
		return "waiver expiring"
	case caseReport.Status == "blocked" && len(caseReport.BlockedReasons) > 0:
		return "blocked=" + strings.Join(caseReport.BlockedReasons, ",")
	case caseReport.Reason != "":
		return caseReport.Reason
	case len(caseReport.BlockedReasons) > 0:
		return "blocked=" + strings.Join(caseReport.BlockedReasons, ",")
	case caseReport.Status != "":
		return "status=" + caseReport.Status
	default:
		return "route-policy-diff-suite case"
	}
}

func routePolicyDiffSuiteCaseCIMessage(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport) string {
	lines := []string{
		"suite=" + routePolicyDiffSuiteReportName(report),
		"case=" + routePolicyDiffSuiteCaseReportName(caseReport),
		"status=" + caseReport.Status,
	}
	if caseReport.Owner != "" {
		lines = append(lines, "owner="+caseReport.Owner)
	}
	if len(caseReport.Tags) > 0 {
		lines = append(lines, "tags="+strings.Join(caseReport.Tags, ","))
	}
	if len(caseReport.SuiteProfiles) > 0 {
		lines = append(lines, "suite_profiles="+strings.Join(caseReport.SuiteProfiles, ","))
	}
	if caseReport.Severity != "" {
		lines = append(lines, "severity="+caseReport.Severity)
	}
	if caseReport.OriginalStatus != "" {
		lines = append(lines, "original_status="+caseReport.OriginalStatus)
	}
	if caseReport.BaselineMatched {
		lines = append(lines, "baseline_matched=true")
	}
	if caseReport.BaselineFingerprint != "" {
		lines = append(lines, "baseline_fingerprint="+caseReport.BaselineFingerprint)
	}
	if caseReport.Path != "" {
		lines = append(lines, "path="+caseReport.Path)
	}
	if caseReport.Reason != "" {
		lines = append(lines, "reason="+caseReport.Reason)
	}
	if len(caseReport.BlockedReasons) > 0 {
		lines = append(lines, "blocked_reasons="+strings.Join(caseReport.BlockedReasons, ","))
	}
	if len(caseReport.MetadataErrors) > 0 {
		lines = append(lines, "metadata_errors="+strings.Join(caseReport.MetadataErrors, ","))
	}
	if caseReport.Error != "" {
		lines = append(lines, "error="+caseReport.Error)
	}
	if caseReport.Waiver != nil {
		lines = append(lines, "waiver_until="+caseReport.Waiver.Until)
		if caseReport.Waiver.ExpiresAt != "" {
			lines = append(lines, "waiver_expires_at="+caseReport.Waiver.ExpiresAt)
		}
	}
	if caseReport.WaiverExpired {
		lines = append(lines, "waiver_expired=true")
	}
	if caseReport.WaiverExpiring {
		lines = append(lines, "waiver_expiring=true")
	}
	return strings.Join(lines, "\n")
}

func routePolicyDiffSuiteSuiteGateIssueTitle(report routePolicyDiffSuiteReport, gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "min_selected":
		return fmt.Sprintf("selected %d case(s), below --min-selected %d", report.Selected, report.MinSelected)
	case "max_waivers":
		if report.MaxWaivers != nil {
			return fmt.Sprintf("%d active waiver(s), above --max-waivers %d", report.Waived, *report.MaxWaivers)
		}
		return fmt.Sprintf("%d active waiver(s), above waiver budget", report.Waived)
	case "unused_suite_profile":
		return fmt.Sprintf("%d unused suite profile(s)", len(report.UnusedSuiteProfiles))
	case "unused_baseline":
		return fmt.Sprintf("%d unused baseline case(s)", report.UnusedBaselineCount)
	case "duplicate_case_name":
		if len(report.DuplicateCaseNames) > 0 {
			return fmt.Sprintf("%d duplicate case name(s): %s", report.DuplicateCaseNameCount, strings.Join(report.DuplicateCaseNames, ", "))
		}
		return fmt.Sprintf("%d duplicate case name(s)", report.DuplicateCaseNameCount)
	case "suite_profile_coverage":
		if report.MinSuiteProfileCoverage != nil {
			return fmt.Sprintf("suite profile coverage %.2f%% is below --min-suite-profile-coverage %d", report.SuiteProfileCoveragePercent, *report.MinSuiteProfileCoverage)
		}
		return fmt.Sprintf("suite profile coverage %.2f%% is below required coverage", report.SuiteProfileCoveragePercent)
	default:
		return "suite gate failed: " + strings.TrimSpace(gateFailure)
	}
}

func routePolicyDiffSuiteSuiteGateCIMessage(report routePolicyDiffSuiteReport, gateFailure string) string {
	lines := []string{
		"suite=" + routePolicyDiffSuiteReportName(report),
		"gate_failure=" + strings.TrimSpace(gateFailure),
		"message=" + routePolicyDiffSuiteSuiteGateIssueTitle(report, gateFailure),
		fmt.Sprintf("total=%d", report.Total),
		fmt.Sprintf("selected=%d", report.Selected),
		fmt.Sprintf("skipped=%d", report.Skipped),
		fmt.Sprintf("blocked=%d", report.Blocked),
		fmt.Sprintf("warned=%d", report.Warned),
		fmt.Sprintf("waived=%d", report.Waived),
		fmt.Sprintf("errors=%d", report.Errors),
	}
	if report.MinSelected > 0 {
		lines = append(lines, fmt.Sprintf("min_selected=%d", report.MinSelected))
	}
	if report.MaxWaivers != nil {
		lines = append(lines, fmt.Sprintf("max_waivers=%d", *report.MaxWaivers))
	}
	if len(report.UnusedSuiteProfiles) > 0 {
		lines = append(lines, "unused_suite_profiles="+strings.Join(report.UnusedSuiteProfiles, ","))
	}
	if report.UnusedBaselineCount > 0 {
		lines = append(lines, fmt.Sprintf("unused_baseline_count=%d", report.UnusedBaselineCount))
		lines = append(lines, "unused_baseline_cases="+routePolicyDiffSuiteBaselineCasesText(report.UnusedBaselineCases))
	}
	if len(report.DuplicateCaseNames) > 0 {
		lines = append(lines, fmt.Sprintf("duplicate_case_name_count=%d", report.DuplicateCaseNameCount))
		lines = append(lines, "duplicate_case_names="+strings.Join(report.DuplicateCaseNames, ","))
	}
	if report.MinSuiteProfileCoverage != nil {
		lines = append(lines, fmt.Sprintf("min_suite_profile_coverage=%d", *report.MinSuiteProfileCoverage))
		lines = append(lines, fmt.Sprintf("suite_profile_coverage_percent=%.2f", report.SuiteProfileCoveragePercent))
	}
	return strings.Join(lines, "\n")
}

func routePolicyDiffSuiteReportName(report routePolicyDiffSuiteReport) string {
	name := strings.TrimSpace(report.Name)
	if name == "" {
		return "route-policy-diff-suite"
	}
	return name
}

func routePolicyDiffSuiteCaseGateFailed(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport) bool {
	if caseReport.Status == "blocked" {
		return true
	}
	if routePolicyDiffSuiteSkippedCaseGateFailed(report, caseReport) {
		return true
	}
	if caseReport.Status == "warned" && (routePolicyDiffSuiteWarningGateFailed(report) || routePolicyDiffSuiteWarningBudgetGateFailed(report)) {
		return true
	}
	if caseReport.WaiverExpired && routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
		return true
	}
	if caseReport.WaiverExpiring && routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
		return true
	}
	return false
}

func routePolicyDiffSuiteSkippedCaseGateFailed(report routePolicyDiffSuiteReport, caseReport routePolicyDiffSuiteCaseReport) bool {
	if caseReport.Status != "skipped" {
		return false
	}
	return routePolicyDiffSuiteSkippedGateFailed(report) || routePolicyDiffSuiteSkippedBudgetGateFailed(report)
}

func loadRoutePolicyDiffSuiteManifest(path string) (routePolicyDiffSuiteManifest, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return routePolicyDiffSuiteManifest{}, fmt.Errorf("failed to read route-policy-diff suite: %w", err)
	}
	var manifest routePolicyDiffSuiteManifest
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return routePolicyDiffSuiteManifest{}, fmt.Errorf("failed to parse route-policy-diff suite: %w", err)
	}
	if len(manifest.Cases) == 0 {
		return routePolicyDiffSuiteManifest{}, fmt.Errorf("route-policy-diff suite must define at least one case")
	}
	return manifest, nil
}

const routePolicyDiffSuiteMinimalTemplate = `name: route-policy-diff

defaults:
  fail_on_change: true

cases:
  - name: public-v1-to-v2
    from_path: /api/v1/orders
    to_path: /api/v2/orders
`

const routePolicyDiffSuiteGovernedTemplate = `name: prod-route-policy-diff

defaults:
  suite_profiles: [prod-agent]
  severity: block
  fail_on_change: true

profiles:
  base-governance:
    owner: platform
    tags: [prod, governance]
    gate_profiles: [prod-agent]
    from_method: GET
    to_method: GET

  prod-agent:
    suite_profiles: [base-governance]
    tags: [agent]
    severity: block
    fail_on_guardrail_change: true
    fail_on_identity_projection_change: true
    fail_on_graphql_operation_change: true

  adoption-warning:
    suite_profiles: [base-governance]
    tags: [adoption]
    severity: warn

cases:
  - name: graphql-agent-policy
    from_path: /graphql
    from_graphql_operation: ToolMutation
    to_path: /graphql-v2
    to_graphql_operation: ToolMutation
    tags: [release-2026-05]

  - name: public-bff-adoption
    suite_profiles: [adoption-warning]
    from_path: /bff/public
    to_path: /bff/public-next
    waiver:
      until: "2026-06-30"
      reason: "Temporary adoption window while downstream teams review expected route-policy drift."
      blocked_reasons:
        - guardrail
`

const routePolicyDiffSuiteMigrationTemplate = `name: migration-route-policy-diff

defaults:
  suite_profiles: [migration-adoption]
  severity: warn
  fail_on_change: false

profiles:
  base-migration:
    owner: platform
    tags: [migration, adoption]
    gate_profiles: [migration-review]
    from_method: GET
    to_method: GET

  migration-adoption:
    suite_profiles: [base-migration]
    tags: [review]
    severity: warn

  migration-cutover:
    suite_profiles: [base-migration]
    tags: [cutover]
    severity: block
    fail_on_change: true
    fail_on_guardrail_change: true
    fail_on_identity_projection_change: true

cases:
  - name: current-to-target-review
    from_path: /api/current
    to_path: /api/target
    waiver:
      until: "2026-06-30"
      reason: "Temporary migration review window while teams confirm expected route-policy drift."
      blocked_reasons:
        - guardrail

  - name: target-cutover-gate
    suite_profiles: [migration-cutover]
    from_path: /api/target
    to_path: /api/target-cutover
`

func routePolicyDiffSuiteTemplateForStyle(style string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(style)) {
	case "", "governed", "governance", "default":
		return []byte(routePolicyDiffSuiteGovernedTemplate), nil
	case "minimal", "basic":
		return []byte(routePolicyDiffSuiteMinimalTemplate), nil
	case "migration", "adoption":
		return []byte(routePolicyDiffSuiteMigrationTemplate), nil
	default:
		return nil, fmt.Errorf("unsupported --template-style %q; choose minimal, governed, or migration", style)
	}
}

func writeRoutePolicyDiffSuiteTemplate(path string, style string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("--write-suite-template requires a path or -")
	}
	data, err := routePolicyDiffSuiteTemplateForStyle(style)
	if err != nil {
		return err
	}
	if trimmed == "-" {
		printResponse(data)
		return nil
	}
	if err := os.WriteFile(trimmed, data, 0o644); err != nil {
		return fmt.Errorf("failed to write route-policy-diff-suite template: %w", err)
	}
	return nil
}

func routePolicyDiffSuiteEffectiveManifestWritableError(report routePolicyDiffSuiteReport) error {
	if routePolicyDiffSuiteSuiteProfileErrorGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d suite profile catalog error(s)\n", report.SuiteProfileErrorCount)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if report.Errors > 0 {
		return fmt.Errorf("--write-effective-suite cannot write a suite with %d error(s)", report.Errors)
	}
	if err := routePolicyDiffSuiteMinSelectedError(report); err != nil {
		return err
	}
	if report.Selected == 0 {
		return fmt.Errorf("--write-effective-suite selected no cases")
	}
	if routePolicyDiffSuiteUnusedSuiteProfileGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d unused suite profile(s)\n", len(report.UnusedSuiteProfiles))
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteDuplicateCaseNameGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d duplicate case name(s): %s\n", report.DuplicateCaseNameCount, strings.Join(report.DuplicateCaseNames, ", "))
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteProfileCoverageGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite suite profile coverage %.2f%% is below --min-suite-profile-coverage %d\n", report.SuiteProfileCoveragePercent, *report.MinSuiteProfileCoverage)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d expired waiver(s)\n", report.ExpiredWaivers)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d waiver(s) expiring within %s\n", report.ExpiringWaivers, report.FailOnWaiverExpiringWithin)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteWaiverBudgetGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d active waiver(s), above --max-waivers %d\n", report.Waived, *report.MaxWaivers)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteSkippedGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d skipped case(s)\n", report.Skipped)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	if routePolicyDiffSuiteSkippedBudgetGateFailed(report) {
		fmt.Fprintf(os.Stderr, "route-policy-diff-suite found %d skipped case(s), above --max-skipped %d\n", report.Skipped, *report.MaxSkipped)
		return cliExitError{Code: routePolicyGateExitCode}
	}
	return nil
}

func routePolicyDiffSuiteEffectiveManifestFromReport(report routePolicyDiffSuiteReport) routePolicyDiffSuiteManifest {
	manifest := routePolicyDiffSuiteManifest{
		Name:  strings.TrimSpace(report.Name),
		Cases: make([]routePolicyDiffSuiteCase, 0, report.Selected),
	}
	for _, caseReport := range report.Cases {
		if caseReport.Status == "skipped" {
			continue
		}
		manifest.Cases = append(manifest.Cases, routePolicyDiffSuiteEffectiveCaseFromReport(caseReport))
	}
	return manifest
}

func routePolicyDiffSuiteEffectiveCaseFromReport(caseReport routePolicyDiffSuiteCaseReport) routePolicyDiffSuiteCase {
	suiteCase := routePolicyDiffSuiteCase{
		Name:                                routePolicyDiffSuiteCaseReportName(caseReport),
		Owner:                               strings.TrimSpace(caseReport.Owner),
		Tags:                                normalizedRoutePolicyDiffSuiteTags(caseReport.Tags),
		Severity:                            strings.TrimSpace(caseReport.Severity),
		FromPath:                            strings.TrimSpace(caseReport.FromPath),
		FromMethod:                          routePolicyDiffSuiteEffectiveMethod(caseReport.FromMethod),
		FromHeaders:                         normalizedRoutePolicyDiffSuiteTags(caseReport.FromHeaders),
		FromBucketKey:                       strings.TrimSpace(caseReport.FromBucketKey),
		FromGraphQLOperation:                strings.TrimSpace(caseReport.FromGraphQLOperation),
		ToPath:                              strings.TrimSpace(caseReport.ToPath),
		ToMethod:                            routePolicyDiffSuiteEffectiveMethod(caseReport.ToMethod),
		ToHeaders:                           normalizedRoutePolicyDiffSuiteTags(caseReport.ToHeaders),
		ToBucketKey:                         strings.TrimSpace(caseReport.ToBucketKey),
		ToGraphQLOperation:                  strings.TrimSpace(caseReport.ToGraphQLOperation),
		GateProfiles:                        normalizedRoutePolicyDiffSuiteTags(caseReport.GateProfiles),
		FailOnChange:                        caseReport.FailOnChange,
		FailOnGuardrailChange:               caseReport.FailOnGuardrailChange,
		FailOnIdentityProjectionChange:      caseReport.FailOnIdentityProjectionChange,
		FailOnGraphQLOperationChange:        caseReport.FailOnGraphQLOperationChange,
		FailOnUnmatchedGraphQLOperation:     caseReport.FailOnUnmatchedGraphQLOperation,
		FailOnGraphQLOperationCatalogChange: caseReport.FailOnGraphQLOperationCatalogChange,
		FailOnPresetCatalogChange:           caseReport.FailOnPresetCatalogChange,
	}
	if caseReport.Waiver != nil {
		suiteCase.Waiver = routePolicyDiffSuiteWaiver{
			Until:          strings.TrimSpace(caseReport.Waiver.Until),
			Reason:         strings.TrimSpace(caseReport.Waiver.Reason),
			BlockedReasons: normalizedRoutePolicyDiffSuiteBlockedReasons(caseReport.Waiver.BlockedReasons),
		}
	}
	return suiteCase
}

func writeRoutePolicyDiffSuiteEffectiveManifest(path string, manifest routePolicyDiffSuiteManifest) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("--write-effective-suite requires a path or -")
	}
	data, err := yaml.Marshal(manifest)
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if trimmed == "-" {
		printResponse(data)
		return nil
	}
	if err := os.WriteFile(trimmed, data, 0o644); err != nil {
		return fmt.Errorf("failed to write effective route-policy-diff suite: %w", err)
	}
	return nil
}

func doRoutePolicyDiffSuiteRequest(path string) ([]byte, int, error) {
	resp, err := apiClient.DoRaw(http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func runRoutePolicyDiffSuite(manifest routePolicyDiffSuiteManifest, request routePolicyDiffSuiteRequester) routePolicyDiffSuiteReport {
	return runRoutePolicyDiffSuiteWithOptions(manifest, request, routePolicyDiffSuiteOptions{})
}

func runRoutePolicyDiffSuiteWithOptions(manifest routePolicyDiffSuiteManifest, request routePolicyDiffSuiteRequester, options routePolicyDiffSuiteOptions) routePolicyDiffSuiteReport {
	return runRoutePolicyDiffSuiteAtWithOptions(manifest, request, time.Now(), options)
}

func runRoutePolicyDiffSuiteAt(manifest routePolicyDiffSuiteManifest, request routePolicyDiffSuiteRequester, now time.Time) routePolicyDiffSuiteReport {
	return runRoutePolicyDiffSuiteAtWithOptions(manifest, request, now, routePolicyDiffSuiteOptions{})
}

func runRoutePolicyDiffSuiteAtWithOptions(manifest routePolicyDiffSuiteManifest, request routePolicyDiffSuiteRequester, now time.Time, options routePolicyDiffSuiteOptions) routePolicyDiffSuiteReport {
	report := routePolicyDiffSuiteReport{
		Name:                     strings.TrimSpace(manifest.Name),
		Total:                    len(manifest.Cases),
		StrictCI:                 options.StrictCI,
		AdoptionCI:               options.AdoptionCI,
		MinSelected:              options.MinSelected,
		FailOnExpiredWaiver:      options.FailOnExpiredWaiver,
		FailOnWarning:            options.FailOnWarning,
		FailOnSkipped:            options.FailOnSkipped,
		FailOnUnusedSuiteProfile: options.FailOnUnusedSuiteProfile,
		FailOnUnusedBaseline:     options.FailOnUnusedBaseline,
		FailOnSuiteProfileError:  options.FailOnSuiteProfileError,
		FailOnDuplicateCaseName:  options.FailOnDuplicateCaseName,
		RequireOwner:             options.RequireOwner,
		RequireTag:               options.RequireTag,
		RequireSuiteProfile:      options.RequireSuiteProfile,
		RequireSuiteProfileOwner: options.RequireSuiteProfileOwner,
		RequireSuiteProfileTag:   options.RequireSuiteProfileTag,
		ValidationOnly:           options.ValidateOnly,
		DefinedSuiteProfiles:     routePolicyDiffSuiteDefinedProfileNames(manifest.Profiles),
		SuiteProfileCatalog:      routePolicyDiffSuiteProfileCatalogEntries(manifest.Profiles, options),
		Cases:                    make([]routePolicyDiffSuiteCaseReport, 0, len(manifest.Cases)),
	}
	if options.MaxWarnings != nil {
		maxWarnings := *options.MaxWarnings
		report.MaxWarnings = &maxWarnings
	}
	if options.MaxWaivers != nil {
		maxWaivers := *options.MaxWaivers
		report.MaxWaivers = &maxWaivers
	}
	if options.MaxSkipped != nil {
		maxSkipped := *options.MaxSkipped
		report.MaxSkipped = &maxSkipped
	}
	if options.MinSuiteProfileCoverage != nil {
		minSuiteProfileCoverage := *options.MinSuiteProfileCoverage
		report.MinSuiteProfileCoverage = &minSuiteProfileCoverage
	}
	if options.FailOnWaiverExpiringWithin > 0 {
		report.FailOnWaiverExpiringWithin = strings.TrimSpace(options.FailOnWaiverExpiringWithinLabel)
		if report.FailOnWaiverExpiringWithin == "" {
			report.FailOnWaiverExpiringWithin = options.FailOnWaiverExpiringWithin.String()
		}
	}
	if options.Baseline != nil {
		report.BaselineApplied = true
		report.BaselineCases = len(options.Baseline.Cases)
	}
	if options.ValidateOnly || options.FailOnSuiteProfileError || options.RequireSuiteProfileOwner || options.RequireSuiteProfileTag {
		report.SuiteProfileErrors = routePolicyDiffSuiteProfileCatalogErrors(manifest.Profiles, options)
		report.SuiteProfileErrorCount = len(report.SuiteProfileErrors)
		report.Errors += report.SuiteProfileErrorCount
	}
	for index, suiteCase := range manifest.Cases {
		resolvedCase, profileErrors := resolveRoutePolicyDiffSuiteCase(manifest, suiteCase)
		if included, reason := routePolicyDiffSuiteCaseIncluded(resolvedCase, options); !included {
			report.Skipped++
			report.Cases = append(report.Cases, routePolicyDiffSuiteSkippedCaseReport(index, resolvedCase, reason))
			continue
		}
		report.Selected++
		if len(profileErrors) > 0 {
			caseReport := routePolicyDiffSuiteProfileErrorCaseReport(index, resolvedCase, profileErrors)
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if metadataErrors := routePolicyDiffSuiteCaseMetadataErrors(resolvedCase, options); len(metadataErrors) > 0 {
			caseReport := routePolicyDiffSuiteMetadataErrorCaseReport(index, resolvedCase, metadataErrors)
			report.Errors++
			report.MetadataErrors += len(metadataErrors)
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if options.ValidateOnly {
			caseReport := validateRoutePolicyDiffSuiteCase(index, resolvedCase, now, options.FailOnWaiverExpiringWithin)
			switch caseReport.Status {
			case "validated":
				report.Validated++
			default:
				report.Errors++
			}
			if caseReport.WaiverExpired {
				report.ExpiredWaivers++
			}
			if caseReport.WaiverExpiring {
				report.ExpiringWaivers++
			}
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		caseReport := runRoutePolicyDiffSuiteCase(index, resolvedCase, request, now)
		caseReport = applyRoutePolicyDiffSuiteWaiverExpiringWindow(caseReport, now, options.FailOnWaiverExpiringWithin)
		baselineMatched := false
		baselineMiss := false
		caseReport, baselineMatched, baselineMiss = applyRoutePolicyDiffSuiteBaseline(caseReport, options.Baseline)
		if baselineMatched {
			report.Baselined++
		}
		if baselineMiss {
			report.BaselineMisses++
		}
		switch caseReport.Status {
		case "passed":
			report.Passed++
		case "validated":
			report.Validated++
		case "blocked":
			report.Blocked++
		case "warned":
			report.Warned++
		case "waived":
			report.Waived++
		case "baselined":
		case "skipped":
			report.Skipped++
		default:
			report.Errors++
		}
		if caseReport.WaiverExpired {
			report.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			report.ExpiringWaivers++
		}
		report.MetadataErrors += len(caseReport.MetadataErrors)
		report.Cases = append(report.Cases, caseReport)
	}
	report.SuiteProfileSummary = buildRoutePolicyDiffSuiteProfileSummary(report.Cases)
	report.StatusSummary = buildRoutePolicyDiffSuiteStatusSummary(report.Cases)
	report.UnusedBaselineCases = routePolicyDiffSuiteUnusedBaselineCases(options.Baseline, report.Cases)
	report.UnusedBaselineCount = len(report.UnusedBaselineCases)
	report.WaiverSummary = buildRoutePolicyDiffSuiteWaiverSummary(report.Cases)
	report.BaselineSummary = buildRoutePolicyDiffSuiteBaselineSummary(report.Cases, report.BaselineApplied)
	report.ReasonSummary = buildRoutePolicyDiffSuiteReasonSummary(report.Cases)
	report.OwnerSummary = buildRoutePolicyDiffSuiteOwnerSummary(report.Cases)
	report.TagSummary = buildRoutePolicyDiffSuiteTagSummary(report.Cases)
	report.SeveritySummary = buildRoutePolicyDiffSuiteSeveritySummary(report.Cases)
	report.UnusedSuiteProfiles = routePolicyDiffSuiteUnusedProfileNames(report.DefinedSuiteProfiles, report.SuiteProfileSummary)
	report.SuiteProfileCatalog = routePolicyDiffSuiteProfileCatalogWithCaseUsage(report.SuiteProfileCatalog, report.Cases)
	report.DuplicateCaseNameDetails = routePolicyDiffSuiteDuplicateCaseNameDetails(report.Cases)
	report.DuplicateCaseCount = routePolicyDiffSuiteDuplicateCaseCount(report.DuplicateCaseNameDetails)
	report.DuplicateCaseNames = routePolicyDiffSuiteDuplicateCaseNamesFromDetails(report.DuplicateCaseNameDetails)
	report.DuplicateCaseNameCount = len(report.DuplicateCaseNames)
	report.UnprofiledCases = routePolicyDiffSuiteUnprofiledCaseNames(report.Cases)
	report.UnprofiledSelectedCaseNames = routePolicyDiffSuiteUnprofiledSelectedCaseNames(report.Cases)
	report.ProfiledSelectedCases, report.UnprofiledSelectedCases, report.SuiteProfileCoveragePercent = routePolicyDiffSuiteProfileCoverage(report.Cases)
	report.GateFailures = routePolicyDiffSuiteGateFailures(report)
	return report
}

func routePolicyDiffSuiteDefinedProfileNames(profiles map[string]routePolicyDiffSuiteCase) []string {
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			names = append(names, trimmed)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	return names
}

func routePolicyDiffSuiteProfileCatalogEntries(profiles map[string]routePolicyDiffSuiteCase, options routePolicyDiffSuiteOptions) []routePolicyDiffSuiteProfileCatalog {
	entries := make([]routePolicyDiffSuiteProfileCatalog, 0, len(profiles))
	for _, name := range routePolicyDiffSuiteDefinedProfileNames(profiles) {
		profile, _ := routePolicyDiffSuiteProfileByName(profiles, name)
		resolvedProfile, resolvedProfiles, profileErrors := mergeRoutePolicyDiffSuiteProfile(routePolicyDiffSuiteCase{}, profiles, name, nil, nil, nil)
		profileErrors = append(profileErrors, routePolicyDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
		entry := routePolicyDiffSuiteProfileCatalog{
			Name:                  name,
			Owner:                 strings.TrimSpace(resolvedProfile.Owner),
			Tags:                  normalizedRoutePolicyDiffSuiteTags(resolvedProfile.normalizedTags()),
			Severity:              strings.TrimSpace(resolvedProfile.Severity),
			SuiteProfiles:         normalizedRoutePolicyDiffSuiteTags(profile.normalizedSuiteProfiles()),
			ResolvedSuiteProfiles: normalizedRoutePolicyDiffSuiteTags(resolvedProfiles),
			Errors:                uniqueSortedRoutePolicyDiffSuiteErrors(profileErrors),
		}
		entries = append(entries, entry)
	}
	return entries
}

func routePolicyDiffSuiteProfileCatalogWithCaseUsage(catalog []routePolicyDiffSuiteProfileCatalog, cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteProfileCatalog {
	if len(catalog) == 0 || len(cases) == 0 {
		return catalog
	}
	result := append([]routePolicyDiffSuiteProfileCatalog(nil), catalog...)
	indexByName := map[string]int{}
	for index, entry := range result {
		indexByName[strings.ToLower(strings.TrimSpace(entry.Name))] = index
	}
	for _, caseReport := range cases {
		caseName := routePolicyDiffSuiteCaseReportName(caseReport)
		seenInCase := map[string]struct{}{}
		for _, profileName := range caseReport.SuiteProfiles {
			key := strings.ToLower(strings.TrimSpace(profileName))
			if key == "" {
				continue
			}
			if _, seen := seenInCase[key]; seen {
				continue
			}
			seenInCase[key] = struct{}{}
			index, ok := indexByName[key]
			if !ok {
				continue
			}
			result[index].CaseNames = appendRoutePolicyDiffSuiteProfileNames(result[index].CaseNames, caseName)
			if caseReport.Status != "skipped" {
				result[index].SelectedCaseNames = appendRoutePolicyDiffSuiteProfileNames(result[index].SelectedCaseNames, caseName)
			}
		}
	}
	for index := range result {
		result[index].CaseCount = len(result[index].CaseNames)
		result[index].SelectedCaseCount = len(result[index].SelectedCaseNames)
	}
	return result
}

func routePolicyDiffSuiteProfileCatalogErrors(profiles map[string]routePolicyDiffSuiteCase, options routePolicyDiffSuiteOptions) []string {
	errors := []string{}
	for name := range profiles {
		if strings.TrimSpace(name) == "" {
			errors = append(errors, "empty_suite_profile_name")
		}
	}
	errors = append(errors, routePolicyDiffSuiteDuplicateProfileNameErrors(profiles)...)
	for _, name := range routePolicyDiffSuiteDefinedProfileNames(profiles) {
		resolvedProfile, _, profileErrors := mergeRoutePolicyDiffSuiteProfile(routePolicyDiffSuiteCase{}, profiles, name, nil, nil, nil)
		profileErrors = append(profileErrors, routePolicyDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
		for _, profileError := range profileErrors {
			errors = append(errors, "suite_profile:"+name+":"+profileError)
		}
	}
	return uniqueSortedRoutePolicyDiffSuiteErrors(errors)
}

func routePolicyDiffSuiteProfileMetadataErrors(profile routePolicyDiffSuiteCase, options routePolicyDiffSuiteOptions) []string {
	metadataErrors := []string{}
	if options.RequireSuiteProfileOwner && strings.TrimSpace(profile.Owner) == "" {
		metadataErrors = append(metadataErrors, "owner_required")
	}
	if options.RequireSuiteProfileTag && len(normalizedRoutePolicyDiffSuiteTags(profile.normalizedTags())) == 0 {
		metadataErrors = append(metadataErrors, "tag_required")
	}
	return metadataErrors
}

func routePolicyDiffSuiteDuplicateProfileNameErrors(profiles map[string]routePolicyDiffSuiteCase) []string {
	byName := map[string][]string{}
	for name := range profiles {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		byName[key] = append(byName[key], trimmed)
	}
	errors := []string{}
	for _, names := range byName {
		if len(names) < 2 {
			continue
		}
		sort.Slice(names, func(i, j int) bool {
			return strings.ToLower(names[i]) < strings.ToLower(names[j])
		})
		errors = append(errors, "duplicate_suite_profile_name:"+strings.Join(names, ","))
	}
	return errors
}

func uniqueSortedRoutePolicyDiffSuiteErrors(errors []string) []string {
	seen := map[string]struct{}{}
	unique := []string{}
	for _, item := range errors {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, trimmed)
	}
	sort.Slice(unique, func(i, j int) bool {
		return strings.ToLower(unique[i]) < strings.ToLower(unique[j])
	})
	return unique
}

func routePolicyDiffSuiteUnusedProfileNames(defined []string, summaries []routePolicyDiffSuiteProfileSummary) []string {
	used := map[string]struct{}{}
	for _, summary := range summaries {
		trimmed := strings.TrimSpace(summary.Name)
		if trimmed != "" {
			used[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	unused := []string{}
	for _, name := range normalizedRoutePolicyDiffSuiteTags(defined) {
		if _, ok := used[strings.ToLower(name)]; !ok {
			unused = append(unused, name)
		}
	}
	sort.Slice(unused, func(i, j int) bool {
		return strings.ToLower(unused[i]) < strings.ToLower(unused[j])
	})
	return unused
}

func routePolicyDiffSuiteDuplicateCaseNameDetails(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteDuplicateName {
	counts := map[string]int{}
	displayNames := map[string]string{}
	for _, caseReport := range cases {
		name := routePolicyDiffSuiteCaseReportName(caseReport)
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		counts[key]++
		if _, ok := displayNames[key]; !ok {
			displayNames[key] = strings.TrimSpace(name)
		}
	}
	duplicates := []routePolicyDiffSuiteDuplicateName{}
	for key, count := range counts {
		if count > 1 {
			duplicates = append(duplicates, routePolicyDiffSuiteDuplicateName{
				Name:  displayNames[key],
				Cases: count,
			})
		}
	}
	sort.Slice(duplicates, func(i, j int) bool {
		left := strings.ToLower(duplicates[i].Name)
		right := strings.ToLower(duplicates[j].Name)
		if left == right {
			return duplicates[i].Name < duplicates[j].Name
		}
		return left < right
	})
	return duplicates
}

func routePolicyDiffSuiteDuplicateCaseNames(cases []routePolicyDiffSuiteCaseReport) []string {
	return routePolicyDiffSuiteDuplicateCaseNamesFromDetails(routePolicyDiffSuiteDuplicateCaseNameDetails(cases))
}

func routePolicyDiffSuiteDuplicateCaseNamesFromDetails(details []routePolicyDiffSuiteDuplicateName) []string {
	names := make([]string, 0, len(details))
	for _, detail := range details {
		names = append(names, detail.Name)
	}
	return names
}

func routePolicyDiffSuiteDuplicateCaseCount(details []routePolicyDiffSuiteDuplicateName) int {
	count := 0
	for _, detail := range details {
		count += detail.Cases
	}
	return count
}

func routePolicyDiffSuiteDuplicateNameDetailsText(details []routePolicyDiffSuiteDuplicateName) string {
	parts := make([]string, 0, len(details))
	for _, detail := range details {
		parts = append(parts, fmt.Sprintf("%s=%d", detail.Name, detail.Cases))
	}
	return strings.Join(parts, ", ")
}

func routePolicyDiffSuiteUnprofiledCaseNames(cases []routePolicyDiffSuiteCaseReport) []string {
	names := []string{}
	for _, caseReport := range cases {
		if len(normalizedRoutePolicyDiffSuiteTags(caseReport.SuiteProfiles)) == 0 {
			names = append(names, routePolicyDiffSuiteCaseReportName(caseReport))
		}
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	return names
}

func routePolicyDiffSuiteUnprofiledSelectedCaseNames(cases []routePolicyDiffSuiteCaseReport) []string {
	names := []string{}
	for _, caseReport := range cases {
		if caseReport.Status == "skipped" {
			continue
		}
		if len(normalizedRoutePolicyDiffSuiteTags(caseReport.SuiteProfiles)) == 0 {
			names = append(names, routePolicyDiffSuiteCaseReportName(caseReport))
		}
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	return names
}

func routePolicyDiffSuiteProfileCoverage(cases []routePolicyDiffSuiteCaseReport) (int, int, float64) {
	profiled := 0
	unprofiled := 0
	for _, caseReport := range cases {
		if caseReport.Status == "skipped" {
			continue
		}
		if len(normalizedRoutePolicyDiffSuiteTags(caseReport.SuiteProfiles)) > 0 {
			profiled++
		} else {
			unprofiled++
		}
	}
	selected := profiled + unprofiled
	if selected == 0 {
		return profiled, unprofiled, 0
	}
	return profiled, unprofiled, (float64(profiled) / float64(selected)) * 100
}

func buildRoutePolicyDiffSuiteOwnerSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteOwnerSummary {
	if len(cases) == 0 {
		return nil
	}
	const unowned = "(unowned)"
	byOwner := map[string]*routePolicyDiffSuiteOwnerSummary{}
	for _, caseReport := range cases {
		owner := strings.TrimSpace(caseReport.Owner)
		if owner == "" {
			owner = unowned
		}
		summary := byOwner[owner]
		if summary == nil {
			summary = &routePolicyDiffSuiteOwnerSummary{Owner: owner}
			byOwner[owner] = summary
		}
		summary.Cases++
		if caseReport.Status == "skipped" {
			summary.Skipped++
		} else {
			summary.Selected++
		}
		switch caseReport.Status {
		case "passed":
			summary.Passed++
		case "validated":
			summary.Validated++
		case "blocked":
			summary.Blocked++
		case "warned":
			summary.Warned++
		case "waived":
			summary.Waived++
		case "baselined":
			summary.Baselined++
		case "error":
			summary.Errors++
		}
		summary.MetadataErrors += len(caseReport.MetadataErrors)
		if caseReport.WaiverExpired {
			summary.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			summary.ExpiringWaivers++
		}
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
	summaries := make([]routePolicyDiffSuiteOwnerSummary, 0, len(owners))
	for _, owner := range owners {
		summaries = append(summaries, *byOwner[owner])
	}
	return summaries
}

func buildRoutePolicyDiffSuiteTagSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteTagSummary {
	if len(cases) == 0 {
		return nil
	}
	const untagged = "(untagged)"
	byTag := map[string]*routePolicyDiffSuiteTagSummary{}
	for _, caseReport := range cases {
		tags := normalizedRoutePolicyDiffSuiteTags(caseReport.Tags)
		if len(tags) == 0 {
			tags = []string{untagged}
		}
		for _, tagName := range tags {
			tag := strings.TrimSpace(tagName)
			if tag == "" {
				continue
			}
			key := strings.ToLower(tag)
			summary := byTag[key]
			if summary == nil {
				summary = &routePolicyDiffSuiteTagSummary{Tag: tag}
				byTag[key] = summary
			}
			summary.Cases++
			if caseReport.Status == "skipped" {
				summary.Skipped++
			} else {
				summary.Selected++
			}
			switch caseReport.Status {
			case "passed":
				summary.Passed++
			case "validated":
				summary.Validated++
			case "blocked":
				summary.Blocked++
			case "warned":
				summary.Warned++
			case "waived":
				summary.Waived++
			case "baselined":
				summary.Baselined++
			case "error":
				summary.Errors++
			}
			summary.MetadataErrors += len(caseReport.MetadataErrors)
			if caseReport.WaiverExpired {
				summary.ExpiredWaivers++
			}
			if caseReport.WaiverExpiring {
				summary.ExpiringWaivers++
			}
		}
	}
	tags := make([]string, 0, len(byTag))
	for tag := range byTag {
		tags = append(tags, tag)
	}
	sort.Slice(tags, func(i, j int) bool {
		if tags[i] == untagged {
			return false
		}
		if tags[j] == untagged {
			return true
		}
		left := strings.ToLower(tags[i])
		right := strings.ToLower(tags[j])
		if left == right {
			return tags[i] < tags[j]
		}
		return left < right
	})
	summaries := make([]routePolicyDiffSuiteTagSummary, 0, len(tags))
	for _, tag := range tags {
		summaries = append(summaries, *byTag[tag])
	}
	return summaries
}

func buildRoutePolicyDiffSuiteStatusSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteStatusSummary {
	if len(cases) == 0 {
		return nil
	}
	const unknown = "(unknown)"
	byStatus := map[string]*routePolicyDiffSuiteStatusSummary{}
	for _, caseReport := range cases {
		status := strings.TrimSpace(caseReport.Status)
		if status == "" {
			status = unknown
		}
		key := strings.ToLower(status)
		summary := byStatus[key]
		if summary == nil {
			summary = &routePolicyDiffSuiteStatusSummary{Status: status}
			byStatus[key] = summary
		}
		summary.Cases++
		summary.MetadataErrors += len(caseReport.MetadataErrors)
		if caseReport.WaiverExpired {
			summary.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			summary.ExpiringWaivers++
		}
	}
	statuses := make([]string, 0, len(byStatus))
	for status := range byStatus {
		statuses = append(statuses, status)
	}
	sort.Slice(statuses, func(i, j int) bool {
		leftRank := routePolicyDiffSuiteStatusSummaryRank(statuses[i])
		rightRank := routePolicyDiffSuiteStatusSummaryRank(statuses[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return statuses[i] < statuses[j]
	})
	summaries := make([]routePolicyDiffSuiteStatusSummary, 0, len(statuses))
	for _, status := range statuses {
		summaries = append(summaries, *byStatus[status])
	}
	return summaries
}

func routePolicyDiffSuiteStatusSummaryRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "error":
		return 0
	case "blocked":
		return 1
	case "warned":
		return 2
	case "waived":
		return 3
	case "baselined":
		return 4
	case "passed":
		return 5
	case "validated":
		return 6
	case "skipped":
		return 7
	case "(unknown)":
		return 9
	default:
		return 8
	}
}

func buildRoutePolicyDiffSuiteWaiverSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteWaiverSummary {
	if len(cases) == 0 {
		return nil
	}
	byState := map[string]*routePolicyDiffSuiteWaiverSummary{}
	for _, caseReport := range cases {
		state := routePolicyDiffSuiteWaiverSummaryState(caseReport)
		summary := byState[state]
		if summary == nil {
			summary = &routePolicyDiffSuiteWaiverSummary{State: state}
			byState[state] = summary
		}
		summary.Cases++
		if caseReport.Status == "skipped" {
			summary.Skipped++
		} else {
			summary.Selected++
		}
		switch caseReport.Status {
		case "passed":
			summary.Passed++
		case "validated":
			summary.Validated++
		case "blocked":
			summary.Blocked++
		case "warned":
			summary.Warned++
		case "waived":
			summary.Waived++
		case "baselined":
			summary.Baselined++
		case "error":
			summary.Errors++
		}
		summary.MetadataErrors += len(caseReport.MetadataErrors)
		if caseReport.WaiverExpired {
			summary.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			summary.ExpiringWaivers++
		}
	}
	states := make([]string, 0, len(byState))
	for state := range byState {
		states = append(states, state)
	}
	sort.Slice(states, func(i, j int) bool {
		leftRank := routePolicyDiffSuiteWaiverSummaryRank(states[i])
		rightRank := routePolicyDiffSuiteWaiverSummaryRank(states[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return states[i] < states[j]
	})
	summaries := make([]routePolicyDiffSuiteWaiverSummary, 0, len(states))
	for _, state := range states {
		summaries = append(summaries, *byState[state])
	}
	return summaries
}

func routePolicyDiffSuiteWaiverSummaryState(caseReport routePolicyDiffSuiteCaseReport) string {
	if caseReport.WaiverExpired {
		return "expired"
	}
	if caseReport.WaiverExpiring {
		return "expiring"
	}
	if caseReport.Waiver != nil {
		return "active"
	}
	return "none"
}

func routePolicyDiffSuiteWaiverSummaryRank(state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "expired":
		return 0
	case "expiring":
		return 1
	case "active":
		return 2
	case "none":
		return 3
	default:
		return 4
	}
}

func buildRoutePolicyDiffSuiteBaselineSummary(cases []routePolicyDiffSuiteCaseReport, baselineApplied bool) []routePolicyDiffSuiteBaselineSummary {
	if len(cases) == 0 || !baselineApplied {
		return nil
	}
	byState := map[string]*routePolicyDiffSuiteBaselineSummary{}
	for _, caseReport := range cases {
		state := routePolicyDiffSuiteBaselineSummaryState(caseReport, baselineApplied)
		summary := byState[state]
		if summary == nil {
			summary = &routePolicyDiffSuiteBaselineSummary{State: state}
			byState[state] = summary
		}
		summary.Cases++
		if caseReport.Status == "skipped" {
			summary.Skipped++
		} else {
			summary.Selected++
		}
		switch caseReport.Status {
		case "passed":
			summary.Passed++
		case "validated":
			summary.Validated++
		case "blocked":
			summary.Blocked++
		case "warned":
			summary.Warned++
		case "waived":
			summary.Waived++
		case "baselined":
			summary.Baselined++
		case "error":
			summary.Errors++
		}
		summary.MetadataErrors += len(caseReport.MetadataErrors)
		if caseReport.WaiverExpired {
			summary.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			summary.ExpiringWaivers++
		}
	}
	states := make([]string, 0, len(byState))
	for state := range byState {
		states = append(states, state)
	}
	sort.Slice(states, func(i, j int) bool {
		leftRank := routePolicyDiffSuiteBaselineSummaryRank(states[i])
		rightRank := routePolicyDiffSuiteBaselineSummaryRank(states[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return states[i] < states[j]
	})
	summaries := make([]routePolicyDiffSuiteBaselineSummary, 0, len(states))
	for _, state := range states {
		summaries = append(summaries, *byState[state])
	}
	return summaries
}

func routePolicyDiffSuiteBaselineSummaryState(caseReport routePolicyDiffSuiteCaseReport, baselineApplied bool) string {
	if caseReport.BaselineMatched {
		return "matched"
	}
	if baselineApplied && routePolicyDiffSuiteStatusBaselineEligible(routePolicyDiffSuiteCaseBaselineStatus(caseReport)) && strings.TrimSpace(caseReport.BaselineFingerprint) != "" {
		return "miss"
	}
	return "none"
}

func routePolicyDiffSuiteBaselineSummaryRank(state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "miss":
		return 0
	case "matched":
		return 1
	case "none":
		return 2
	default:
		return 3
	}
}

func buildRoutePolicyDiffSuiteReasonSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteReasonSummary {
	if len(cases) == 0 {
		return nil
	}
	byReason := map[string]*routePolicyDiffSuiteReasonSummary{}
	for _, caseReport := range cases {
		for _, reason := range routePolicyDiffSuiteReasonSummaryReasons(caseReport) {
			summary := byReason[reason]
			if summary == nil {
				summary = &routePolicyDiffSuiteReasonSummary{Reason: reason}
				byReason[reason] = summary
			}
			summary.Cases++
			if caseReport.Status == "skipped" {
				summary.Skipped++
			} else {
				summary.Selected++
			}
			switch caseReport.Status {
			case "passed":
				summary.Passed++
			case "validated":
				summary.Validated++
			case "blocked":
				summary.Blocked++
			case "warned":
				summary.Warned++
			case "waived":
				summary.Waived++
			case "baselined":
				summary.Baselined++
			case "error":
				summary.Errors++
			}
			if strings.HasPrefix(strings.ToLower(reason), "metadata:") {
				summary.MetadataErrors++
			} else {
				summary.MetadataErrors += len(caseReport.MetadataErrors)
			}
			if caseReport.WaiverExpired {
				summary.ExpiredWaivers++
			}
			if caseReport.WaiverExpiring {
				summary.ExpiringWaivers++
			}
		}
	}
	reasons := make([]string, 0, len(byReason))
	for reason := range byReason {
		reasons = append(reasons, reason)
	}
	sort.Slice(reasons, func(i, j int) bool {
		leftRank := routePolicyDiffSuiteReasonSummaryRank(reasons[i])
		rightRank := routePolicyDiffSuiteReasonSummaryRank(reasons[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return reasons[i] < reasons[j]
	})
	summaries := make([]routePolicyDiffSuiteReasonSummary, 0, len(reasons))
	for _, reason := range reasons {
		summaries = append(summaries, *byReason[reason])
	}
	return summaries
}

func routePolicyDiffSuiteReasonSummaryReasons(caseReport routePolicyDiffSuiteCaseReport) []string {
	reasons := []string{}
	seen := map[string]struct{}{}
	add := func(reason string) {
		trimmed := strings.TrimSpace(reason)
		if trimmed == "" {
			return
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		reasons = append(reasons, trimmed)
	}
	for _, metadataError := range caseReport.MetadataErrors {
		add("metadata:" + metadataError)
	}
	for _, blockedReason := range normalizedRoutePolicyDiffSuiteBlockedReasons(caseReport.BlockedReasons) {
		add("blocked:" + blockedReason)
	}
	if len(reasons) == 0 && strings.TrimSpace(caseReport.Reason) != "" {
		add("reason:" + caseReport.Reason)
	}
	if len(reasons) == 0 && caseReport.Status == "error" {
		add("error")
	}
	if len(reasons) == 0 {
		add("(none)")
	}
	return reasons
}

func routePolicyDiffSuiteReasonSummaryRank(reason string) int {
	normalized := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case strings.HasPrefix(normalized, "metadata:"):
		return 0
	case normalized == "error":
		return 1
	case strings.HasPrefix(normalized, "blocked:"):
		return 2
	case strings.HasPrefix(normalized, "reason:"):
		return 3
	case normalized == "(none)":
		return 9
	default:
		return 8
	}
}

func buildRoutePolicyDiffSuiteSeveritySummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteSeveritySummary {
	if len(cases) == 0 {
		return nil
	}
	const unspecified = "(unspecified)"
	bySeverity := map[string]*routePolicyDiffSuiteSeveritySummary{}
	for _, caseReport := range cases {
		severity := strings.TrimSpace(caseReport.Severity)
		if severity == "" {
			severity = unspecified
		}
		key := strings.ToLower(severity)
		summary := bySeverity[key]
		if summary == nil {
			summary = &routePolicyDiffSuiteSeveritySummary{Severity: severity}
			bySeverity[key] = summary
		}
		summary.Cases++
		if caseReport.Status == "skipped" {
			summary.Skipped++
		} else {
			summary.Selected++
		}
		switch caseReport.Status {
		case "passed":
			summary.Passed++
		case "validated":
			summary.Validated++
		case "blocked":
			summary.Blocked++
		case "warned":
			summary.Warned++
		case "waived":
			summary.Waived++
		case "baselined":
			summary.Baselined++
		case "error":
			summary.Errors++
		}
		summary.MetadataErrors += len(caseReport.MetadataErrors)
		if caseReport.WaiverExpired {
			summary.ExpiredWaivers++
		}
		if caseReport.WaiverExpiring {
			summary.ExpiringWaivers++
		}
	}
	severities := make([]string, 0, len(bySeverity))
	for severity := range bySeverity {
		severities = append(severities, severity)
	}
	sort.Slice(severities, func(i, j int) bool {
		leftRank := routePolicyDiffSuiteSeveritySummaryRank(severities[i])
		rightRank := routePolicyDiffSuiteSeveritySummaryRank(severities[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return severities[i] < severities[j]
	})
	summaries := make([]routePolicyDiffSuiteSeveritySummary, 0, len(severities))
	for _, severity := range severities {
		summaries = append(summaries, *bySeverity[severity])
	}
	return summaries
}

func routePolicyDiffSuiteSeveritySummaryRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "block":
		return 0
	case "warn":
		return 1
	case "(unspecified)":
		return 3
	default:
		return 2
	}
}

func buildRoutePolicyDiffSuiteProfileSummary(cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteProfileSummary {
	byName := map[string]*routePolicyDiffSuiteProfileSummary{}
	for _, caseReport := range cases {
		for _, profileName := range normalizedRoutePolicyDiffSuiteTags(caseReport.SuiteProfiles) {
			key := strings.ToLower(strings.TrimSpace(profileName))
			if key == "" {
				continue
			}
			summary, ok := byName[key]
			if !ok {
				byName[key] = &routePolicyDiffSuiteProfileSummary{Name: strings.TrimSpace(profileName)}
				summary = byName[key]
			}
			summary.Total++
			if caseReport.Status != "skipped" {
				summary.Selected++
			}
			switch caseReport.Status {
			case "passed":
				summary.Passed++
			case "validated":
				summary.Validated++
			case "blocked":
				summary.Blocked++
			case "warned":
				summary.Warned++
			case "waived":
				summary.Waived++
			case "baselined":
				summary.Baselined++
			case "skipped":
				summary.Skipped++
			case "error":
				summary.Errors++
			}
			summary.MetadataErrors += len(caseReport.MetadataErrors)
			if caseReport.WaiverExpired {
				summary.ExpiredWaivers++
			}
			if caseReport.WaiverExpiring {
				summary.ExpiringWaivers++
			}
		}
	}
	summaries := make([]routePolicyDiffSuiteProfileSummary, 0, len(byName))
	for _, summary := range byName {
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		return strings.ToLower(summaries[i].Name) < strings.ToLower(summaries[j].Name)
	})
	return summaries
}

func routePolicyDiffSuiteBaseCaseReport(index int, suiteCase routePolicyDiffSuiteCase, severity string) routePolicyDiffSuiteCaseReport {
	return routePolicyDiffSuiteCaseReport{
		Name:                                routePolicyDiffSuiteCaseName(index, suiteCase),
		Owner:                               strings.TrimSpace(suiteCase.Owner),
		Tags:                                normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedTags()),
		Severity:                            strings.TrimSpace(severity),
		SuiteProfiles:                       normalizedRoutePolicyDiffSuiteTags(suiteCase.AppliedSuiteProfiles),
		FromPath:                            strings.TrimSpace(suiteCase.FromPath),
		FromMethod:                          routePolicyDiffSuiteEffectiveMethod(suiteCase.FromMethod),
		FromHeaders:                         normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedFromHeaders()),
		FromBucketKey:                       strings.TrimSpace(suiteCase.FromBucketKey),
		FromGraphQLOperation:                strings.TrimSpace(suiteCase.fromGraphQLOperation()),
		ToPath:                              strings.TrimSpace(suiteCase.ToPath),
		ToMethod:                            routePolicyDiffSuiteEffectiveMethod(suiteCase.ToMethod),
		ToHeaders:                           normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedToHeaders()),
		ToBucketKey:                         strings.TrimSpace(suiteCase.ToBucketKey),
		ToGraphQLOperation:                  strings.TrimSpace(suiteCase.toGraphQLOperation()),
		GateProfiles:                        normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedGateProfiles()),
		FailOnChange:                        suiteCase.FailOnChange,
		FailOnGuardrailChange:               suiteCase.FailOnGuardrailChange,
		FailOnIdentityProjectionChange:      suiteCase.FailOnIdentityProjectionChange,
		FailOnGraphQLOperationChange:        suiteCase.FailOnGraphQLOperationChange,
		FailOnUnmatchedGraphQLOperation:     suiteCase.FailOnUnmatchedGraphQLOperation,
		FailOnGraphQLOperationCatalogChange: suiteCase.FailOnGraphQLOperationCatalogChange,
		FailOnPresetCatalogChange:           suiteCase.FailOnPresetCatalogChange,
	}
}

func routePolicyDiffSuiteEffectiveMethod(method string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(method))
	if trimmed == "" {
		return http.MethodGet
	}
	return trimmed
}

func runRoutePolicyDiffSuiteCase(index int, suiteCase routePolicyDiffSuiteCase, request routePolicyDiffSuiteRequester, now time.Time) routePolicyDiffSuiteCaseReport {
	severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, "")
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, severity)
	path, err := routePolicyDiffSuiteCasePath(suiteCase)
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport.Path = path

	body, statusCode, err := request(path)
	caseReport.HTTPStatus = statusCode
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	if statusCode == http.StatusConflict {
		if reason, ok := routePolicyDiffGateConflictReason(body); ok {
			caseReport.Status = "blocked"
			caseReport.Reason = reason
			if gate, ok := routePolicyDiffSuiteConflictGate(body); ok {
				caseReport.BlockedReasons = append([]string(nil), gate.BlockedReasons...)
				caseReport.ChangeSummary = gate.ChangeSummary
			}
			return applyRoutePolicyDiffSuiteOutcomeControls(caseReport, suiteCase, now)
		}
	}
	if statusCode >= http.StatusBadRequest {
		caseReport.Status = "error"
		caseReport.Error = fmt.Sprintf("API error (%d): %s", statusCode, string(body))
		return caseReport
	}

	if summary, ok := routePolicyDiffSuiteResponseSummary(body); ok {
		caseReport.ChangeSummary = summary
	}
	failed, reason, err := evaluateRoutePolicyDiffGate(body, suiteCase.gateOptions())
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	if failed {
		caseReport.Status = "blocked"
		caseReport.Reason = reason
		caseReport.BlockedReasons = routePolicyDiffSuiteBlockedReasonsFromReason(reason)
		return applyRoutePolicyDiffSuiteOutcomeControls(caseReport, suiteCase, now)
	}
	caseReport.Status = "passed"
	return caseReport
}

func validateRoutePolicyDiffSuiteCase(index int, suiteCase routePolicyDiffSuiteCase, now time.Time, waiverExpiringWithin time.Duration) routePolicyDiffSuiteCaseReport {
	severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, "")
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, severity)
	caseReport.Status = "validated"
	path, err := routePolicyDiffSuiteCasePath(suiteCase)
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport.Path = path
	caseReport, err = validateRoutePolicyDiffSuiteWaiver(caseReport, suiteCase, now, waiverExpiringWithin)
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
	}
	return caseReport
}

func validateRoutePolicyDiffSuiteWaiver(caseReport routePolicyDiffSuiteCaseReport, suiteCase routePolicyDiffSuiteCase, now time.Time, waiverExpiringWithin time.Duration) (routePolicyDiffSuiteCaseReport, error) {
	waiver := suiteCase.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) == "" {
		return caseReport, nil
	}
	if strings.TrimSpace(waiver.Reason) == "" {
		return caseReport, fmt.Errorf("waiver_reason is required when waiver_until is set")
	}
	expiresAt, err := parseRoutePolicyDiffSuiteWaiverUntil(waiver.Until)
	if err != nil {
		return caseReport, err
	}
	caseReport.Waiver = &routePolicyDiffSuiteWaiverReport{
		Until:          strings.TrimSpace(waiver.Until),
		ExpiresAt:      expiresAt.Format(time.RFC3339Nano),
		Reason:         strings.TrimSpace(waiver.Reason),
		BlockedReasons: normalizedRoutePolicyDiffSuiteBlockedReasons(waiver.BlockedReasons),
	}
	if now.After(expiresAt) {
		caseReport.WaiverExpired = true
		return caseReport, nil
	}
	if waiverExpiringWithin > 0 && expiresAt.Sub(now) <= waiverExpiringWithin {
		caseReport.WaiverExpiring = true
	}
	return caseReport, nil
}

func resolveRoutePolicyDiffSuiteCase(manifest routePolicyDiffSuiteManifest, suiteCase routePolicyDiffSuiteCase) (routePolicyDiffSuiteCase, []string) {
	resolved := routePolicyDiffSuiteCase{}
	profileErrors := []string{}
	appliedProfiles := []string{}
	resolved, appliedProfiles, profileErrors = mergeRoutePolicyDiffSuiteProfiles(resolved, manifest.Profiles, manifest.Defaults.normalizedSuiteProfiles(), appliedProfiles, nil, nil)
	resolved = mergeRoutePolicyDiffSuiteCase(resolved, manifest.Defaults)
	resolved, appliedProfiles, profileErrors = mergeRoutePolicyDiffSuiteProfiles(resolved, manifest.Profiles, suiteCase.normalizedSuiteProfiles(), appliedProfiles, profileErrors, nil)
	resolved = mergeRoutePolicyDiffSuiteCase(resolved, suiteCase)
	resolved.SuiteProfiles = nil
	resolved.SuiteProfile = nil
	resolved.AppliedSuiteProfiles = appliedProfiles
	return resolved, profileErrors
}

func appendRoutePolicyDiffSuiteProfileNames(base []string, profileNames ...string) []string {
	result := append([]string(nil), base...)
	seen := map[string]struct{}{}
	for _, existing := range result {
		trimmed := strings.TrimSpace(existing)
		if trimmed == "" {
			continue
		}
		seen[strings.ToLower(trimmed)] = struct{}{}
	}
	for _, profileName := range profileNames {
		trimmed := strings.TrimSpace(profileName)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, trimmed)
	}
	return result
}

func mergeRoutePolicyDiffSuiteProfiles(base routePolicyDiffSuiteCase, profiles map[string]routePolicyDiffSuiteCase, profileNames []string, appliedProfiles []string, profileErrors []string, stack []string) (routePolicyDiffSuiteCase, []string, []string) {
	for _, profileName := range profileNames {
		base, appliedProfiles, profileErrors = mergeRoutePolicyDiffSuiteProfile(base, profiles, profileName, appliedProfiles, profileErrors, stack)
	}
	return base, appliedProfiles, profileErrors
}

func mergeRoutePolicyDiffSuiteProfile(base routePolicyDiffSuiteCase, profiles map[string]routePolicyDiffSuiteCase, profileName string, appliedProfiles []string, profileErrors []string, stack []string) (routePolicyDiffSuiteCase, []string, []string) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return base, appliedProfiles, profileErrors
	}
	for _, ancestor := range stack {
		if strings.EqualFold(strings.TrimSpace(ancestor), trimmed) {
			cycle := append(append([]string(nil), stack...), trimmed)
			return base, appliedProfiles, append(profileErrors, "cyclic_suite_profile:"+strings.Join(cycle, "->"))
		}
	}
	profile, ok := routePolicyDiffSuiteProfileByName(profiles, profileName)
	if !ok {
		return base, appliedProfiles, append(profileErrors, "unknown_suite_profile:"+trimmed)
	}
	nextStack := append(append([]string(nil), stack...), trimmed)
	base, appliedProfiles, profileErrors = mergeRoutePolicyDiffSuiteProfiles(base, profiles, profile.normalizedSuiteProfiles(), appliedProfiles, profileErrors, nextStack)
	profile.Name = ""
	profile.SuiteProfiles = nil
	profile.SuiteProfile = nil
	base = mergeRoutePolicyDiffSuiteCase(base, profile)
	appliedProfiles = appendRoutePolicyDiffSuiteProfileNames(appliedProfiles, trimmed)
	return base, appliedProfiles, profileErrors
}

func routePolicyDiffSuiteProfileByName(profiles map[string]routePolicyDiffSuiteCase, profileName string) (routePolicyDiffSuiteCase, bool) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return routePolicyDiffSuiteCase{}, false
	}
	if profile, ok := profiles[trimmed]; ok {
		return profile, true
	}
	for name, profile := range profiles {
		if strings.EqualFold(strings.TrimSpace(name), trimmed) {
			return profile, true
		}
	}
	return routePolicyDiffSuiteCase{}, false
}

func mergeRoutePolicyDiffSuiteCase(defaults routePolicyDiffSuiteCase, suiteCase routePolicyDiffSuiteCase) routePolicyDiffSuiteCase {
	merged := defaults
	if strings.TrimSpace(suiteCase.Name) != "" {
		merged.Name = suiteCase.Name
	}
	if strings.TrimSpace(suiteCase.Owner) != "" {
		merged.Owner = suiteCase.Owner
	}
	merged.Tags = normalizedRoutePolicyDiffSuiteTags(append(defaults.normalizedTags(), suiteCase.normalizedTags()...))
	merged.Tag = nil
	if strings.TrimSpace(suiteCase.Severity) != "" {
		merged.Severity = suiteCase.Severity
	}
	if len(suiteCase.normalizedSuiteProfiles()) > 0 {
		merged.SuiteProfiles = suiteCase.SuiteProfiles
		merged.SuiteProfile = suiteCase.SuiteProfile
	}
	if strings.TrimSpace(suiteCase.FromPath) != "" {
		merged.FromPath = suiteCase.FromPath
	}
	if strings.TrimSpace(suiteCase.FromMethod) != "" {
		merged.FromMethod = suiteCase.FromMethod
	}
	if len(suiteCase.normalizedFromHeaders()) > 0 {
		merged.FromHeaders = suiteCase.FromHeaders
		merged.FromHeader = suiteCase.FromHeader
	}
	if strings.TrimSpace(suiteCase.FromBucketKey) != "" {
		merged.FromBucketKey = suiteCase.FromBucketKey
	}
	if strings.TrimSpace(suiteCase.FromGraphQLOperation) != "" {
		merged.FromGraphQLOperation = suiteCase.FromGraphQLOperation
	}
	if strings.TrimSpace(suiteCase.FromOperationName) != "" {
		merged.FromOperationName = suiteCase.FromOperationName
	}
	if strings.TrimSpace(suiteCase.ToPath) != "" {
		merged.ToPath = suiteCase.ToPath
	}
	if strings.TrimSpace(suiteCase.ToMethod) != "" {
		merged.ToMethod = suiteCase.ToMethod
	}
	if len(suiteCase.normalizedToHeaders()) > 0 {
		merged.ToHeaders = suiteCase.ToHeaders
		merged.ToHeader = suiteCase.ToHeader
	}
	if strings.TrimSpace(suiteCase.ToBucketKey) != "" {
		merged.ToBucketKey = suiteCase.ToBucketKey
	}
	if strings.TrimSpace(suiteCase.ToGraphQLOperation) != "" {
		merged.ToGraphQLOperation = suiteCase.ToGraphQLOperation
	}
	if strings.TrimSpace(suiteCase.ToOperationName) != "" {
		merged.ToOperationName = suiteCase.ToOperationName
	}
	if len(suiteCase.normalizedGateProfiles()) > 0 {
		merged.GateProfiles = suiteCase.GateProfiles
		merged.GateProfile = suiteCase.GateProfile
	}
	merged.FailOnChange = defaults.FailOnChange || suiteCase.FailOnChange
	merged.FailOnGuardrailChange = defaults.FailOnGuardrailChange || suiteCase.FailOnGuardrailChange
	merged.FailOnIdentityProjectionChange = defaults.FailOnIdentityProjectionChange || suiteCase.FailOnIdentityProjectionChange
	merged.FailOnGraphQLOperationChange = defaults.FailOnGraphQLOperationChange || suiteCase.FailOnGraphQLOperationChange
	merged.FailOnUnmatchedGraphQLOperation = defaults.FailOnUnmatchedGraphQLOperation || suiteCase.FailOnUnmatchedGraphQLOperation
	merged.FailOnGraphQLOperationCatalogChange = defaults.FailOnGraphQLOperationCatalogChange || suiteCase.FailOnGraphQLOperationCatalogChange
	merged.FailOnPresetCatalogChange = defaults.FailOnPresetCatalogChange || suiteCase.FailOnPresetCatalogChange
	merged.Waiver = mergeRoutePolicyDiffSuiteWaiver(defaults.Waiver, suiteCase.Waiver)
	if strings.TrimSpace(suiteCase.WaiverUntil) != "" {
		merged.WaiverUntil = suiteCase.WaiverUntil
	}
	if strings.TrimSpace(suiteCase.WaiverReason) != "" {
		merged.WaiverReason = suiteCase.WaiverReason
	}
	if len(suiteCase.WaiverBlockedReasons) > 0 {
		merged.WaiverBlockedReasons = append([]string(nil), suiteCase.WaiverBlockedReasons...)
	}
	return merged
}

func mergeRoutePolicyDiffSuiteWaiver(defaults routePolicyDiffSuiteWaiver, override routePolicyDiffSuiteWaiver) routePolicyDiffSuiteWaiver {
	merged := defaults
	if strings.TrimSpace(override.Until) != "" {
		merged.Until = override.Until
	}
	if strings.TrimSpace(override.Reason) != "" {
		merged.Reason = override.Reason
	}
	if len(override.BlockedReasons) > 0 {
		merged.BlockedReasons = append([]string(nil), override.BlockedReasons...)
	}
	return merged
}

func routePolicyDiffSuiteCasePath(suiteCase routePolicyDiffSuiteCase) (string, error) {
	fromPath := strings.TrimSpace(suiteCase.FromPath)
	toPath := strings.TrimSpace(suiteCase.ToPath)
	if fromPath == "" || toPath == "" {
		return "", fmt.Errorf("from_path and to_path are required")
	}
	fromMethod := strings.ToUpper(strings.TrimSpace(suiteCase.FromMethod))
	if fromMethod == "" {
		fromMethod = http.MethodGet
	}
	toMethod := strings.ToUpper(strings.TrimSpace(suiteCase.ToMethod))
	if toMethod == "" {
		toMethod = http.MethodGet
	}
	values := url.Values{}
	values.Set("from_path", fromPath)
	values.Set("to_path", toPath)
	values.Set("from_method", fromMethod)
	values.Set("to_method", toMethod)
	if bucketKey := strings.TrimSpace(suiteCase.FromBucketKey); bucketKey != "" {
		values.Set("from_bucket_key", bucketKey)
	}
	if bucketKey := strings.TrimSpace(suiteCase.ToBucketKey); bucketKey != "" {
		values.Set("to_bucket_key", bucketKey)
	}
	if operation := strings.TrimSpace(suiteCase.fromGraphQLOperation()); operation != "" {
		values.Set("from_operation_name", operation)
	}
	if operation := strings.TrimSpace(suiteCase.toGraphQLOperation()); operation != "" {
		values.Set("to_operation_name", operation)
	}
	for _, header := range suiteCase.normalizedFromHeaders() {
		if strings.TrimSpace(header) != "" {
			values.Add("from_header", strings.TrimSpace(header))
		}
	}
	for _, header := range suiteCase.normalizedToHeaders() {
		if strings.TrimSpace(header) != "" {
			values.Add("to_header", strings.TrimSpace(header))
		}
	}
	for _, profile := range suiteCase.normalizedGateProfiles() {
		if strings.TrimSpace(profile) != "" {
			values.Add("gate_profile", strings.TrimSpace(profile))
		}
	}
	return "/api/v1/gateway/route-policy/diff?" + values.Encode(), nil
}

func (suiteCase routePolicyDiffSuiteCase) gateOptions() routePolicyDiffGateOptions {
	return routePolicyDiffGateOptions{
		FailOnChange:                        suiteCase.FailOnChange,
		FailOnGuardrailChange:               suiteCase.FailOnGuardrailChange,
		FailOnIdentityProjectionChange:      suiteCase.FailOnIdentityProjectionChange,
		FailOnGraphQLOperationChange:        suiteCase.FailOnGraphQLOperationChange,
		FailOnUnmatchedGraphQLOperation:     suiteCase.FailOnUnmatchedGraphQLOperation,
		FailOnGraphQLOperationCatalogChange: suiteCase.FailOnGraphQLOperationCatalogChange,
		FailOnPresetCatalogChange:           suiteCase.FailOnPresetCatalogChange,
	}
}

func (suiteCase routePolicyDiffSuiteCase) normalizedFromHeaders() []string {
	return append(append([]string(nil), suiteCase.FromHeaders...), suiteCase.FromHeader...)
}

func (suiteCase routePolicyDiffSuiteCase) normalizedToHeaders() []string {
	return append(append([]string(nil), suiteCase.ToHeaders...), suiteCase.ToHeader...)
}

func (suiteCase routePolicyDiffSuiteCase) normalizedGateProfiles() []string {
	return append(append([]string(nil), suiteCase.GateProfiles...), suiteCase.GateProfile...)
}

func (suiteCase routePolicyDiffSuiteCase) normalizedTags() []string {
	return append(append([]string(nil), suiteCase.Tags...), suiteCase.Tag...)
}

func (suiteCase routePolicyDiffSuiteCase) normalizedSuiteProfiles() []string {
	return normalizedRoutePolicyDiffSuiteTags(append(append([]string(nil), suiteCase.SuiteProfiles...), suiteCase.SuiteProfile...))
}

func (suiteCase routePolicyDiffSuiteCase) fromGraphQLOperation() string {
	if operation := strings.TrimSpace(suiteCase.FromGraphQLOperation); operation != "" {
		return operation
	}
	return strings.TrimSpace(suiteCase.FromOperationName)
}

func (suiteCase routePolicyDiffSuiteCase) toGraphQLOperation() string {
	if operation := strings.TrimSpace(suiteCase.ToGraphQLOperation); operation != "" {
		return operation
	}
	return strings.TrimSpace(suiteCase.ToOperationName)
}

func routePolicyDiffSuiteResponseSummary(resp []byte) (routePolicyDiffGateChangeSummary, bool) {
	var payload routePolicyDiffGatePayload
	if err := json.Unmarshal(resp, &payload); err != nil || payload.Diff == nil {
		return routePolicyDiffGateChangeSummary{}, false
	}
	return payload.Diff.summary(), true
}

func routePolicyDiffSuiteConflictGate(resp []byte) (routePolicyDiffServerGate, bool) {
	var payload routePolicyDiffGateConflictPayload
	if err := json.Unmarshal(resp, &payload); err != nil || payload.Error.Details.Gate == nil {
		return routePolicyDiffServerGate{}, false
	}
	return *payload.Error.Details.Gate, true
}

func routePolicyDiffSuiteBlockedReasonsFromReason(reason string) []string {
	const prefix = "blocked="
	index := strings.Index(reason, prefix)
	if index < 0 {
		return nil
	}
	remainder := reason[index+len(prefix):]
	if space := strings.Index(remainder, " "); space >= 0 {
		remainder = remainder[:space]
	}
	if strings.TrimSpace(remainder) == "" {
		return nil
	}
	return strings.Split(remainder, ",")
}

func applyRoutePolicyDiffSuiteOutcomeControls(caseReport routePolicyDiffSuiteCaseReport, suiteCase routePolicyDiffSuiteCase, now time.Time) routePolicyDiffSuiteCaseReport {
	caseReport = applyRoutePolicyDiffSuiteWaiver(caseReport, suiteCase, now)
	if caseReport.Status != "blocked" {
		return caseReport
	}
	if severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity); err == nil && severity == "warn" {
		caseReport.Status = "warned"
	}
	return caseReport
}

func applyRoutePolicyDiffSuiteWaiver(caseReport routePolicyDiffSuiteCaseReport, suiteCase routePolicyDiffSuiteCase, now time.Time) routePolicyDiffSuiteCaseReport {
	waiver := suiteCase.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) == "" {
		return caseReport
	}
	if strings.TrimSpace(waiver.Reason) == "" {
		caseReport.Status = "error"
		caseReport.Error = "waiver_reason is required when waiver_until is set"
		return caseReport
	}
	expiresAt, err := parseRoutePolicyDiffSuiteWaiverUntil(waiver.Until)
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport.Waiver = &routePolicyDiffSuiteWaiverReport{
		Until:          strings.TrimSpace(waiver.Until),
		ExpiresAt:      expiresAt.Format(time.RFC3339Nano),
		Reason:         strings.TrimSpace(waiver.Reason),
		BlockedReasons: normalizedRoutePolicyDiffSuiteBlockedReasons(waiver.BlockedReasons),
	}
	if now.After(expiresAt) {
		caseReport.WaiverExpired = true
		return caseReport
	}
	if !routePolicyDiffSuiteWaiverCoversBlockedReasons(waiver.BlockedReasons, caseReport.BlockedReasons) {
		return caseReport
	}
	caseReport.Status = "waived"
	return caseReport
}

func applyRoutePolicyDiffSuiteWaiverExpiringWindow(caseReport routePolicyDiffSuiteCaseReport, now time.Time, within time.Duration) routePolicyDiffSuiteCaseReport {
	if within <= 0 || caseReport.Status != "waived" || caseReport.Waiver == nil || caseReport.WaiverExpired {
		return caseReport
	}
	expiresAt, err := parseRoutePolicyDiffSuiteWaiverUntil(caseReport.Waiver.Until)
	if err != nil || expiresAt.Before(now) {
		return caseReport
	}
	if expiresAt.Sub(now) <= within {
		caseReport.WaiverExpiring = true
	}
	return caseReport
}

func applyRoutePolicyDiffSuiteBaseline(caseReport routePolicyDiffSuiteCaseReport, baseline *routePolicyDiffSuiteBaseline) (routePolicyDiffSuiteCaseReport, bool, bool) {
	status := routePolicyDiffSuiteCaseBaselineStatus(caseReport)
	if !routePolicyDiffSuiteStatusBaselineEligible(status) {
		return caseReport, false, false
	}
	fingerprint := routePolicyDiffSuiteCaseBaselineFingerprint(caseReport)
	caseReport.BaselineFingerprint = fingerprint
	if baseline == nil {
		return caseReport, false, false
	}
	if !routePolicyDiffSuiteBaselineContains(*baseline, routePolicyDiffSuiteCaseReportName(caseReport), fingerprint) {
		return caseReport, false, true
	}
	caseReport.OriginalStatus = status
	caseReport.BaselineMatched = true
	caseReport.Status = "baselined"
	return caseReport, true, false
}

func routePolicyDiffSuiteBaselineContains(baseline routePolicyDiffSuiteBaseline, name string, fingerprint string) bool {
	name = strings.TrimSpace(name)
	fingerprint = strings.TrimSpace(fingerprint)
	for _, baselineCase := range baseline.Cases {
		if strings.TrimSpace(baselineCase.Name) == name && strings.TrimSpace(baselineCase.Fingerprint) == fingerprint {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteUnusedBaselineCases(baseline *routePolicyDiffSuiteBaseline, cases []routePolicyDiffSuiteCaseReport) []routePolicyDiffSuiteBaselineCase {
	if baseline == nil || len(baseline.Cases) == 0 {
		return nil
	}
	used := map[string]struct{}{}
	for _, caseReport := range cases {
		key := routePolicyDiffSuiteBaselineCaseKey(routePolicyDiffSuiteCaseReportName(caseReport), caseReport.BaselineFingerprint)
		if key != "" {
			used[key] = struct{}{}
		}
	}
	unused := make([]routePolicyDiffSuiteBaselineCase, 0)
	for _, baselineCase := range baseline.Cases {
		key := routePolicyDiffSuiteBaselineCaseKey(baselineCase.Name, baselineCase.Fingerprint)
		if _, ok := used[key]; !ok {
			unused = append(unused, baselineCase)
		}
	}
	sort.Slice(unused, func(i, j int) bool {
		leftName := strings.ToLower(strings.TrimSpace(unused[i].Name))
		rightName := strings.ToLower(strings.TrimSpace(unused[j].Name))
		if leftName == rightName {
			return strings.TrimSpace(unused[i].Fingerprint) < strings.TrimSpace(unused[j].Fingerprint)
		}
		return leftName < rightName
	})
	return unused
}

func routePolicyDiffSuiteBaselineCaseKey(name string, fingerprint string) string {
	name = strings.TrimSpace(name)
	fingerprint = strings.TrimSpace(fingerprint)
	if name == "" || fingerprint == "" {
		return ""
	}
	return name + "\x00" + fingerprint
}

func routePolicyDiffSuiteBaselineCasesText(cases []routePolicyDiffSuiteBaselineCase) string {
	parts := make([]string, 0, len(cases))
	for _, baselineCase := range cases {
		name := strings.TrimSpace(baselineCase.Name)
		if name == "" {
			name = "unnamed-case"
		}
		status := strings.TrimSpace(baselineCase.Status)
		if status == "" {
			status = "unknown"
		}
		parts = append(parts, fmt.Sprintf("%s(%s)=%s", name, status, strings.TrimSpace(baselineCase.Fingerprint)))
	}
	return strings.Join(parts, ", ")
}

func routePolicyDiffSuiteCaseBaselineFingerprint(caseReport routePolicyDiffSuiteCaseReport) string {
	status := routePolicyDiffSuiteCaseBaselineStatus(caseReport)
	blockedReasons := normalizedRoutePolicyDiffSuiteBlockedReasons(caseReport.BlockedReasons)
	sort.Strings(blockedReasons)
	payload := struct {
		Name           string                           `json:"name"`
		Status         string                           `json:"status"`
		Severity       string                           `json:"severity,omitempty"`
		Path           string                           `json:"path,omitempty"`
		Reason         string                           `json:"reason,omitempty"`
		BlockedReasons []string                         `json:"blocked_reasons,omitempty"`
		ChangeSummary  routePolicyDiffGateChangeSummary `json:"change_summary,omitempty"`
	}{
		Name:           routePolicyDiffSuiteCaseReportName(caseReport),
		Status:         status,
		Severity:       strings.TrimSpace(caseReport.Severity),
		Path:           strings.TrimSpace(caseReport.Path),
		Reason:         strings.TrimSpace(caseReport.Reason),
		BlockedReasons: blockedReasons,
		ChangeSummary:  caseReport.ChangeSummary,
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func routePolicyDiffSuiteCaseBaselineStatus(caseReport routePolicyDiffSuiteCaseReport) string {
	if strings.TrimSpace(caseReport.OriginalStatus) != "" {
		return strings.TrimSpace(caseReport.OriginalStatus)
	}
	return strings.TrimSpace(caseReport.Status)
}

func routePolicyDiffSuiteStatusBaselineEligible(status string) bool {
	switch strings.TrimSpace(status) {
	case "blocked", "warned":
		return true
	default:
		return false
	}
}

func normalizeRoutePolicyDiffSuiteSeverity(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "block":
		return "block", nil
	case "warn", "warning":
		return "warn", nil
	default:
		return "", fmt.Errorf("severity must be block or warn")
	}
}

func routePolicyDiffSuiteCaseName(index int, suiteCase routePolicyDiffSuiteCase) string {
	name := strings.TrimSpace(suiteCase.Name)
	if name == "" {
		return fmt.Sprintf("case-%d", index+1)
	}
	return name
}

func routePolicyDiffSuiteSkippedCaseReport(index int, suiteCase routePolicyDiffSuiteCase, reason string) routePolicyDiffSuiteCaseReport {
	severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		severity = ""
	}
	caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, severity)
	caseReport.Status = "skipped"
	caseReport.Reason = reason
	return caseReport
}

func routePolicyDiffSuiteMetadataErrorCaseReport(index int, suiteCase routePolicyDiffSuiteCase, metadataErrors []string) routePolicyDiffSuiteCaseReport {
	severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		severity = ""
	}
	caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, severity)
	caseReport.Status = "error"
	caseReport.MetadataErrors = append([]string(nil), metadataErrors...)
	caseReport.Error = "suite case metadata validation failed"
	return caseReport
}

func routePolicyDiffSuiteProfileErrorCaseReport(index int, suiteCase routePolicyDiffSuiteCase, profileErrors []string) routePolicyDiffSuiteCaseReport {
	severity, err := normalizeRoutePolicyDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		severity = ""
	}
	caseReport := routePolicyDiffSuiteBaseCaseReport(index, suiteCase, severity)
	caseReport.Status = "error"
	caseReport.Error = "suite profile resolution failed: " + strings.Join(profileErrors, ",")
	return caseReport
}

func routePolicyDiffSuiteCaseIncluded(suiteCase routePolicyDiffSuiteCase, options routePolicyDiffSuiteOptions) (bool, string) {
	if !routePolicyDiffSuiteMatchesAny(strings.TrimSpace(suiteCase.Owner), options.Owners) {
		return false, "excluded_by_owner_filter"
	}
	tags := normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedTags())
	if len(normalizedRoutePolicyDiffSuiteTags(options.IncludeTags)) > 0 && !routePolicyDiffSuiteTagsMatchAny(tags, options.IncludeTags) {
		return false, "excluded_by_include_tag_filter"
	}
	if len(normalizedRoutePolicyDiffSuiteTags(options.ExcludeTags)) > 0 && routePolicyDiffSuiteTagsMatchAny(tags, options.ExcludeTags) {
		return false, "excluded_by_exclude_tag_filter"
	}
	suiteProfiles := normalizedRoutePolicyDiffSuiteTags(suiteCase.AppliedSuiteProfiles)
	if len(normalizedRoutePolicyDiffSuiteTags(options.IncludeSuiteProfiles)) > 0 && !routePolicyDiffSuiteTagsMatchAny(suiteProfiles, options.IncludeSuiteProfiles) {
		return false, "excluded_by_include_suite_profile_filter"
	}
	if len(normalizedRoutePolicyDiffSuiteTags(options.ExcludeSuiteProfiles)) > 0 && routePolicyDiffSuiteTagsMatchAny(suiteProfiles, options.ExcludeSuiteProfiles) {
		return false, "excluded_by_exclude_suite_profile_filter"
	}
	return true, ""
}

func routePolicyDiffSuiteCaseMetadataErrors(suiteCase routePolicyDiffSuiteCase, options routePolicyDiffSuiteOptions) []string {
	metadataErrors := []string{}
	if options.RequireOwner && strings.TrimSpace(suiteCase.Owner) == "" {
		metadataErrors = append(metadataErrors, "owner_required")
	}
	if options.RequireTag && len(normalizedRoutePolicyDiffSuiteTags(suiteCase.normalizedTags())) == 0 {
		metadataErrors = append(metadataErrors, "tag_required")
	}
	if options.RequireSuiteProfile && len(normalizedRoutePolicyDiffSuiteTags(suiteCase.AppliedSuiteProfiles)) == 0 {
		metadataErrors = append(metadataErrors, "suite_profile_required")
	}
	return metadataErrors
}

func routePolicyDiffSuiteMinSelectedError(report routePolicyDiffSuiteReport) error {
	if report.MinSelected <= 0 || report.Selected >= report.MinSelected {
		return nil
	}
	return fmt.Errorf("route-policy-diff-suite selected %d case(s), below --min-selected %d", report.Selected, report.MinSelected)
}

func routePolicyDiffSuiteGateFailures(report routePolicyDiffSuiteReport) []string {
	failures := []string{}
	if routePolicyDiffSuiteSuiteProfileErrorGateFailed(report) {
		failures = append(failures, "suite_profile_error")
	}
	if report.MinSelected > 0 && report.Selected < report.MinSelected {
		failures = append(failures, "min_selected")
	}
	if routePolicyDiffSuiteExpiredWaiverGateFailed(report) {
		failures = append(failures, "expired_waiver")
	}
	if routePolicyDiffSuiteWaiverExpiringGateFailed(report) {
		failures = append(failures, "waiver_expiring")
	}
	if routePolicyDiffSuiteWarningGateFailed(report) {
		failures = append(failures, "fail_on_warning")
	}
	if routePolicyDiffSuiteWarningBudgetGateFailed(report) {
		failures = append(failures, "max_warnings")
	}
	if routePolicyDiffSuiteWaiverBudgetGateFailed(report) {
		failures = append(failures, "max_waivers")
	}
	if routePolicyDiffSuiteSkippedGateFailed(report) {
		failures = append(failures, "fail_on_skipped")
	}
	if routePolicyDiffSuiteSkippedBudgetGateFailed(report) {
		failures = append(failures, "max_skipped")
	}
	if routePolicyDiffSuiteUnusedSuiteProfileGateFailed(report) {
		failures = append(failures, "unused_suite_profile")
	}
	if routePolicyDiffSuiteUnusedBaselineGateFailed(report) {
		failures = append(failures, "unused_baseline")
	}
	if routePolicyDiffSuiteDuplicateCaseNameGateFailed(report) {
		failures = append(failures, "duplicate_case_name")
	}
	if routePolicyDiffSuiteProfileCoverageGateFailed(report) {
		failures = append(failures, "suite_profile_coverage")
	}
	if report.Blocked > 0 {
		failures = append(failures, "blocked")
	}
	return failures
}

func routePolicyDiffSuiteUnusedSuiteProfileGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnUnusedSuiteProfile && len(report.UnusedSuiteProfiles) > 0
}

func routePolicyDiffSuiteUnusedBaselineGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnUnusedBaseline && report.UnusedBaselineCount > 0
}

func routePolicyDiffSuiteDuplicateCaseNameGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnDuplicateCaseName && len(report.DuplicateCaseNames) > 0
}

func routePolicyDiffSuiteSuiteProfileErrorGateFailed(report routePolicyDiffSuiteReport) bool {
	return (report.FailOnSuiteProfileError || report.RequireSuiteProfileOwner || report.RequireSuiteProfileTag) && len(report.SuiteProfileErrors) > 0
}

func routePolicyDiffSuiteProfileCoverageGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.MinSuiteProfileCoverage != nil && report.SuiteProfileCoveragePercent < float64(*report.MinSuiteProfileCoverage)
}

func routePolicyDiffSuiteExpiredWaiverGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnExpiredWaiver && report.ExpiredWaivers > 0
}

func routePolicyDiffSuiteWaiverExpiringGateFailed(report routePolicyDiffSuiteReport) bool {
	return strings.TrimSpace(report.FailOnWaiverExpiringWithin) != "" && report.ExpiringWaivers > 0
}

func routePolicyDiffSuiteWarningGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnWarning && report.Warned > 0
}

func routePolicyDiffSuiteWarningBudgetGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.MaxWarnings != nil && report.Warned > *report.MaxWarnings
}

func routePolicyDiffSuiteWaiverBudgetGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.MaxWaivers != nil && report.Waived > *report.MaxWaivers
}

func routePolicyDiffSuiteSkippedGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.FailOnSkipped && report.Skipped > 0
}

func routePolicyDiffSuiteSkippedBudgetGateFailed(report routePolicyDiffSuiteReport) bool {
	return report.MaxSkipped != nil && report.Skipped > *report.MaxSkipped
}

func routePolicyDiffSuiteMatchesAny(value string, filters []string) bool {
	normalizedFilters := normalizedRoutePolicyDiffSuiteTags(filters)
	if len(normalizedFilters) == 0 {
		return true
	}
	for _, filter := range normalizedFilters {
		if strings.EqualFold(value, filter) {
			return true
		}
	}
	return false
}

func routePolicyDiffSuiteTagsMatchAny(tags []string, filters []string) bool {
	normalizedFilters := normalizedRoutePolicyDiffSuiteTags(filters)
	if len(normalizedFilters) == 0 {
		return false
	}
	tagSet := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		tagSet[strings.ToLower(strings.TrimSpace(tag))] = struct{}{}
	}
	for _, filter := range normalizedFilters {
		if _, ok := tagSet[strings.ToLower(filter)]; ok {
			return true
		}
	}
	return false
}

func normalizedRoutePolicyDiffSuiteTags(tags []string) []string {
	normalized := make([]string, 0, len(tags))
	seen := map[string]struct{}{}
	for _, tag := range tags {
		trimmed := strings.TrimSpace(tag)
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

func (suiteCase routePolicyDiffSuiteCase) effectiveWaiver() routePolicyDiffSuiteWaiver {
	waiver := suiteCase.Waiver
	if strings.TrimSpace(suiteCase.WaiverUntil) != "" {
		waiver.Until = suiteCase.WaiverUntil
	}
	if strings.TrimSpace(suiteCase.WaiverReason) != "" {
		waiver.Reason = suiteCase.WaiverReason
	}
	if len(suiteCase.WaiverBlockedReasons) > 0 {
		waiver.BlockedReasons = append([]string(nil), suiteCase.WaiverBlockedReasons...)
	}
	return waiver
}

func parseRoutePolicyDiffSuiteWaiverUntil(value string) (time.Time, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("waiver_until is required")
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed, nil
	}
	if parsed, err := time.Parse("2006-01-02", trimmed); err == nil {
		return parsed.Add(24*time.Hour - time.Nanosecond), nil
	}
	return time.Time{}, fmt.Errorf("waiver_until must be RFC3339 or YYYY-MM-DD")
}

func parseRoutePolicyDiffSuiteWaiverExpiringWithin(value string) (time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, nil
	}
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSpace(trimmed[:len(trimmed)-1]))
		if err != nil {
			return 0, fmt.Errorf("--fail-on-waiver-expiring-within must be a duration like 168h or 7d")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("--fail-on-waiver-expiring-within must be a duration like 168h or 7d")
	}
	return duration, nil
}

func routePolicyDiffSuiteWaiverCoversBlockedReasons(waivedReasons []string, blockedReasons []string) bool {
	normalizedWaived := normalizedRoutePolicyDiffSuiteBlockedReasons(waivedReasons)
	if len(normalizedWaived) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(normalizedWaived))
	for _, reason := range normalizedWaived {
		allowed[reason] = struct{}{}
	}
	for _, reason := range normalizedRoutePolicyDiffSuiteBlockedReasons(blockedReasons) {
		if _, ok := allowed[reason]; !ok {
			return false
		}
	}
	return true
}

func normalizedRoutePolicyDiffSuiteBlockedReasons(reasons []string) []string {
	normalized := make([]string, 0, len(reasons))
	seen := map[string]struct{}{}
	for _, reason := range reasons {
		trimmed := strings.TrimSpace(reason)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		normalized = append(normalized, trimmed)
	}
	return normalized
}
