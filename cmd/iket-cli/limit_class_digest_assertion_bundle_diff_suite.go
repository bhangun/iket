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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const limitClassDigestAssertionBundleDiffSuiteAPIPath = "/api/v1/gateway/limit-class-digest-assertion-group-preset-explain-assertion-diff-profile/explain-bundle-diff-profile/explain/bundle/diff-profile/explain/bundle/diff"

var gatewayLimitClassDigestAssertionBundleDiffSuiteFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags []string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeTags []string
var gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeSuiteProfiles []string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeSuiteProfiles []string
var gatewayLimitClassDigestAssertionBundleDiffSuiteOwners []string
var gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected int
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWarning bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSkipped bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedSuiteProfile bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings int
var gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers int
var gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped int
var gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage int
var gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin string
var gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat string
var gatewayLimitClassDigestAssertionBundleDiffSuiteOutput string
var gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle string
var gatewayLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset string
var gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowInstallCommand string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset string
var gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteListCases bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile string
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI bool
var gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI bool

type limitClassDigestAssertionBundleDiffSuiteStringList []string

func (values *limitClassDigestAssertionBundleDiffSuiteStringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		trimmed := strings.TrimSpace(value.Value)
		if trimmed == "" {
			*values = nil
			return nil
		}
		*values = []string{trimmed}
		return nil
	case yaml.SequenceNode:
		items := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("expected string list item, got YAML kind %d", item.Kind)
			}
			trimmed := strings.TrimSpace(item.Value)
			if trimmed != "" {
				items = append(items, trimmed)
			}
		}
		*values = items
		return nil
	case 0:
		*values = nil
		return nil
	default:
		return fmt.Errorf("expected string or string list, got YAML kind %d", value.Kind)
	}
}

type limitClassDigestAssertionBundleDiffSuiteManifest struct {
	Name     string                                                  `json:"name,omitempty" yaml:"name,omitempty"`
	Profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase `json:"profiles,omitempty" yaml:"profiles,omitempty"`
	Defaults limitClassDigestAssertionBundleDiffSuiteCase            `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Cases    []limitClassDigestAssertionBundleDiffSuiteCase          `json:"cases" yaml:"cases"`
}

type limitClassDigestAssertionBundleDiffSuiteCase struct {
	Name                 string                                             `json:"name,omitempty" yaml:"name,omitempty"`
	Owner                string                                             `json:"owner,omitempty" yaml:"owner,omitempty"`
	Tags                 limitClassDigestAssertionBundleDiffSuiteStringList `json:"tags,omitempty" yaml:"tags,omitempty"`
	Tag                  limitClassDigestAssertionBundleDiffSuiteStringList `json:"tag,omitempty" yaml:"tag,omitempty"`
	Severity             string                                             `json:"severity,omitempty" yaml:"severity,omitempty"`
	SuiteProfiles        limitClassDigestAssertionBundleDiffSuiteStringList `json:"suite_profiles,omitempty" yaml:"suite_profiles,omitempty"`
	SuiteProfile         limitClassDigestAssertionBundleDiffSuiteStringList `json:"suite_profile,omitempty" yaml:"suite_profile,omitempty"`
	AppliedSuiteProfiles []string                                           `json:"-" yaml:"-"`
	FromProfile          string                                             `json:"from_profile,omitempty" yaml:"from_profile,omitempty"`
	ToProfile            string                                             `json:"to_profile,omitempty" yaml:"to_profile,omitempty"`
	DiffProfiles         limitClassDigestAssertionBundleDiffSuiteStringList `json:"diff_profiles,omitempty" yaml:"diff_profiles,omitempty"`
	DiffProfile          limitClassDigestAssertionBundleDiffSuiteStringList `json:"diff_profile,omitempty" yaml:"diff_profile,omitempty"`
	Bundles              limitClassDigestAssertionBundleDiffSuiteStringList `json:"bundles,omitempty" yaml:"bundles,omitempty"`
	Bundle               limitClassDigestAssertionBundleDiffSuiteStringList `json:"bundle,omitempty" yaml:"bundle,omitempty"`
	Fields               limitClassDigestAssertionBundleDiffSuiteStringList `json:"fields,omitempty" yaml:"fields,omitempty"`
	Field                limitClassDigestAssertionBundleDiffSuiteStringList `json:"field,omitempty" yaml:"field,omitempty"`
	FailOnChange         *bool                                              `json:"fail_on_change,omitempty" yaml:"fail_on_change,omitempty"`
	Waiver               limitClassDigestAssertionBundleDiffSuiteWaiver     `json:"waiver,omitempty" yaml:"waiver,omitempty"`
	WaiverUntil          string                                             `json:"waiver_until,omitempty" yaml:"waiver_until,omitempty"`
	WaiverReason         string                                             `json:"waiver_reason,omitempty" yaml:"waiver_reason,omitempty"`
	WaiverBlockedReasons limitClassDigestAssertionBundleDiffSuiteStringList `json:"waiver_blocked_reasons,omitempty" yaml:"waiver_blocked_reasons,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteWaiver struct {
	Until          string                                             `json:"until,omitempty" yaml:"until,omitempty"`
	Reason         string                                             `json:"reason,omitempty" yaml:"reason,omitempty"`
	BlockedReasons limitClassDigestAssertionBundleDiffSuiteStringList `json:"blocked_reasons,omitempty" yaml:"blocked_reasons,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteReport struct {
	Name                        string                                                    `json:"name,omitempty"`
	Total                       int                                                       `json:"total"`
	Selected                    int                                                       `json:"selected"`
	MinSelected                 int                                                       `json:"min_selected,omitempty"`
	FailOnWarning               bool                                                      `json:"fail_on_warning,omitempty"`
	FailOnSkipped               bool                                                      `json:"fail_on_skipped,omitempty"`
	FailOnExpiredWaiver         bool                                                      `json:"fail_on_expired_waiver,omitempty"`
	FailOnUnusedSuiteProfile    bool                                                      `json:"fail_on_unused_suite_profile,omitempty"`
	FailOnUnusedBaseline        bool                                                      `json:"fail_on_unused_baseline,omitempty"`
	FailOnSuiteProfileError     bool                                                      `json:"fail_on_suite_profile_error,omitempty"`
	FailOnDuplicateCaseName     bool                                                      `json:"fail_on_duplicate_case_name,omitempty"`
	MaxWarnings                 *int                                                      `json:"max_warnings,omitempty"`
	MaxWaivers                  *int                                                      `json:"max_waivers,omitempty"`
	MaxSkipped                  *int                                                      `json:"max_skipped,omitempty"`
	MinSuiteProfileCoverage     *int                                                      `json:"min_suite_profile_coverage,omitempty"`
	FailOnWaiverExpiringWithin  string                                                    `json:"fail_on_waiver_expiring_within,omitempty"`
	RequireOwner                bool                                                      `json:"require_owner,omitempty"`
	RequireTag                  bool                                                      `json:"require_tag,omitempty"`
	RequireSuiteProfile         bool                                                      `json:"require_suite_profile,omitempty"`
	RequireSuiteProfileOwner    bool                                                      `json:"require_suite_profile_owner,omitempty"`
	RequireSuiteProfileTag      bool                                                      `json:"require_suite_profile_tag,omitempty"`
	RequireSuiteProfileSelector bool                                                      `json:"require_suite_profile_selector,omitempty"`
	ValidationOnly              bool                                                      `json:"validation_only,omitempty"`
	StrictCI                    bool                                                      `json:"strict_ci,omitempty"`
	AdoptionCI                  bool                                                      `json:"adoption_ci,omitempty"`
	Passed                      int                                                       `json:"passed"`
	Validated                   int                                                       `json:"validated,omitempty"`
	Blocked                     int                                                       `json:"blocked"`
	Warned                      int                                                       `json:"warned"`
	Waived                      int                                                       `json:"waived"`
	Baselined                   int                                                       `json:"baselined"`
	BaselineApplied             bool                                                      `json:"baseline_applied,omitempty"`
	BaselineCases               int                                                       `json:"baseline_cases,omitempty"`
	UnusedBaselineCount         int                                                       `json:"unused_baseline_count,omitempty"`
	UnusedBaselineCases         []limitClassDigestAssertionBundleDiffSuiteBaselineCase    `json:"unused_baseline_cases,omitempty"`
	BaselineMisses              int                                                       `json:"baseline_misses"`
	ExpiredWaivers              int                                                       `json:"expired_waivers"`
	ExpiringWaivers             int                                                       `json:"expiring_waivers"`
	MetadataErrors              int                                                       `json:"metadata_errors"`
	Skipped                     int                                                       `json:"skipped"`
	Errors                      int                                                       `json:"errors"`
	GateFailures                []string                                                  `json:"gate_failures,omitempty"`
	DefinedSuiteProfiles        []string                                                  `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                                                  `json:"unused_suite_profiles,omitempty"`
	DuplicateCaseCount          int                                                       `json:"duplicate_case_count,omitempty"`
	DuplicateCaseNameCount      int                                                       `json:"duplicate_case_name_count,omitempty"`
	DuplicateCaseNames          []string                                                  `json:"duplicate_case_names,omitempty"`
	DuplicateCaseNameDetails    []limitClassDigestAssertionBundleDiffSuiteDuplicateName   `json:"duplicate_case_name_details,omitempty"`
	ProfiledSelectedCases       int                                                       `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                                       `json:"unprofiled_selected_cases,omitempty"`
	UnprofiledSelectedCaseNames []string                                                  `json:"unprofiled_selected_case_names,omitempty"`
	SuiteProfileCoveragePercent float64                                                   `json:"suite_profile_coverage_percent,omitempty"`
	SuiteProfileErrorCount      int                                                       `json:"suite_profile_error_count,omitempty"`
	SuiteProfileErrors          []string                                                  `json:"suite_profile_errors,omitempty"`
	SuiteProfileCatalog         []limitClassDigestAssertionBundleDiffSuiteProfileCatalog  `json:"suite_profile_catalog,omitempty"`
	UnprofiledCases             []string                                                  `json:"unprofiled_cases,omitempty"`
	StatusSummary               []limitClassDigestAssertionBundleDiffSuiteStatusSummary   `json:"status_summary,omitempty"`
	WaiverSummary               []limitClassDigestAssertionBundleDiffSuiteWaiverSummary   `json:"waiver_summary,omitempty"`
	BaselineSummary             []limitClassDigestAssertionBundleDiffSuiteBaselineSummary `json:"baseline_summary,omitempty"`
	ReasonSummary               []limitClassDigestAssertionBundleDiffSuiteReasonSummary   `json:"reason_summary,omitempty"`
	OwnerSummary                []limitClassDigestAssertionBundleDiffSuiteOwnerSummary    `json:"owner_summary,omitempty"`
	TagSummary                  []limitClassDigestAssertionBundleDiffSuiteTagSummary      `json:"tag_summary,omitempty"`
	SeveritySummary             []limitClassDigestAssertionBundleDiffSuiteSeveritySummary `json:"severity_summary,omitempty"`
	SuiteProfileSummary         []limitClassDigestAssertionBundleDiffSuiteProfileSummary  `json:"suite_profile_summary,omitempty"`
	Cases                       []limitClassDigestAssertionBundleDiffSuiteCaseReport      `json:"cases"`
}

type limitClassDigestAssertionBundleDiffSuiteDuplicateName struct {
	Name  string `json:"name"`
	Cases int    `json:"cases"`
}

type limitClassDigestAssertionBundleDiffSuiteProfileCatalog struct {
	Name                  string   `json:"name"`
	Owner                 string   `json:"owner,omitempty"`
	Tags                  []string `json:"tags,omitempty"`
	Severity              string   `json:"severity,omitempty"`
	SuiteProfiles         []string `json:"suite_profiles,omitempty"`
	ResolvedSuiteProfiles []string `json:"resolved_suite_profiles,omitempty"`
	DiffProfiles          []string `json:"diff_profiles,omitempty"`
	Bundles               []string `json:"bundles,omitempty"`
	Fields                []string `json:"fields,omitempty"`
	FailOnChange          *bool    `json:"fail_on_change,omitempty"`
	CaseCount             int      `json:"case_count,omitempty"`
	SelectedCaseCount     int      `json:"selected_case_count,omitempty"`
	CaseNames             []string `json:"case_names,omitempty"`
	SelectedCaseNames     []string `json:"selected_case_names,omitempty"`
	Errors                []string `json:"errors,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteStatusSummary struct {
	Status          string `json:"status"`
	Cases           int    `json:"cases"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteWaiverSummary struct {
	State           string `json:"state"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteBaselineSummary struct {
	State           string `json:"state"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteReasonSummary struct {
	Reason          string `json:"reason"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteProfileSummary struct {
	Name            string `json:"name"`
	Total           int    `json:"total"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteOwnerSummary struct {
	Owner           string `json:"owner"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteTagSummary struct {
	Tag             string `json:"tag"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteSeveritySummary struct {
	Severity        string `json:"severity"`
	Cases           int    `json:"cases"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	Passed          int    `json:"passed"`
	Validated       int    `json:"validated,omitempty"`
	Blocked         int    `json:"blocked"`
	Warned          int    `json:"warned"`
	Waived          int    `json:"waived"`
	Baselined       int    `json:"baselined"`
	Errors          int    `json:"errors"`
	MetadataErrors  int    `json:"metadata_errors,omitempty"`
	ExpiredWaivers  int    `json:"expired_waivers,omitempty"`
	ExpiringWaivers int    `json:"expiring_waivers,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteCaseReport struct {
	Name                    string                                                     `json:"name,omitempty"`
	Owner                   string                                                     `json:"owner,omitempty"`
	Tags                    []string                                                   `json:"tags,omitempty"`
	Severity                string                                                     `json:"severity,omitempty"`
	SuiteProfiles           []string                                                   `json:"suite_profiles,omitempty"`
	Status                  string                                                     `json:"status"`
	Reason                  string                                                     `json:"reason,omitempty"`
	BlockedReasons          []string                                                   `json:"blocked_reasons,omitempty"`
	OriginalStatus          string                                                     `json:"original_status,omitempty"`
	BaselineMatched         bool                                                       `json:"baseline_matched,omitempty"`
	BaselineFingerprint     string                                                     `json:"baseline_fingerprint,omitempty"`
	Waiver                  *limitClassDigestAssertionBundleDiffSuiteWaiverReport      `json:"waiver,omitempty"`
	WaiverExpired           bool                                                       `json:"waiver_expired,omitempty"`
	WaiverExpiring          bool                                                       `json:"waiver_expiring,omitempty"`
	MetadataErrors          []string                                                   `json:"metadata_errors,omitempty"`
	Path                    string                                                     `json:"path,omitempty"`
	HTTPStatus              int                                                        `json:"http_status,omitempty"`
	FromProfile             string                                                     `json:"from_profile,omitempty"`
	ToProfile               string                                                     `json:"to_profile,omitempty"`
	DiffProfiles            []string                                                   `json:"diff_profiles,omitempty"`
	Bundles                 []string                                                   `json:"bundles,omitempty"`
	Fields                  []string                                                   `json:"fields,omitempty"`
	FailOnChange            *bool                                                      `json:"fail_on_change,omitempty"`
	ChangedFields           []string                                                   `json:"changed_fields,omitempty"`
	UnexpectedChangedFields []string                                                   `json:"unexpected_changed_fields,omitempty"`
	AssertionFailures       []limitClassDigestAssertionBundleDiffSuiteAssertionFailure `json:"assertion_failures,omitempty"`
	Error                   string                                                     `json:"error,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteWaiverReport struct {
	Until          string   `json:"until,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	BlockedReasons []string `json:"blocked_reasons,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteAssertionFailure struct {
	Side     string      `json:"side,omitempty"`
	Field    string      `json:"field,omitempty"`
	Rule     string      `json:"rule,omitempty"`
	Expected interface{} `json:"expected,omitempty"`
	Actual   interface{} `json:"actual,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteResponse struct {
	Diff *limitClassDigestAssertionBundleDiffSuiteResponseDiff `json:"diff"`
}

type limitClassDigestAssertionBundleDiffSuiteResponseDiff struct {
	DiffProfiles            []string                                                   `json:"diff_profiles"`
	Bundles                 []string                                                   `json:"bundles"`
	Fields                  []string                                                   `json:"fields"`
	ChangedFields           []string                                                   `json:"changed_fields"`
	UnexpectedChangedFields []string                                                   `json:"unexpected_changed_fields"`
	AssertionFailures       []limitClassDigestAssertionBundleDiffSuiteAssertionFailure `json:"assertion_failures"`
}

type limitClassDigestAssertionBundleDiffSuiteOptions struct {
	IncludeTags                     []string
	ExcludeTags                     []string
	IncludeSuiteProfiles            []string
	ExcludeSuiteProfiles            []string
	Owners                          []string
	MinSelected                     int
	FailOnWarning                   bool
	FailOnSkipped                   bool
	FailOnExpiredWaiver             bool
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
	Baseline                        *limitClassDigestAssertionBundleDiffSuiteBaseline
	RequireOwner                    bool
	RequireTag                      bool
	RequireSuiteProfile             bool
	RequireSuiteProfileOwner        bool
	RequireSuiteProfileTag          bool
	RequireSuiteProfileSelector     bool
	ValidateOnly                    bool
	StrictCI                        bool
	AdoptionCI                      bool
	Now                             time.Time
}

type limitClassDigestAssertionBundleDiffSuiteRequester func(path string) ([]byte, int, error)

type limitClassDigestAssertionBundleDiffSuiteBaseline struct {
	Version     int                                                    `json:"version" yaml:"version"`
	Name        string                                                 `json:"name,omitempty" yaml:"name,omitempty"`
	GeneratedAt string                                                 `json:"generated_at,omitempty" yaml:"generated_at,omitempty"`
	Cases       []limitClassDigestAssertionBundleDiffSuiteBaselineCase `json:"cases" yaml:"cases"`
}

type limitClassDigestAssertionBundleDiffSuiteBaselineCase struct {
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

type limitClassDigestAssertionBundleDiffSuiteCaseExplain struct {
	Suite               string                                                   `json:"suite,omitempty"`
	Query               string                                                   `json:"query"`
	Case                limitClassDigestAssertionBundleDiffSuiteCaseReport       `json:"case"`
	SuiteProfileCatalog []limitClassDigestAssertionBundleDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                                                 `json:"suite_profile_errors,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteProfileExplain struct {
	Suite              string                                                   `json:"suite,omitempty"`
	Query              string                                                   `json:"query"`
	Profile            limitClassDigestAssertionBundleDiffSuiteProfileCatalog   `json:"profile"`
	IncludedProfiles   []limitClassDigestAssertionBundleDiffSuiteProfileCatalog `json:"included_profiles,omitempty"`
	SuiteProfileErrors []string                                                 `json:"suite_profile_errors,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteProfileCatalogReport struct {
	Suite                       string                                                   `json:"suite,omitempty"`
	Total                       int                                                      `json:"total"`
	ErrorCount                  int                                                      `json:"error_count,omitempty"`
	Errors                      []string                                                 `json:"errors,omitempty"`
	DefinedSuiteProfiles        []string                                                 `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                                                 `json:"unused_suite_profiles,omitempty"`
	SuiteProfileSummary         []limitClassDigestAssertionBundleDiffSuiteProfileSummary `json:"suite_profile_summary,omitempty"`
	SuiteProfileCatalog         []limitClassDigestAssertionBundleDiffSuiteProfileCatalog `json:"suite_profile_catalog"`
	ProfiledSelectedCases       int                                                      `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                                      `json:"unprofiled_selected_cases,omitempty"`
	SuiteProfileCoveragePercent float64                                                  `json:"suite_profile_coverage_percent,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteCaseCatalog struct {
	Suite                       string                                                     `json:"suite,omitempty"`
	Total                       int                                                        `json:"total"`
	Selected                    int                                                        `json:"selected"`
	Skipped                     int                                                        `json:"skipped"`
	Validated                   int                                                        `json:"validated,omitempty"`
	Errors                      int                                                        `json:"errors,omitempty"`
	MetadataErrors              int                                                        `json:"metadata_errors,omitempty"`
	SuiteProfileErrorCount      int                                                        `json:"suite_profile_error_count,omitempty"`
	SuiteProfileErrors          []string                                                   `json:"suite_profile_errors,omitempty"`
	DefinedSuiteProfiles        []string                                                   `json:"defined_suite_profiles,omitempty"`
	UnusedSuiteProfiles         []string                                                   `json:"unused_suite_profiles,omitempty"`
	DuplicateCaseCount          int                                                        `json:"duplicate_case_count,omitempty"`
	DuplicateCaseNameCount      int                                                        `json:"duplicate_case_name_count,omitempty"`
	DuplicateCaseNames          []string                                                   `json:"duplicate_case_names,omitempty"`
	ProfiledSelectedCases       int                                                        `json:"profiled_selected_cases,omitempty"`
	UnprofiledSelectedCases     int                                                        `json:"unprofiled_selected_cases,omitempty"`
	UnprofiledSelectedCaseNames []string                                                   `json:"unprofiled_selected_case_names,omitempty"`
	SuiteProfileCoveragePercent float64                                                    `json:"suite_profile_coverage_percent,omitempty"`
	Cases                       []limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry `json:"cases"`
	SuiteProfileCatalog         []limitClassDigestAssertionBundleDiffSuiteProfileCatalog   `json:"suite_profile_catalog,omitempty"`
	StatusSummary               []limitClassDigestAssertionBundleDiffSuiteStatusSummary    `json:"status_summary,omitempty"`
	OwnerSummary                []limitClassDigestAssertionBundleDiffSuiteOwnerSummary     `json:"owner_summary,omitempty"`
	TagSummary                  []limitClassDigestAssertionBundleDiffSuiteTagSummary       `json:"tag_summary,omitempty"`
	SeveritySummary             []limitClassDigestAssertionBundleDiffSuiteSeveritySummary  `json:"severity_summary,omitempty"`
	SuiteProfileSummary         []limitClassDigestAssertionBundleDiffSuiteProfileSummary   `json:"suite_profile_summary,omitempty"`
	WaiverSummary               []limitClassDigestAssertionBundleDiffSuiteWaiverSummary    `json:"waiver_summary,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry struct {
	Name            string   `json:"name"`
	Selected        bool     `json:"selected"`
	Status          string   `json:"status"`
	Reason          string   `json:"reason,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	SuiteProfiles   []string `json:"suite_profiles,omitempty"`
	FromProfile     string   `json:"from_profile,omitempty"`
	ToProfile       string   `json:"to_profile,omitempty"`
	DiffProfiles    []string `json:"diff_profiles,omitempty"`
	Bundles         []string `json:"bundles,omitempty"`
	Fields          []string `json:"fields,omitempty"`
	FailOnChange    *bool    `json:"fail_on_change,omitempty"`
	Path            string   `json:"path,omitempty"`
	WaiverUntil     string   `json:"waiver_until,omitempty"`
	WaiverExpiresAt string   `json:"waiver_expires_at,omitempty"`
	WaiverExpired   bool     `json:"waiver_expired,omitempty"`
	WaiverExpiring  bool     `json:"waiver_expiring,omitempty"`
	MetadataErrors  []string `json:"metadata_errors,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteSelectionExplain struct {
	Suite               string                                                   `json:"suite,omitempty"`
	Query               string                                                   `json:"query"`
	Selected            bool                                                     `json:"selected"`
	Status              string                                                   `json:"status"`
	Reason              string                                                   `json:"reason,omitempty"`
	Case                limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry `json:"case"`
	Filters             limitClassDigestAssertionBundleDiffSuiteSelectionFilters `json:"filters,omitempty"`
	SuiteProfileCatalog []limitClassDigestAssertionBundleDiffSuiteProfileCatalog `json:"suite_profile_catalog,omitempty"`
	SuiteProfileErrors  []string                                                 `json:"suite_profile_errors,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteSelectionFilters struct {
	IncludeTags          []string `json:"include_tags,omitempty"`
	ExcludeTags          []string `json:"exclude_tags,omitempty"`
	IncludeSuiteProfiles []string `json:"include_suite_profiles,omitempty"`
	ExcludeSuiteProfiles []string `json:"exclude_suite_profiles,omitempty"`
	Owners               []string `json:"owners,omitempty"`
	RequireOwner         bool     `json:"require_owner,omitempty"`
	RequireTag           bool     `json:"require_tag,omitempty"`
	RequireSuiteProfile  bool     `json:"require_suite_profile,omitempty"`
	MinSelected          int      `json:"min_selected,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteCIPresetExplain struct {
	Name                    string                                                    `json:"name"`
	Description             string                                                    `json:"description"`
	HonorsExplicitOverrides bool                                                      `json:"honors_explicit_overrides"`
	MutuallyExclusive       []string                                                  `json:"mutually_exclusive,omitempty"`
	Defaults                []limitClassDigestAssertionBundleDiffSuiteCIPresetSetting `json:"defaults"`
	UnsetByDefault          []string                                                  `json:"unset_by_default,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteCIPresetSetting struct {
	Flag        string      `json:"flag"`
	Value       interface{} `json:"value"`
	Description string      `json:"description,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteGateFailureExplain struct {
	Suite            string                                                      `json:"suite,omitempty"`
	ValidationOnly   bool                                                        `json:"validation_only,omitempty"`
	StrictCI         bool                                                        `json:"strict_ci,omitempty"`
	AdoptionCI       bool                                                        `json:"adoption_ci,omitempty"`
	Total            int                                                         `json:"total"`
	Selected         int                                                         `json:"selected"`
	Skipped          int                                                         `json:"skipped"`
	Blocked          int                                                         `json:"blocked"`
	Warned           int                                                         `json:"warned"`
	Waived           int                                                         `json:"waived"`
	Errors           int                                                         `json:"errors"`
	GateFailureCount int                                                         `json:"gate_failure_count"`
	GateFailures     []limitClassDigestAssertionBundleDiffSuiteGateFailureDetail `json:"gate_failures,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteGateFailureDetail struct {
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

func initLimitClassDigestAssertionBundleDiffSuiteCmd(gatewayCmd *cobra.Command) {
	suiteCmd := &cobra.Command{
		Use:     "limit-class-digest-assertion-group-preset-explain-assertion-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-profile-explain-bundle-diff-suite",
		Aliases: []string{"limit-class-digest-assertion-bundle-diff-suite"},
		Short:   "Run multiple assertion bundle-diff profile comparisons from a suite file",
		RunE: func(cmd *cobra.Command, args []string) error {
			writeSuiteTemplatePath := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile)
			writeCIWorkflowTemplatePath := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateFile)
			writeCIWorkflowTemplateChanged := cmd.Flags().Changed("write-ci-workflow-template")
			if writeSuiteTemplatePath != "" && (writeCIWorkflowTemplateChanged || writeCIWorkflowTemplatePath != "") {
				return fmt.Errorf("--write-suite-template cannot be combined with --write-ci-workflow-template")
			}
			if writeSuiteTemplatePath != "" {
				if cmd.Flags().Changed("ci-workflow-preset") {
					return fmt.Errorf("--ci-workflow-preset cannot be combined with --write-suite-template")
				}
				if cmd.Flags().Changed("ci-workflow-install-command") {
					return fmt.Errorf("--ci-workflow-install-command cannot be combined with --write-suite-template")
				}
				if gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures {
					return fmt.Errorf("--write-suite-template cannot be combined with --explain-gate-failures")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile) != "" {
					return fmt.Errorf("--write-suite-template cannot be combined with --write-effective-suite")
				}
				return writeLimitClassDigestAssertionBundleDiffSuiteTemplate(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile, gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle)
			}
			if writeCIWorkflowTemplateChanged || writeCIWorkflowTemplatePath != "" {
				return runLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplate(cmd, writeCIWorkflowTemplatePath)
			}
			if cmd.Flags().Changed("ci-workflow-preset") {
				return fmt.Errorf("--ci-workflow-preset requires --write-ci-workflow-template")
			}
			if cmd.Flags().Changed("ci-workflow-install-command") {
				return fmt.Errorf("--ci-workflow-install-command requires --write-ci-workflow-template")
			}
			explainCIPreset := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset)
			if explainCIPreset != "" {
				return runLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset(cmd, explainCIPreset)
			}
			if cmd.Flags().Changed("template-style") {
				return fmt.Errorf("--template-style requires --write-suite-template")
			}
			suitePath := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteFile)
			if suitePath == "" {
				return fmt.Errorf("--file is required")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI && gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI {
				return fmt.Errorf("--strict-ci cannot be combined with --adoption-ci")
			}
			applyLimitClassDigestAssertionBundleDiffSuiteStrictCIDefaults(cmd)
			applyLimitClassDigestAssertionBundleDiffSuiteAdoptionCIDefaults(cmd)
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected < 0 {
				return fmt.Errorf("--min-selected must be zero or greater")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings < -1 {
				return fmt.Errorf("--max-warnings must be -1 or greater")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers < -1 {
				return fmt.Errorf("--max-waivers must be -1 or greater")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped < -1 {
				return fmt.Errorf("--max-skipped must be -1 or greater")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage < -1 || gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage > 100 {
				return fmt.Errorf("--min-suite-profile-coverage must be between 0 and 100, or -1 to disable")
			}
			waiverExpiringWithin, err := parseLimitClassDigestAssertionBundleDiffSuiteWaiverExpiringWithin(gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin)
			if err != nil {
				return err
			}
			if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin) != "" && waiverExpiringWithin <= 0 {
				return fmt.Errorf("--fail-on-waiver-expiring-within must be greater than zero")
			}
			reportFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat)
			if err != nil {
				return err
			}
			explainCase := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase)
			explainSelection := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection)
			explainProfile := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile)
			explainGateFailures := gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures
			listCases := gatewayLimitClassDigestAssertionBundleDiffSuiteListCases
			listSuiteProfiles := gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles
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
				if explainProfile != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --explain-profile")
				}
				if listCases {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --list-cases")
				}
				if listSuiteProfiles {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --list-suite-profiles")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile) != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --write-effective-suite")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-gate-failures cannot be combined with --write-baseline")
				}
			}
			if listCases && explainCase != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-case")
			}
			if listCases && explainSelection != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-selection")
			}
			if listCases && explainProfile != "" {
				return fmt.Errorf("--list-cases cannot be combined with --explain-profile")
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
			if listSuiteProfiles && explainProfile != "" {
				return fmt.Errorf("--list-suite-profiles cannot be combined with --explain-profile")
			}
			if explainCase != "" && explainSelection != "" {
				return fmt.Errorf("--explain-case cannot be combined with --explain-selection")
			}
			if explainCase != "" && explainProfile != "" {
				return fmt.Errorf("--explain-case cannot be combined with --explain-profile")
			}
			if explainSelection != "" && explainProfile != "" {
				return fmt.Errorf("--explain-selection cannot be combined with --explain-profile")
			}
			if explainCase != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-case supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-case cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-case cannot be combined with --write-baseline")
				}
			}
			if explainSelection != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-selection supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-selection cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-selection cannot be combined with --write-baseline")
				}
			}
			if explainProfile != "" {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--explain-profile supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--explain-profile cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--explain-profile cannot be combined with --write-baseline")
				}
			}
			if listCases {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--list-cases supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--list-cases cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--list-cases cannot be combined with --write-baseline")
				}
			}
			if listSuiteProfiles {
				if reportFormat != "json" && reportFormat != "markdown" {
					return fmt.Errorf("--list-suite-profiles supports --format json or markdown")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--list-suite-profiles cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--list-suite-profiles cannot be combined with --write-baseline")
				}
			}
			writeEffectiveSuitePath := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile)
			if writeEffectiveSuitePath != "" {
				if explainCase != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-case")
				}
				if explainSelection != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-selection")
				}
				if explainProfile != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --explain-profile")
				}
				if listCases {
					return fmt.Errorf("--write-effective-suite cannot be combined with --list-cases")
				}
				if listSuiteProfiles {
					return fmt.Errorf("--write-effective-suite cannot be combined with --list-suite-profiles")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --write-baseline")
				}
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteOutput) != "" {
					return fmt.Errorf("--write-effective-suite cannot be combined with --output")
				}
			}
			if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteOutput) != "" && strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" && strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteOutput) == strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) {
				return fmt.Errorf("--output and --write-baseline must use different paths")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly && strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
				return fmt.Errorf("--validate-only cannot be combined with --baseline")
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly && strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
				return fmt.Errorf("--validate-only cannot be combined with --write-baseline")
			}
			var baseline *limitClassDigestAssertionBundleDiffSuiteBaseline
			if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
				loadedBaseline, err := loadLimitClassDigestAssertionBundleDiffSuiteBaseline(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile)
				if err != nil {
					return err
				}
				baseline = &loadedBaseline
			}
			manifest, err := loadLimitClassDigestAssertionBundleDiffSuiteManifest(suitePath)
			if err != nil {
				return err
			}
			options := limitClassDigestAssertionBundleDiffSuiteOptions{
				IncludeTags:                     gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags,
				ExcludeTags:                     gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeTags,
				IncludeSuiteProfiles:            gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeSuiteProfiles,
				ExcludeSuiteProfiles:            gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeSuiteProfiles,
				Owners:                          gatewayLimitClassDigestAssertionBundleDiffSuiteOwners,
				MinSelected:                     gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected,
				FailOnWarning:                   gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWarning,
				FailOnSkipped:                   gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSkipped,
				FailOnExpiredWaiver:             gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver,
				FailOnUnusedSuiteProfile:        gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedSuiteProfile,
				FailOnUnusedBaseline:            gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline,
				FailOnSuiteProfileError:         gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError,
				FailOnDuplicateCaseName:         gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName,
				FailOnWaiverExpiringWithin:      waiverExpiringWithin,
				FailOnWaiverExpiringWithinLabel: strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin),
				Baseline:                        baseline,
				RequireOwner:                    gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner,
				RequireTag:                      gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag,
				RequireSuiteProfile:             gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile,
				RequireSuiteProfileOwner:        gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner,
				RequireSuiteProfileTag:          gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag,
				RequireSuiteProfileSelector:     gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector,
				ValidateOnly:                    gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly || explainCase != "" || explainSelection != "" || explainProfile != "" || listCases || listSuiteProfiles || writeEffectiveSuitePath != "",
				StrictCI:                        gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI,
				AdoptionCI:                      gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI,
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings >= 0 {
				options.MaxWarnings = &gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers >= 0 {
				options.MaxWaivers = &gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped >= 0 {
				options.MaxSkipped = &gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped
			}
			if gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage >= 0 {
				options.MinSuiteProfileCoverage = &gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage
			}
			report := runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, doLimitClassDigestAssertionBundleDiffSuiteRequest, options)
			if explainCase != "" {
				explain, err := limitClassDigestAssertionBundleDiffSuiteExplainCaseFromReport(report, explainCase)
				if err != nil {
					return err
				}
				out, err := formatLimitClassDigestAssertionBundleDiffSuiteCaseExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
			}
			if explainSelection != "" {
				explain, err := limitClassDigestAssertionBundleDiffSuiteExplainSelectionFromReport(report, explainSelection, options)
				if err != nil {
					return err
				}
				out, err := formatLimitClassDigestAssertionBundleDiffSuiteSelectionExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
			}
			if explainProfile != "" {
				explain, err := limitClassDigestAssertionBundleDiffSuiteExplainProfileFromReport(report, explainProfile)
				if err != nil {
					return err
				}
				out, err := formatLimitClassDigestAssertionBundleDiffSuiteProfileExplain(explain, reportFormat)
				if err != nil {
					return err
				}
				return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
			}
			if listCases {
				out, err := formatLimitClassDigestAssertionBundleDiffSuiteCaseCatalog(report, reportFormat)
				if err != nil {
					return err
				}
				return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
			}
			if listSuiteProfiles {
				out, err := formatLimitClassDigestAssertionBundleDiffSuiteProfileCatalogReport(report, reportFormat)
				if err != nil {
					return err
				}
				return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
			}
			if writeEffectiveSuitePath != "" {
				if err := limitClassDigestAssertionBundleDiffSuiteMinSelectedError(report); err != nil {
					return err
				}
				if report.Errors > 0 {
					return fmt.Errorf("cannot write effective limit-class-digest-assertion-bundle-diff suite with %d error(s)", report.Errors)
				}
				effective := limitClassDigestAssertionBundleDiffSuiteEffectiveManifestFromReport(report)
				if len(effective.Cases) == 0 {
					return fmt.Errorf("--write-effective-suite selected no cases")
				}
				return writeLimitClassDigestAssertionBundleDiffSuiteEffectiveManifest(writeEffectiveSuitePath, effective)
			}
			var out []byte
			if explainGateFailures {
				explain := limitClassDigestAssertionBundleDiffSuiteExplainGateFailuresFromReport(report)
				out, err = formatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplain(explain, reportFormat)
				if err != nil {
					return err
				}
			} else {
				if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
					baseline := limitClassDigestAssertionBundleDiffSuiteBaselineFromReportAt(report, time.Now().UTC())
					if err := writeLimitClassDigestAssertionBundleDiffSuiteBaseline(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile, baseline); err != nil {
						return err
					}
				}
				out, err = formatLimitClassDigestAssertionBundleDiffSuiteReport(report, reportFormat)
				if err != nil {
					return err
				}
			}
			if err := emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput); err != nil {
				return err
			}
			if limitClassDigestAssertionBundleDiffSuiteSuiteProfileErrorGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d suite profile catalog error(s)\n", report.SuiteProfileErrorCount)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if report.Errors > 0 {
				return fmt.Errorf("limit-class-digest-assertion-bundle-diff-suite completed with %d error(s)", report.Errors)
			}
			if err := limitClassDigestAssertionBundleDiffSuiteMinSelectedError(report); err != nil {
				return err
			}
			if limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d expired waiver(s)\n", report.ExpiredWaivers)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d waiver(s) expiring within %s\n", report.ExpiringWaivers, report.FailOnWaiverExpiringWithin)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteWarningGateFailed(report) {
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteWarningBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d warning(s), above --max-warnings %d\n", report.Warned, *report.MaxWarnings)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteWaiverBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d active waiver(s), above --max-waivers %d\n", report.Waived, *report.MaxWaivers)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteSkippedGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d skipped case(s)\n", report.Skipped)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d skipped case(s), above --max-skipped %d\n", report.Skipped, *report.MaxSkipped)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteUnusedSuiteProfileGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d unused suite profile(s)\n", len(report.UnusedSuiteProfiles))
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteUnusedBaselineGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d unused baseline case(s)\n", report.UnusedBaselineCount)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite found %d duplicate case name(s): %s\n", report.DuplicateCaseNameCount, strings.Join(report.DuplicateCaseNames, ", "))
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if limitClassDigestAssertionBundleDiffSuiteProfileCoverageGateFailed(report) {
				fmt.Fprintf(os.Stderr, "limit-class-digest-assertion-bundle-diff-suite suite profile coverage %.2f%% is below --min-suite-profile-coverage %d\n", report.SuiteProfileCoveragePercent, *report.MinSuiteProfileCoverage)
				return cliExitError{Code: routePolicyGateExitCode}
			}
			if report.Blocked > 0 {
				return cliExitError{Code: routePolicyGateExitCode}
			}
			return nil
		},
	}
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFile, "file", "", "YAML or JSON assertion bundle-diff suite manifest")
	suiteCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeTags, "include-tag", nil, "Run only suite cases with at least one matching tag; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeTags, "exclude-tag", nil, "Skip suite cases with a matching tag; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteIncludeSuiteProfiles, "include-suite-profile", nil, "Run only suite cases that resolved at least one matching suite profile; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExcludeSuiteProfiles, "exclude-suite-profile", nil, "Skip suite cases that resolved a matching suite profile; repeat as needed")
	suiteCmd.Flags().StringSliceVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteOwners, "owner", nil, "Run only suite cases owned by this owner/team; repeat as needed")
	suiteCmd.Flags().IntVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected, "min-selected", 0, "Fail when fewer than this many cases are selected after filters")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWarning, "fail-on-warning", false, "Exit with code 2 when any selected case reports warning status")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSkipped, "fail-on-skipped", false, "Exit with code 2 when any suite case is skipped after filters")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver, "fail-on-expired-waiver", false, "Exit with code 2 when any selected case has an expired waiver")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedSuiteProfile, "fail-on-unused-suite-profile", false, "Exit with code 2 when the manifest defines suite profiles that no case resolves")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline, "fail-on-unused-baseline", false, "Exit with code 2 when the supplied baseline contains findings unused by the current run")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError, "fail-on-suite-profile-error", false, "Exit with code 2 when the full suite profile catalog has invalid references, cycles, duplicate names, empty names, or required metadata gaps")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName, "fail-on-duplicate-case-name", false, "Exit with code 2 when selected or skipped suite cases resolve duplicate names")
	suiteCmd.Flags().IntVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings, "max-warnings", -1, "Exit with code 2 when selected warning cases exceed this budget; -1 disables the budget")
	suiteCmd.Flags().IntVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers, "max-waivers", -1, "Exit with code 2 when active waiver cases exceed this budget; -1 disables the budget")
	suiteCmd.Flags().IntVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped, "max-skipped", -1, "Exit with code 2 when skipped suite cases exceed this budget; -1 disables the budget")
	suiteCmd.Flags().IntVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage, "min-suite-profile-coverage", -1, "Exit with code 2 when selected cases with suite profiles fall below this percentage; -1 disables the gate")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin, "fail-on-waiver-expiring-within", "", "Exit with code 2 when active selected waivers expire within this duration, for example 168h or 7d")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat, "format", "json", "Report format: json, junit, sarif, or markdown")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteOutput, "output", "", "Write the suite report to this path instead of stdout; use - for stdout")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile, "baseline", "", "Read a bundle-diff-suite baseline and mark matching blocked or warned findings as baselined")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile, "write-baseline", "", "Write current blocked and warned findings to a baseline file")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteWriteSuiteTemplateFile, "write-suite-template", "", "Write a starter assertion bundle-diff suite manifest to this path and exit; use - for stdout")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteTemplateStyle, "template-style", "governed", "Suite template style for --write-suite-template: minimal, governed, or migration")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplateFile, "write-ci-workflow-template", "", "Write a starter GitHub Actions workflow for this suite command to this path and exit; use - for stdout")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset, "ci-workflow-preset", "adoption", "CI preset for --write-ci-workflow-template: adoption or strict")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowInstallCommand, "ci-workflow-install-command", "", "Command block to embed in --write-ci-workflow-template before the generated workflow verifies iket is available")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase, "explain-case", "", "Explain one resolved suite case after defaults and suite profiles are applied without calling the gateway API")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection, "explain-selection", "", "Explain why one suite case is selected or skipped after filters without calling the gateway API")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile, "explain-profile", "", "Explain one resolved suite profile from the catalog without calling the gateway API")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset, "explain-ci-preset", "", "Explain CI preset defaults without loading a suite: strict or adoption")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures, "explain-gate-failures", false, "Emit structured gate failure remediation details as JSON or Markdown")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteListCases, "list-cases", false, "List resolved suite cases after filters and profile composition without calling the gateway API")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles, "list-suite-profiles", false, "List resolved suite profiles and catalog errors without calling the gateway API")
	suiteCmd.Flags().StringVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile, "write-effective-suite", "", "Write selected suite cases after defaults and suite profiles are resolved to a flattened YAML manifest; use - for stdout")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner, "require-owner", false, "Fail selected suite cases without an owner after defaults are applied")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag, "require-tag", false, "Fail selected suite cases without at least one tag after defaults are applied")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile, "require-suite-profile", false, "Fail selected suite cases without at least one resolved suite profile")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner, "require-suite-profile-owner", false, "Fail when any defined suite profile lacks a resolved owner after profile composition")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag, "require-suite-profile-tag", false, "Fail when any defined suite profile lacks at least one resolved tag after profile composition")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector, "require-suite-profile-selector", false, "Fail when any defined suite profile lacks at least one resolved diff_profile, bundle, or field")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly, "validate-only", false, "Validate suite manifest filters, metadata, selectors, and waivers without calling the gateway API")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI, "strict-ci", false, "Apply strict CI defaults for common suite governance gates while honoring explicitly supplied flag values")
	suiteCmd.Flags().BoolVar(&gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI, "adoption-ci", false, "Apply softer rollout CI defaults for selection, ownership, catalog, duplicate-name, stale-baseline, and waiver-expiry gates")
	gatewayCmd.AddCommand(suiteCmd)
}

func runLimitClassDigestAssertionBundleDiffSuiteWriteCIWorkflowTemplate(cmd *cobra.Command, path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("--write-ci-workflow-template requires a path or -")
	}
	if cmd != nil && cmd.Flags().Changed("template-style") {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --template-style")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteOutput) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --output")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --write-effective-suite")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --baseline")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --write-baseline")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-case")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-selection")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-profile")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset) != "" {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-ci-preset")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --explain-gate-failures")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteListCases {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --list-cases")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --list-suite-profiles")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteValidateOnly {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --validate-only")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --strict-ci")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI {
		return fmt.Errorf("--write-ci-workflow-template cannot be combined with --adoption-ci")
	}
	presetName, err := normalizeLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset(gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset)
	if err != nil {
		return err
	}
	suitePath := strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteFile)
	if suitePath == "" {
		suitePath = "bundle-diff-suite.yaml"
	}
	return writeLimitClassDigestAssertionBundleDiffSuiteCIWorkflowTemplate(path, presetName, suitePath, gatewayLimitClassDigestAssertionBundleDiffSuiteCIWorkflowInstallCommand)
}

func runLimitClassDigestAssertionBundleDiffSuiteExplainCIPreset(cmd *cobra.Command, presetName string) error {
	reportFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(gatewayLimitClassDigestAssertionBundleDiffSuiteReportFormat)
	if err != nil {
		return err
	}
	if reportFormat != "json" && reportFormat != "markdown" {
		return fmt.Errorf("--explain-ci-preset supports --format json or markdown")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --file")
	}
	if cmd != nil && cmd.Flags().Changed("template-style") {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --template-style")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteEffectiveSuiteFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --write-effective-suite")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteBaselineFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --baseline")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteWriteBaselineFile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --write-baseline")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainCase) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-case")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainSelection) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-selection")
	}
	if strings.TrimSpace(gatewayLimitClassDigestAssertionBundleDiffSuiteExplainProfile) != "" {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-profile")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteExplainGateFailures {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --explain-gate-failures")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteListCases {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --list-cases")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteListSuiteProfiles {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --list-suite-profiles")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --strict-ci")
	}
	if gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI {
		return fmt.Errorf("--explain-ci-preset cannot be combined with --adoption-ci")
	}
	explain, err := limitClassDigestAssertionBundleDiffSuiteExplainCIPreset(presetName)
	if err != nil {
		return err
	}
	out, err := formatLimitClassDigestAssertionBundleDiffSuiteCIPresetExplain(explain, reportFormat)
	if err != nil {
		return err
	}
	return emitLimitClassDigestAssertionBundleDiffSuiteReport(out, gatewayLimitClassDigestAssertionBundleDiffSuiteOutput)
}

func limitClassDigestAssertionBundleDiffSuiteExplainCIPreset(presetName string) (limitClassDigestAssertionBundleDiffSuiteCIPresetExplain, error) {
	switch strings.ToLower(strings.TrimSpace(presetName)) {
	case "strict", "strict-ci":
		return limitClassDigestAssertionBundleDiffSuiteCIPresetExplain{
			Name:                    "strict",
			Description:             "Mature blocking CI preset for fully governed bundle-diff suites.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--adoption-ci"},
			Defaults: []limitClassDigestAssertionBundleDiffSuiteCIPresetSetting{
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
				{Flag: "--require-suite-profile-selector", Value: true, Description: "Require reusable profiles to resolve selectors."},
			},
		}, nil
	case "adoption", "adoption-ci":
		return limitClassDigestAssertionBundleDiffSuiteCIPresetExplain{
			Name:                    "adoption",
			Description:             "Softer rollout CI preset for onboarding governance without forcing every budget to zero.",
			HonorsExplicitOverrides: true,
			MutuallyExclusive:       []string{"--strict-ci"},
			Defaults: []limitClassDigestAssertionBundleDiffSuiteCIPresetSetting{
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
				"--require-suite-profile-selector",
				"--min-suite-profile-coverage",
			},
		}, nil
	default:
		return limitClassDigestAssertionBundleDiffSuiteCIPresetExplain{}, fmt.Errorf("unsupported --explain-ci-preset %q; choose strict or adoption", strings.TrimSpace(presetName))
	}
}

func applyLimitClassDigestAssertionBundleDiffSuiteStrictCIDefaults(cmd *cobra.Command) {
	if !gatewayLimitClassDigestAssertionBundleDiffSuiteStrictCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if !flagChanged("min-selected") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected = 1
	}
	if !flagChanged("max-warnings") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWarnings = 0
	}
	if !flagChanged("max-waivers") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMaxWaivers = 0
	}
	if !flagChanged("max-skipped") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMaxSkipped = 0
	}
	if !flagChanged("min-suite-profile-coverage") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMinSuiteProfileCoverage = 100
	}
	if !flagChanged("fail-on-expired-waiver") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver = true
	}
	if !flagChanged("fail-on-waiver-expiring-within") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin = "7d"
	}
	if !flagChanged("fail-on-unused-suite-profile") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedSuiteProfile = true
	}
	if !flagChanged("fail-on-unused-baseline") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline = true
	}
	if !flagChanged("fail-on-suite-profile-error") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError = true
	}
	if !flagChanged("fail-on-duplicate-case-name") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName = true
	}
	if !flagChanged("require-owner") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner = true
	}
	if !flagChanged("require-tag") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag = true
	}
	if !flagChanged("require-suite-profile") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfile = true
	}
	if !flagChanged("require-suite-profile-owner") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileOwner = true
	}
	if !flagChanged("require-suite-profile-tag") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileTag = true
	}
	if !flagChanged("require-suite-profile-selector") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireSuiteProfileSelector = true
	}
}

func applyLimitClassDigestAssertionBundleDiffSuiteAdoptionCIDefaults(cmd *cobra.Command) {
	if !gatewayLimitClassDigestAssertionBundleDiffSuiteAdoptionCI {
		return
	}
	flagChanged := func(name string) bool {
		return cmd != nil && cmd.Flags().Changed(name)
	}
	if !flagChanged("min-selected") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteMinSelected = 1
	}
	if !flagChanged("fail-on-expired-waiver") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnExpiredWaiver = true
	}
	if !flagChanged("fail-on-waiver-expiring-within") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnWaiverExpiringWithin = "7d"
	}
	if !flagChanged("fail-on-unused-baseline") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnUnusedBaseline = true
	}
	if !flagChanged("fail-on-suite-profile-error") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnSuiteProfileError = true
	}
	if !flagChanged("fail-on-duplicate-case-name") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteFailOnDuplicateCaseName = true
	}
	if !flagChanged("require-owner") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireOwner = true
	}
	if !flagChanged("require-tag") {
		gatewayLimitClassDigestAssertionBundleDiffSuiteRequireTag = true
	}
}

func loadLimitClassDigestAssertionBundleDiffSuiteManifest(path string) (limitClassDigestAssertionBundleDiffSuiteManifest, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return limitClassDigestAssertionBundleDiffSuiteManifest{}, fmt.Errorf("failed to read limit-class-digest-assertion-bundle-diff suite: %w", err)
	}
	var manifest limitClassDigestAssertionBundleDiffSuiteManifest
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return limitClassDigestAssertionBundleDiffSuiteManifest{}, fmt.Errorf("failed to parse limit-class-digest-assertion-bundle-diff suite: %w", err)
	}
	if len(manifest.Cases) == 0 {
		return limitClassDigestAssertionBundleDiffSuiteManifest{}, fmt.Errorf("limit-class-digest-assertion-bundle-diff suite must define at least one case")
	}
	return manifest, nil
}

const limitClassDigestAssertionBundleDiffSuiteMinimalTemplate = `name: bundle-diff

defaults:
  diff_profiles: [policy]
  bundles: [core]
  fields: [assertToRules]

cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
`

const limitClassDigestAssertionBundleDiffSuiteGovernedTemplate = `name: prod-bundle-diff

defaults:
  suite_profiles: [prod-governance]
  severity: block
  fail_on_change: true

profiles:
  base-governance:
    owner: platform
    tags: [prod, governance]
    diff_profiles: [policy]
    bundles: [core]
    fields:
      - allowedChangedFields
      - assertToRules
      - assertToGroups

  prod-governance:
    suite_profiles: [base-governance]
    tags: [agent]
    severity: block

  adoption-warning:
    suite_profiles: [base-governance]
    tags: [adoption]
    severity: warn

cases:
  - name: audit-to-relaxed
    from_profile: audit
    to_profile: relaxed
    tags: [release-2026-05]

  - name: relaxed-to-next
    suite_profiles: [adoption-warning]
    from_profile: relaxed
    to_profile: relaxed-next
    waiver:
      until: "2026-06-30"
      reason: "Temporary adoption window while downstream teams review expected bundle drift."
      blocked_reasons:
        - unexpected_changed_fields
`

const limitClassDigestAssertionBundleDiffSuiteMigrationTemplate = `name: migration-bundle-diff

defaults:
  suite_profiles: [migration-adoption]
  severity: warn
  fail_on_change: false

profiles:
  base-migration:
    owner: platform
    tags: [migration, adoption]
    diff_profiles: [policy]
    bundles: [core]
    fields:
      - allowedChangedFields
      - assertToRules

  migration-adoption:
    suite_profiles: [base-migration]
    tags: [review]
    severity: warn

  migration-cutover:
    suite_profiles: [base-migration]
    tags: [cutover]
    severity: block
    fail_on_change: true

cases:
  - name: current-to-target-review
    from_profile: current-prod
    to_profile: target-prod
    waiver:
      until: "2026-06-30"
      reason: "Temporary migration review window while teams confirm expected bundle drift."
      blocked_reasons:
        - unexpected_changed_fields

  - name: target-cutover-gate
    suite_profiles: [migration-cutover]
    from_profile: target-prod
    to_profile: target-cutover
`

func limitClassDigestAssertionBundleDiffSuiteTemplateForStyle(style string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(style)) {
	case "", "governed", "governance", "default":
		return []byte(limitClassDigestAssertionBundleDiffSuiteGovernedTemplate), nil
	case "minimal", "basic":
		return []byte(limitClassDigestAssertionBundleDiffSuiteMinimalTemplate), nil
	case "migration", "adoption":
		return []byte(limitClassDigestAssertionBundleDiffSuiteMigrationTemplate), nil
	default:
		return nil, fmt.Errorf("unsupported --template-style %q; choose minimal, governed, or migration", style)
	}
}

func writeLimitClassDigestAssertionBundleDiffSuiteTemplate(path string, style string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("--write-suite-template requires a path or -")
	}
	data, err := limitClassDigestAssertionBundleDiffSuiteTemplateForStyle(style)
	if err != nil {
		return err
	}
	if trimmed == "-" {
		printResponse(data)
		return nil
	}
	if err := os.WriteFile(trimmed, data, 0o644); err != nil {
		return fmt.Errorf("failed to write limit-class-digest-assertion-bundle-diff-suite template: %w", err)
	}
	return nil
}

func normalizeLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset(presetName string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(presetName)) {
	case "", "adoption", "adoption-ci":
		return "adoption", nil
	case "strict", "strict-ci":
		return "strict", nil
	default:
		return "", fmt.Errorf("unsupported --ci-workflow-preset %q; choose adoption or strict", strings.TrimSpace(presetName))
	}
}

func writeLimitClassDigestAssertionBundleDiffSuiteCIWorkflowTemplate(path string, presetName string, suitePath string, installCommand string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("--write-ci-workflow-template requires a path or -")
	}
	data, err := formatLimitClassDigestAssertionBundleDiffSuiteCIWorkflowTemplate(presetName, suitePath, installCommand)
	if err != nil {
		return err
	}
	if trimmed == "-" {
		printResponse(data)
		return nil
	}
	if err := os.WriteFile(trimmed, data, 0o644); err != nil {
		return fmt.Errorf("failed to write limit-class-digest-assertion-bundle-diff-suite CI workflow template: %w", err)
	}
	return nil
}

func formatLimitClassDigestAssertionBundleDiffSuiteCIWorkflowTemplate(presetName string, suitePath string, installCommand string) ([]byte, error) {
	normalizedPreset, err := normalizeLimitClassDigestAssertionBundleDiffSuiteCIWorkflowPreset(presetName)
	if err != nil {
		return nil, err
	}
	trimmedSuitePath := strings.TrimSpace(suitePath)
	if trimmedSuitePath == "" {
		trimmedSuitePath = "bundle-diff-suite.yaml"
	}
	presetFlag := "--adoption-ci"
	if normalizedPreset == "strict" {
		presetFlag = "--strict-ci"
	}
	quotedSuitePath := limitClassDigestAssertionBundleDiffSuiteShellQuote(trimmedSuitePath)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Generated by: iket gateway limit-class-digest-assertion-bundle-diff-suite --write-ci-workflow-template\n")
	fmt.Fprintf(&builder, "name: Iket Bundle Diff Suite\n\n")
	fmt.Fprintf(&builder, "on:\n")
	fmt.Fprintf(&builder, "  pull_request:\n")
	fmt.Fprintf(&builder, "  push:\n")
	fmt.Fprintf(&builder, "    branches:\n")
	fmt.Fprintf(&builder, "      - main\n\n")
	fmt.Fprintf(&builder, "permissions:\n")
	fmt.Fprintf(&builder, "  contents: read\n")
	fmt.Fprintf(&builder, "  security-events: write\n\n")
	fmt.Fprintf(&builder, "jobs:\n")
	fmt.Fprintf(&builder, "  bundle-diff-suite:\n")
	fmt.Fprintf(&builder, "    name: Bundle diff suite (%s)\n", normalizedPreset)
	fmt.Fprintf(&builder, "    runs-on: ubuntu-latest\n")
	fmt.Fprintf(&builder, "    steps:\n")
	fmt.Fprintf(&builder, "      - name: Checkout\n")
	fmt.Fprintf(&builder, "        uses: actions/checkout@v4\n\n")
	fmt.Fprintf(&builder, "      - name: Install iket command\n")
	fmt.Fprintf(&builder, "        run: |\n")
	if strings.TrimSpace(installCommand) != "" {
		builder.WriteString(limitClassDigestAssertionBundleDiffSuiteIndentWorkflowRunBlock(installCommand))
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
	fmt.Fprintf(&builder, "          iket gateway limit-class-digest-assertion-bundle-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --explain-ci-preset %s \\\n", normalizedPreset)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-bundle-diff-ci-preset.md\n\n")
	fmt.Fprintf(&builder, "      - name: Validate suite\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway limit-class-digest-assertion-bundle-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            --validate-only \\\n")
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-bundle-diff-validation.md\n\n")
	fmt.Fprintf(&builder, "      - name: Run suite SARIF\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway limit-class-digest-assertion-bundle-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --format sarif \\\n")
	fmt.Fprintf(&builder, "            --output iket-bundle-diff.sarif\n\n")
	fmt.Fprintf(&builder, "      - name: Explain gate failures\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        continue-on-error: true\n")
	fmt.Fprintf(&builder, "        run: |\n")
	fmt.Fprintf(&builder, "          iket gateway limit-class-digest-assertion-bundle-diff-suite \\\n")
	fmt.Fprintf(&builder, "            --file %s \\\n", quotedSuitePath)
	fmt.Fprintf(&builder, "            %s \\\n", presetFlag)
	fmt.Fprintf(&builder, "            --explain-gate-failures \\\n")
	fmt.Fprintf(&builder, "            --format markdown \\\n")
	fmt.Fprintf(&builder, "            --output iket-bundle-diff-gates.md\n\n")
	fmt.Fprintf(&builder, "      - name: Upload reports\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        uses: actions/upload-artifact@v4\n")
	fmt.Fprintf(&builder, "        with:\n")
	fmt.Fprintf(&builder, "          name: iket-bundle-diff-suite\n")
	fmt.Fprintf(&builder, "          path: |\n")
	fmt.Fprintf(&builder, "            iket-bundle-diff-ci-preset.md\n")
	fmt.Fprintf(&builder, "            iket-bundle-diff-validation.md\n")
	fmt.Fprintf(&builder, "            iket-bundle-diff.sarif\n")
	fmt.Fprintf(&builder, "            iket-bundle-diff-gates.md\n\n")
	fmt.Fprintf(&builder, "      - name: Upload SARIF\n")
	fmt.Fprintf(&builder, "        if: always()\n")
	fmt.Fprintf(&builder, "        uses: github/codeql-action/upload-sarif@v3\n")
	fmt.Fprintf(&builder, "        with:\n")
	fmt.Fprintf(&builder, "          sarif_file: iket-bundle-diff.sarif\n")
	return []byte(builder.String()), nil
}

func limitClassDigestAssertionBundleDiffSuiteShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func limitClassDigestAssertionBundleDiffSuiteIndentWorkflowRunBlock(value string) string {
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

func writeLimitClassDigestAssertionBundleDiffSuiteEffectiveManifest(path string, manifest limitClassDigestAssertionBundleDiffSuiteManifest) error {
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
		return fmt.Errorf("failed to write effective limit-class-digest-assertion-bundle-diff suite: %w", err)
	}
	return nil
}

func doLimitClassDigestAssertionBundleDiffSuiteRequest(path string) ([]byte, int, error) {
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

func loadLimitClassDigestAssertionBundleDiffSuiteBaseline(path string) (limitClassDigestAssertionBundleDiffSuiteBaseline, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return limitClassDigestAssertionBundleDiffSuiteBaseline{}, fmt.Errorf("failed to read limit-class-digest-assertion-bundle-diff-suite baseline: %w", err)
	}
	var baseline limitClassDigestAssertionBundleDiffSuiteBaseline
	if err := yaml.Unmarshal(data, &baseline); err != nil {
		return limitClassDigestAssertionBundleDiffSuiteBaseline{}, fmt.Errorf("failed to parse limit-class-digest-assertion-bundle-diff-suite baseline: %w", err)
	}
	if baseline.Version != 0 && baseline.Version != 1 {
		return limitClassDigestAssertionBundleDiffSuiteBaseline{}, fmt.Errorf("unsupported limit-class-digest-assertion-bundle-diff-suite baseline version %d", baseline.Version)
	}
	return baseline, nil
}

func writeLimitClassDigestAssertionBundleDiffSuiteBaseline(path string, baseline limitClassDigestAssertionBundleDiffSuiteBaseline) error {
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if err := os.WriteFile(strings.TrimSpace(path), data, 0o644); err != nil {
		return fmt.Errorf("failed to write limit-class-digest-assertion-bundle-diff-suite baseline: %w", err)
	}
	return nil
}

func limitClassDigestAssertionBundleDiffSuiteBaselineFromReportAt(report limitClassDigestAssertionBundleDiffSuiteReport, now time.Time) limitClassDigestAssertionBundleDiffSuiteBaseline {
	baseline := limitClassDigestAssertionBundleDiffSuiteBaseline{
		Version:     1,
		Name:        strings.TrimSpace(report.Name),
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Cases:       []limitClassDigestAssertionBundleDiffSuiteBaselineCase{},
	}
	for _, caseReport := range report.Cases {
		status := limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport)
		if !limitClassDigestAssertionBundleDiffSuiteStatusBaselineEligible(status) {
			continue
		}
		fingerprint := caseReport.BaselineFingerprint
		if fingerprint == "" {
			fingerprint = limitClassDigestAssertionBundleDiffSuiteCaseBaselineFingerprint(caseReport)
		}
		baseline.Cases = append(baseline.Cases, limitClassDigestAssertionBundleDiffSuiteBaselineCase{
			Name:           limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
			Status:         status,
			Fingerprint:    fingerprint,
			Owner:          strings.TrimSpace(caseReport.Owner),
			Tags:           append([]string(nil), caseReport.Tags...),
			Severity:       strings.TrimSpace(caseReport.Severity),
			Path:           strings.TrimSpace(caseReport.Path),
			Reason:         strings.TrimSpace(caseReport.Reason),
			BlockedReasons: normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(caseReport.BlockedReasons),
		})
	}
	return baseline
}

func limitClassDigestAssertionBundleDiffSuiteEffectiveManifestFromReport(report limitClassDigestAssertionBundleDiffSuiteReport) limitClassDigestAssertionBundleDiffSuiteManifest {
	manifest := limitClassDigestAssertionBundleDiffSuiteManifest{
		Name:  strings.TrimSpace(report.Name),
		Cases: []limitClassDigestAssertionBundleDiffSuiteCase{},
	}
	for _, caseReport := range report.Cases {
		if caseReport.Status == "skipped" {
			continue
		}
		manifest.Cases = append(manifest.Cases, limitClassDigestAssertionBundleDiffSuiteEffectiveCaseFromReport(caseReport))
	}
	return manifest
}

func limitClassDigestAssertionBundleDiffSuiteEffectiveCaseFromReport(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) limitClassDigestAssertionBundleDiffSuiteCase {
	effectiveCase := limitClassDigestAssertionBundleDiffSuiteCase{
		Name:         limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
		Owner:        strings.TrimSpace(caseReport.Owner),
		Tags:         limitClassDigestAssertionBundleDiffSuiteStringList(append([]string(nil), caseReport.Tags...)),
		Severity:     strings.TrimSpace(caseReport.Severity),
		FromProfile:  strings.TrimSpace(caseReport.FromProfile),
		ToProfile:    strings.TrimSpace(caseReport.ToProfile),
		DiffProfiles: limitClassDigestAssertionBundleDiffSuiteStringList(append([]string(nil), caseReport.DiffProfiles...)),
		Bundles:      limitClassDigestAssertionBundleDiffSuiteStringList(append([]string(nil), caseReport.Bundles...)),
		Fields:       limitClassDigestAssertionBundleDiffSuiteStringList(append([]string(nil), caseReport.Fields...)),
	}
	if caseReport.FailOnChange != nil {
		failOnChange := *caseReport.FailOnChange
		effectiveCase.FailOnChange = &failOnChange
	}
	if caseReport.Waiver != nil {
		effectiveCase.Waiver = limitClassDigestAssertionBundleDiffSuiteWaiver{
			Until:          strings.TrimSpace(caseReport.Waiver.Until),
			Reason:         strings.TrimSpace(caseReport.Waiver.Reason),
			BlockedReasons: limitClassDigestAssertionBundleDiffSuiteStringList(append([]string(nil), caseReport.Waiver.BlockedReasons...)),
		}
	}
	return effectiveCase
}

func runLimitClassDigestAssertionBundleDiffSuite(manifest limitClassDigestAssertionBundleDiffSuiteManifest, request limitClassDigestAssertionBundleDiffSuiteRequester) limitClassDigestAssertionBundleDiffSuiteReport {
	return runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest, request, limitClassDigestAssertionBundleDiffSuiteOptions{})
}

func runLimitClassDigestAssertionBundleDiffSuiteWithOptions(manifest limitClassDigestAssertionBundleDiffSuiteManifest, request limitClassDigestAssertionBundleDiffSuiteRequester, options limitClassDigestAssertionBundleDiffSuiteOptions) limitClassDigestAssertionBundleDiffSuiteReport {
	now := options.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report := limitClassDigestAssertionBundleDiffSuiteReport{
		Name:                        strings.TrimSpace(manifest.Name),
		Total:                       len(manifest.Cases),
		MinSelected:                 options.MinSelected,
		FailOnWarning:               options.FailOnWarning,
		FailOnSkipped:               options.FailOnSkipped,
		FailOnExpiredWaiver:         options.FailOnExpiredWaiver,
		FailOnUnusedSuiteProfile:    options.FailOnUnusedSuiteProfile,
		FailOnUnusedBaseline:        options.FailOnUnusedBaseline,
		FailOnSuiteProfileError:     options.FailOnSuiteProfileError,
		FailOnDuplicateCaseName:     options.FailOnDuplicateCaseName,
		RequireOwner:                options.RequireOwner,
		RequireTag:                  options.RequireTag,
		RequireSuiteProfile:         options.RequireSuiteProfile,
		RequireSuiteProfileOwner:    options.RequireSuiteProfileOwner,
		RequireSuiteProfileTag:      options.RequireSuiteProfileTag,
		RequireSuiteProfileSelector: options.RequireSuiteProfileSelector,
		ValidationOnly:              options.ValidateOnly,
		StrictCI:                    options.StrictCI,
		AdoptionCI:                  options.AdoptionCI,
		DefinedSuiteProfiles:        limitClassDigestAssertionBundleDiffSuiteDefinedProfileNames(manifest.Profiles),
		SuiteProfileCatalog:         limitClassDigestAssertionBundleDiffSuiteProfileCatalogEntries(manifest.Profiles, options),
		Cases:                       make([]limitClassDigestAssertionBundleDiffSuiteCaseReport, 0, len(manifest.Cases)),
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
	if options.ValidateOnly || options.FailOnSuiteProfileError || options.RequireSuiteProfileOwner || options.RequireSuiteProfileTag || options.RequireSuiteProfileSelector {
		report.SuiteProfileErrors = limitClassDigestAssertionBundleDiffSuiteProfileCatalogErrors(manifest.Profiles, options)
		report.SuiteProfileErrorCount = len(report.SuiteProfileErrors)
		report.Errors += report.SuiteProfileErrorCount
	}
	for index, suiteCase := range manifest.Cases {
		resolvedCase, profileErrors := resolveLimitClassDigestAssertionBundleDiffSuiteCase(manifest, suiteCase)
		if included, reason := limitClassDigestAssertionBundleDiffSuiteCaseIncluded(resolvedCase, options); !included {
			report.Skipped++
			report.Cases = append(report.Cases, skippedLimitClassDigestAssertionBundleDiffSuiteCaseReport(index, resolvedCase, reason))
			continue
		}
		report.Selected++
		caseReport := baseLimitClassDigestAssertionBundleDiffSuiteCaseReport(index, resolvedCase)
		if len(profileErrors) > 0 {
			caseReport.Status = "error"
			caseReport.Error = strings.Join(profileErrors, ",")
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if metadataErrors := limitClassDigestAssertionBundleDiffSuiteCaseMetadataErrors(resolvedCase, options); len(metadataErrors) > 0 {
			caseReport.Status = "error"
			caseReport.Error = "suite case metadata validation failed"
			caseReport.MetadataErrors = append([]string(nil), metadataErrors...)
			report.Errors++
			report.MetadataErrors += len(metadataErrors)
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if err := validateLimitClassDigestAssertionBundleDiffSuiteCase(resolvedCase); err != nil {
			caseReport.Status = "error"
			caseReport.Error = err.Error()
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		path := limitClassDigestAssertionBundleDiffSuiteCasePath(resolvedCase)
		caseReport.Path = path
		caseReport, err := validateLimitClassDigestAssertionBundleDiffSuiteWaiver(caseReport, resolvedCase, now, options.FailOnWaiverExpiringWithin)
		if err != nil {
			caseReport.Status = "error"
			caseReport.Error = err.Error()
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if options.ValidateOnly {
			caseReport.Status = "validated"
			report.Validated++
			if caseReport.WaiverExpired {
				report.ExpiredWaivers++
			}
			if caseReport.WaiverExpiring {
				report.ExpiringWaivers++
			}
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		body, statusCode, err := request(path)
		caseReport.HTTPStatus = statusCode
		if err != nil {
			caseReport.Status = "error"
			caseReport.Error = err.Error()
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		if statusCode >= http.StatusBadRequest {
			caseReport.Status = "error"
			caseReport.Error = fmt.Sprintf("API error (%d): %s", statusCode, string(body))
			report.Errors++
			report.Cases = append(report.Cases, caseReport)
			continue
		}
		caseReport = evaluateLimitClassDigestAssertionBundleDiffSuiteResponse(caseReport, resolvedCase, body)
		caseReport = applyLimitClassDigestAssertionBundleDiffSuiteWaiver(caseReport, resolvedCase)
		baselineMatched := false
		baselineMiss := false
		caseReport, baselineMatched, baselineMiss = applyLimitClassDigestAssertionBundleDiffSuiteBaseline(caseReport, options.Baseline)
		if baselineMatched {
			report.Baselined++
		}
		if baselineMiss {
			report.BaselineMisses++
		}
		switch caseReport.Status {
		case "passed":
			report.Passed++
		case "blocked":
			report.Blocked++
		case "warned":
			report.Warned++
		case "waived":
			report.Waived++
		case "baselined":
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
	report.SuiteProfileSummary = buildLimitClassDigestAssertionBundleDiffSuiteProfileSummary(report.Cases)
	report.StatusSummary = buildLimitClassDigestAssertionBundleDiffSuiteStatusSummary(report.Cases)
	report.UnusedBaselineCases = limitClassDigestAssertionBundleDiffSuiteUnusedBaselineCases(options.Baseline, report.Cases)
	report.UnusedBaselineCount = len(report.UnusedBaselineCases)
	report.WaiverSummary = buildLimitClassDigestAssertionBundleDiffSuiteWaiverSummary(report.Cases)
	report.BaselineSummary = buildLimitClassDigestAssertionBundleDiffSuiteBaselineSummary(report.Cases, report.BaselineApplied)
	report.ReasonSummary = buildLimitClassDigestAssertionBundleDiffSuiteReasonSummary(report.Cases)
	report.OwnerSummary = buildLimitClassDigestAssertionBundleDiffSuiteOwnerSummary(report.Cases)
	report.TagSummary = buildLimitClassDigestAssertionBundleDiffSuiteTagSummary(report.Cases)
	report.SeveritySummary = buildLimitClassDigestAssertionBundleDiffSuiteSeveritySummary(report.Cases)
	report.UnusedSuiteProfiles = limitClassDigestAssertionBundleDiffSuiteUnusedProfileNames(report.DefinedSuiteProfiles, report.SuiteProfileSummary)
	report.SuiteProfileCatalog = limitClassDigestAssertionBundleDiffSuiteProfileCatalogWithCaseUsage(report.SuiteProfileCatalog, report.Cases)
	report.DuplicateCaseNameDetails = limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameDetails(report.Cases)
	report.DuplicateCaseCount = limitClassDigestAssertionBundleDiffSuiteDuplicateCaseCount(report.DuplicateCaseNameDetails)
	report.DuplicateCaseNames = limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNamesFromDetails(report.DuplicateCaseNameDetails)
	report.DuplicateCaseNameCount = len(report.DuplicateCaseNames)
	report.UnprofiledCases = limitClassDigestAssertionBundleDiffSuiteUnprofiledCaseNames(report.Cases)
	report.UnprofiledSelectedCaseNames = limitClassDigestAssertionBundleDiffSuiteUnprofiledSelectedCaseNames(report.Cases)
	report.ProfiledSelectedCases, report.UnprofiledSelectedCases, report.SuiteProfileCoveragePercent = limitClassDigestAssertionBundleDiffSuiteProfileCoverage(report.Cases)
	report.GateFailures = limitClassDigestAssertionBundleDiffSuiteGateFailures(report)
	return report
}

func buildLimitClassDigestAssertionBundleDiffSuiteOwnerSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteOwnerSummary {
	if len(cases) == 0 {
		return nil
	}
	const unowned = "(unowned)"
	byOwner := map[string]*limitClassDigestAssertionBundleDiffSuiteOwnerSummary{}
	for _, caseReport := range cases {
		owner := strings.TrimSpace(caseReport.Owner)
		if owner == "" {
			owner = unowned
		}
		summary := byOwner[owner]
		if summary == nil {
			summary = &limitClassDigestAssertionBundleDiffSuiteOwnerSummary{Owner: owner}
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
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteOwnerSummary, 0, len(owners))
	for _, owner := range owners {
		summaries = append(summaries, *byOwner[owner])
	}
	return summaries
}

func buildLimitClassDigestAssertionBundleDiffSuiteTagSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteTagSummary {
	if len(cases) == 0 {
		return nil
	}
	const untagged = "(untagged)"
	byTag := map[string]*limitClassDigestAssertionBundleDiffSuiteTagSummary{}
	for _, caseReport := range cases {
		tags := normalizedLimitClassDigestAssertionBundleDiffSuiteTags(caseReport.Tags)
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
				summary = &limitClassDigestAssertionBundleDiffSuiteTagSummary{Tag: tag}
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
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteTagSummary, 0, len(tags))
	for _, tag := range tags {
		summaries = append(summaries, *byTag[tag])
	}
	return summaries
}

func buildLimitClassDigestAssertionBundleDiffSuiteStatusSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteStatusSummary {
	if len(cases) == 0 {
		return nil
	}
	const unknown = "(unknown)"
	byStatus := map[string]*limitClassDigestAssertionBundleDiffSuiteStatusSummary{}
	for _, caseReport := range cases {
		status := strings.TrimSpace(caseReport.Status)
		if status == "" {
			status = unknown
		}
		key := strings.ToLower(status)
		summary := byStatus[key]
		if summary == nil {
			summary = &limitClassDigestAssertionBundleDiffSuiteStatusSummary{Status: status}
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
		leftRank := limitClassDigestAssertionBundleDiffSuiteStatusSummaryRank(statuses[i])
		rightRank := limitClassDigestAssertionBundleDiffSuiteStatusSummaryRank(statuses[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return statuses[i] < statuses[j]
	})
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteStatusSummary, 0, len(statuses))
	for _, status := range statuses {
		summaries = append(summaries, *byStatus[status])
	}
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteStatusSummaryRank(status string) int {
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

func buildLimitClassDigestAssertionBundleDiffSuiteWaiverSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteWaiverSummary {
	if len(cases) == 0 {
		return nil
	}
	byState := map[string]*limitClassDigestAssertionBundleDiffSuiteWaiverSummary{}
	for _, caseReport := range cases {
		state := limitClassDigestAssertionBundleDiffSuiteWaiverSummaryState(caseReport)
		summary := byState[state]
		if summary == nil {
			summary = &limitClassDigestAssertionBundleDiffSuiteWaiverSummary{State: state}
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
		leftRank := limitClassDigestAssertionBundleDiffSuiteWaiverSummaryRank(states[i])
		rightRank := limitClassDigestAssertionBundleDiffSuiteWaiverSummaryRank(states[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return states[i] < states[j]
	})
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteWaiverSummary, 0, len(states))
	for _, state := range states {
		summaries = append(summaries, *byState[state])
	}
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteWaiverSummaryState(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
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

func limitClassDigestAssertionBundleDiffSuiteWaiverSummaryRank(state string) int {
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

func buildLimitClassDigestAssertionBundleDiffSuiteBaselineSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport, baselineApplied bool) []limitClassDigestAssertionBundleDiffSuiteBaselineSummary {
	if len(cases) == 0 || !baselineApplied {
		return nil
	}
	byState := map[string]*limitClassDigestAssertionBundleDiffSuiteBaselineSummary{}
	for _, caseReport := range cases {
		state := limitClassDigestAssertionBundleDiffSuiteBaselineSummaryState(caseReport, baselineApplied)
		summary := byState[state]
		if summary == nil {
			summary = &limitClassDigestAssertionBundleDiffSuiteBaselineSummary{State: state}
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
		leftRank := limitClassDigestAssertionBundleDiffSuiteBaselineSummaryRank(states[i])
		rightRank := limitClassDigestAssertionBundleDiffSuiteBaselineSummaryRank(states[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return states[i] < states[j]
	})
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteBaselineSummary, 0, len(states))
	for _, state := range states {
		summaries = append(summaries, *byState[state])
	}
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteBaselineSummaryState(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, baselineApplied bool) string {
	if caseReport.BaselineMatched {
		return "matched"
	}
	if baselineApplied && limitClassDigestAssertionBundleDiffSuiteStatusBaselineEligible(limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport)) && strings.TrimSpace(caseReport.BaselineFingerprint) != "" {
		return "miss"
	}
	return "none"
}

func limitClassDigestAssertionBundleDiffSuiteBaselineSummaryRank(state string) int {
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

func buildLimitClassDigestAssertionBundleDiffSuiteReasonSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteReasonSummary {
	if len(cases) == 0 {
		return nil
	}
	byReason := map[string]*limitClassDigestAssertionBundleDiffSuiteReasonSummary{}
	for _, caseReport := range cases {
		for _, reason := range limitClassDigestAssertionBundleDiffSuiteReasonSummaryReasons(caseReport) {
			summary := byReason[reason]
			if summary == nil {
				summary = &limitClassDigestAssertionBundleDiffSuiteReasonSummary{Reason: reason}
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
		leftRank := limitClassDigestAssertionBundleDiffSuiteReasonSummaryRank(reasons[i])
		rightRank := limitClassDigestAssertionBundleDiffSuiteReasonSummaryRank(reasons[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return reasons[i] < reasons[j]
	})
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteReasonSummary, 0, len(reasons))
	for _, reason := range reasons {
		summaries = append(summaries, *byReason[reason])
	}
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteReasonSummaryReasons(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) []string {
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
	for _, blockedReason := range normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(caseReport.BlockedReasons) {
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

func limitClassDigestAssertionBundleDiffSuiteReasonSummaryRank(reason string) int {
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

func buildLimitClassDigestAssertionBundleDiffSuiteSeveritySummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteSeveritySummary {
	if len(cases) == 0 {
		return nil
	}
	const unspecified = "(unspecified)"
	bySeverity := map[string]*limitClassDigestAssertionBundleDiffSuiteSeveritySummary{}
	for _, caseReport := range cases {
		severity := strings.TrimSpace(caseReport.Severity)
		if severity == "" {
			severity = unspecified
		}
		key := strings.ToLower(severity)
		summary := bySeverity[key]
		if summary == nil {
			summary = &limitClassDigestAssertionBundleDiffSuiteSeveritySummary{Severity: severity}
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
		leftRank := limitClassDigestAssertionBundleDiffSuiteSeveritySummaryRank(severities[i])
		rightRank := limitClassDigestAssertionBundleDiffSuiteSeveritySummaryRank(severities[j])
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return severities[i] < severities[j]
	})
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteSeveritySummary, 0, len(severities))
	for _, severity := range severities {
		summaries = append(summaries, *bySeverity[severity])
	}
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteSeveritySummaryRank(severity string) int {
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

func buildLimitClassDigestAssertionBundleDiffSuiteProfileSummary(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteProfileSummary {
	byName := map[string]*limitClassDigestAssertionBundleDiffSuiteProfileSummary{}
	for _, caseReport := range cases {
		for _, profileName := range normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.SuiteProfiles) {
			key := strings.ToLower(strings.TrimSpace(profileName))
			if key == "" {
				continue
			}
			summary, ok := byName[key]
			if !ok {
				summary = &limitClassDigestAssertionBundleDiffSuiteProfileSummary{Name: strings.TrimSpace(profileName)}
				byName[key] = summary
			}
			summary.Total++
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
	summaries := make([]limitClassDigestAssertionBundleDiffSuiteProfileSummary, 0, len(byName))
	for _, summary := range byName {
		summaries = append(summaries, *summary)
	}
	sort.Slice(summaries, func(i, j int) bool {
		return strings.ToLower(summaries[i].Name) < strings.ToLower(summaries[j].Name)
	})
	return summaries
}

func limitClassDigestAssertionBundleDiffSuiteDefinedProfileNames(profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase) []string {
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

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogEntries(profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase, options limitClassDigestAssertionBundleDiffSuiteOptions) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
	entries := make([]limitClassDigestAssertionBundleDiffSuiteProfileCatalog, 0, len(profiles))
	for _, name := range limitClassDigestAssertionBundleDiffSuiteDefinedProfileNames(profiles) {
		profile, _ := limitClassDigestAssertionBundleDiffSuiteProfileByName(profiles, name)
		resolvedProfile, resolvedProfiles, profileErrors := mergeLimitClassDigestAssertionBundleDiffSuiteProfile(limitClassDigestAssertionBundleDiffSuiteCase{}, profiles, name, nil, nil, nil)
		profileErrors = append(profileErrors, limitClassDigestAssertionBundleDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
		entry := limitClassDigestAssertionBundleDiffSuiteProfileCatalog{
			Name:                  name,
			Owner:                 strings.TrimSpace(resolvedProfile.Owner),
			Tags:                  normalizedLimitClassDigestAssertionBundleDiffSuiteTags([]string(resolvedProfile.Tags)),
			Severity:              strings.TrimSpace(resolvedProfile.Severity),
			SuiteProfiles:         normalizedLimitClassDigestAssertionBundleDiffSuiteList(profile.normalizedSuiteProfiles()),
			ResolvedSuiteProfiles: normalizedLimitClassDigestAssertionBundleDiffSuiteList(resolvedProfiles),
			DiffProfiles:          limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(resolvedProfile),
			Bundles:               limitClassDigestAssertionBundleDiffSuiteSelectedBundles(resolvedProfile),
			Fields:                limitClassDigestAssertionBundleDiffSuiteSelectedFields(resolvedProfile),
			Errors:                uniqueSortedLimitClassDigestAssertionBundleDiffSuiteErrors(profileErrors),
		}
		if resolvedProfile.FailOnChange != nil {
			failOnChange := *resolvedProfile.FailOnChange
			entry.FailOnChange = &failOnChange
		}
		entries = append(entries, entry)
	}
	return entries
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogWithCaseUsage(catalog []limitClassDigestAssertionBundleDiffSuiteProfileCatalog, cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
	if len(catalog) == 0 || len(cases) == 0 {
		return catalog
	}
	result := append([]limitClassDigestAssertionBundleDiffSuiteProfileCatalog(nil), catalog...)
	indexByName := map[string]int{}
	for index, entry := range result {
		indexByName[strings.ToLower(strings.TrimSpace(entry.Name))] = index
	}
	for _, caseReport := range cases {
		caseName := limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport)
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
			result[index].CaseNames = appendLimitClassDigestAssertionBundleDiffSuiteProfileNames(result[index].CaseNames, caseName)
			if caseReport.Status != "skipped" {
				result[index].SelectedCaseNames = appendLimitClassDigestAssertionBundleDiffSuiteProfileNames(result[index].SelectedCaseNames, caseName)
			}
		}
	}
	for index := range result {
		result[index].CaseCount = len(result[index].CaseNames)
		result[index].SelectedCaseCount = len(result[index].SelectedCaseNames)
	}
	return result
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogErrors(profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase, options limitClassDigestAssertionBundleDiffSuiteOptions) []string {
	errors := []string{}
	for name := range profiles {
		if strings.TrimSpace(name) == "" {
			errors = append(errors, "empty_suite_profile_name")
		}
	}
	errors = append(errors, limitClassDigestAssertionBundleDiffSuiteDuplicateProfileNameErrors(profiles)...)
	for _, name := range limitClassDigestAssertionBundleDiffSuiteDefinedProfileNames(profiles) {
		resolvedProfile, _, profileErrors := mergeLimitClassDigestAssertionBundleDiffSuiteProfile(limitClassDigestAssertionBundleDiffSuiteCase{}, profiles, name, nil, nil, nil)
		profileErrors = append(profileErrors, limitClassDigestAssertionBundleDiffSuiteProfileMetadataErrors(resolvedProfile, options)...)
		for _, profileError := range profileErrors {
			errors = append(errors, "suite_profile:"+name+":"+profileError)
		}
	}
	return uniqueSortedLimitClassDigestAssertionBundleDiffSuiteErrors(errors)
}

func limitClassDigestAssertionBundleDiffSuiteProfileMetadataErrors(profile limitClassDigestAssertionBundleDiffSuiteCase, options limitClassDigestAssertionBundleDiffSuiteOptions) []string {
	metadataErrors := []string{}
	if options.RequireSuiteProfileOwner && strings.TrimSpace(profile.Owner) == "" {
		metadataErrors = append(metadataErrors, "owner_required")
	}
	if options.RequireSuiteProfileTag && len(normalizedLimitClassDigestAssertionBundleDiffSuiteTags([]string(profile.Tags))) == 0 {
		metadataErrors = append(metadataErrors, "tag_required")
	}
	if options.RequireSuiteProfileSelector && len(limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(profile)) == 0 && len(limitClassDigestAssertionBundleDiffSuiteSelectedBundles(profile)) == 0 && len(limitClassDigestAssertionBundleDiffSuiteSelectedFields(profile)) == 0 {
		metadataErrors = append(metadataErrors, "selector_required")
	}
	return metadataErrors
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateProfileNameErrors(profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase) []string {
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

func uniqueSortedLimitClassDigestAssertionBundleDiffSuiteErrors(errors []string) []string {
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

func limitClassDigestAssertionBundleDiffSuiteUnusedProfileNames(defined []string, summaries []limitClassDigestAssertionBundleDiffSuiteProfileSummary) []string {
	used := map[string]struct{}{}
	for _, summary := range summaries {
		name := strings.TrimSpace(summary.Name)
		if name != "" {
			used[strings.ToLower(name)] = struct{}{}
		}
	}
	unused := []string{}
	for _, name := range defined {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		if _, ok := used[strings.ToLower(trimmed)]; !ok {
			unused = append(unused, trimmed)
		}
	}
	sort.Slice(unused, func(i, j int) bool {
		return strings.ToLower(unused[i]) < strings.ToLower(unused[j])
	})
	return unused
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameDetails(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteDuplicateName {
	counts := map[string]int{}
	displayNames := map[string]string{}
	for _, caseReport := range cases {
		name := limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport)
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		counts[key]++
		if _, ok := displayNames[key]; !ok {
			displayNames[key] = strings.TrimSpace(name)
		}
	}
	duplicates := []limitClassDigestAssertionBundleDiffSuiteDuplicateName{}
	for key, count := range counts {
		if count > 1 {
			duplicates = append(duplicates, limitClassDigestAssertionBundleDiffSuiteDuplicateName{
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

func limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNames(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []string {
	return limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNamesFromDetails(limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameDetails(cases))
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNamesFromDetails(details []limitClassDigestAssertionBundleDiffSuiteDuplicateName) []string {
	names := make([]string, 0, len(details))
	for _, detail := range details {
		names = append(names, detail.Name)
	}
	return names
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateCaseCount(details []limitClassDigestAssertionBundleDiffSuiteDuplicateName) int {
	count := 0
	for _, detail := range details {
		count += detail.Cases
	}
	return count
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateNameDetailsText(details []limitClassDigestAssertionBundleDiffSuiteDuplicateName) string {
	parts := make([]string, 0, len(details))
	for _, detail := range details {
		parts = append(parts, fmt.Sprintf("%s=%d", detail.Name, detail.Cases))
	}
	return strings.Join(parts, ", ")
}

func limitClassDigestAssertionBundleDiffSuiteUnprofiledCaseNames(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []string {
	names := []string{}
	for _, caseReport := range cases {
		if len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.SuiteProfiles)) > 0 {
			continue
		}
		names = append(names, limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport))
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	return names
}

func limitClassDigestAssertionBundleDiffSuiteUnprofiledSelectedCaseNames(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []string {
	names := []string{}
	for _, caseReport := range cases {
		if caseReport.Status == "skipped" || len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.SuiteProfiles)) > 0 {
			continue
		}
		names = append(names, limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport))
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	return names
}

func limitClassDigestAssertionBundleDiffSuiteProfileCoverage(cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) (int, int, float64) {
	profiled := 0
	unprofiled := 0
	for _, caseReport := range cases {
		if caseReport.Status == "skipped" {
			continue
		}
		if len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.SuiteProfiles)) > 0 {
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

func resolveLimitClassDigestAssertionBundleDiffSuiteCase(manifest limitClassDigestAssertionBundleDiffSuiteManifest, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) (limitClassDigestAssertionBundleDiffSuiteCase, []string) {
	resolved := limitClassDigestAssertionBundleDiffSuiteCase{}
	profileErrors := []string{}
	appliedProfiles := []string{}
	resolved, appliedProfiles, profileErrors = mergeLimitClassDigestAssertionBundleDiffSuiteProfiles(resolved, manifest.Profiles, manifest.Defaults.normalizedSuiteProfiles(), appliedProfiles, nil, nil)
	resolved = mergeLimitClassDigestAssertionBundleDiffSuiteCase(resolved, manifest.Defaults)
	resolved, appliedProfiles, profileErrors = mergeLimitClassDigestAssertionBundleDiffSuiteProfiles(resolved, manifest.Profiles, suiteCase.normalizedSuiteProfiles(), appliedProfiles, profileErrors, nil)
	resolved = mergeLimitClassDigestAssertionBundleDiffSuiteCase(resolved, suiteCase)
	resolved.SuiteProfiles = nil
	resolved.SuiteProfile = nil
	resolved.AppliedSuiteProfiles = appliedProfiles
	return resolved, profileErrors
}

func mergeLimitClassDigestAssertionBundleDiffSuiteProfiles(base limitClassDigestAssertionBundleDiffSuiteCase, profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase, profileNames []string, appliedProfiles []string, profileErrors []string, stack []string) (limitClassDigestAssertionBundleDiffSuiteCase, []string, []string) {
	for _, profileName := range profileNames {
		base, appliedProfiles, profileErrors = mergeLimitClassDigestAssertionBundleDiffSuiteProfile(base, profiles, profileName, appliedProfiles, profileErrors, stack)
	}
	return base, appliedProfiles, profileErrors
}

func mergeLimitClassDigestAssertionBundleDiffSuiteProfile(base limitClassDigestAssertionBundleDiffSuiteCase, profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase, profileName string, appliedProfiles []string, profileErrors []string, stack []string) (limitClassDigestAssertionBundleDiffSuiteCase, []string, []string) {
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
	profile, ok := limitClassDigestAssertionBundleDiffSuiteProfileByName(profiles, trimmed)
	if !ok {
		return base, appliedProfiles, append(profileErrors, "unknown_suite_profile:"+trimmed)
	}
	nextStack := append(append([]string(nil), stack...), trimmed)
	base, appliedProfiles, profileErrors = mergeLimitClassDigestAssertionBundleDiffSuiteProfiles(base, profiles, profile.normalizedSuiteProfiles(), appliedProfiles, profileErrors, nextStack)
	profile.Name = ""
	profile.SuiteProfiles = nil
	profile.SuiteProfile = nil
	base = mergeLimitClassDigestAssertionBundleDiffSuiteCase(base, profile)
	appliedProfiles = appendLimitClassDigestAssertionBundleDiffSuiteProfileNames(appliedProfiles, trimmed)
	return base, appliedProfiles, profileErrors
}

func limitClassDigestAssertionBundleDiffSuiteProfileByName(profiles map[string]limitClassDigestAssertionBundleDiffSuiteCase, profileName string) (limitClassDigestAssertionBundleDiffSuiteCase, bool) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return limitClassDigestAssertionBundleDiffSuiteCase{}, false
	}
	if profile, ok := profiles[trimmed]; ok {
		return profile, true
	}
	for name, profile := range profiles {
		if strings.EqualFold(strings.TrimSpace(name), trimmed) {
			return profile, true
		}
	}
	return limitClassDigestAssertionBundleDiffSuiteCase{}, false
}

func mergeLimitClassDigestAssertionBundleDiffSuiteCase(defaults, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) limitClassDigestAssertionBundleDiffSuiteCase {
	merged := defaults
	if strings.TrimSpace(suiteCase.Name) != "" {
		merged.Name = suiteCase.Name
	}
	if strings.TrimSpace(suiteCase.Owner) != "" {
		merged.Owner = suiteCase.Owner
	}
	merged.Tags = limitClassDigestAssertionBundleDiffSuiteStringList(limitClassDigestAssertionBundleDiffSuiteMergeLists(defaults.Tags, defaults.Tag, suiteCase.Tags, suiteCase.Tag))
	merged.Tag = nil
	if strings.TrimSpace(suiteCase.Severity) != "" {
		merged.Severity = suiteCase.Severity
	}
	if len(suiteCase.normalizedSuiteProfiles()) > 0 {
		merged.SuiteProfiles = suiteCase.SuiteProfiles
		merged.SuiteProfile = suiteCase.SuiteProfile
	}
	if strings.TrimSpace(suiteCase.FromProfile) != "" {
		merged.FromProfile = suiteCase.FromProfile
	}
	if strings.TrimSpace(suiteCase.ToProfile) != "" {
		merged.ToProfile = suiteCase.ToProfile
	}
	merged.DiffProfiles = limitClassDigestAssertionBundleDiffSuiteStringList(limitClassDigestAssertionBundleDiffSuiteMergeLists(defaults.DiffProfiles, defaults.DiffProfile, suiteCase.DiffProfiles, suiteCase.DiffProfile))
	merged.DiffProfile = nil
	merged.Bundles = limitClassDigestAssertionBundleDiffSuiteStringList(limitClassDigestAssertionBundleDiffSuiteMergeLists(defaults.Bundles, defaults.Bundle, suiteCase.Bundles, suiteCase.Bundle))
	merged.Bundle = nil
	merged.Fields = limitClassDigestAssertionBundleDiffSuiteStringList(limitClassDigestAssertionBundleDiffSuiteMergeLists(defaults.Fields, defaults.Field, suiteCase.Fields, suiteCase.Field))
	merged.Field = nil
	if suiteCase.FailOnChange != nil {
		failOnChange := *suiteCase.FailOnChange
		merged.FailOnChange = &failOnChange
	} else if defaults.FailOnChange != nil {
		failOnChange := *defaults.FailOnChange
		merged.FailOnChange = &failOnChange
	}
	merged.Waiver = mergeLimitClassDigestAssertionBundleDiffSuiteWaiver(defaults.effectiveWaiver(), suiteCase.effectiveWaiver())
	merged.WaiverUntil = ""
	merged.WaiverReason = ""
	merged.WaiverBlockedReasons = nil
	return merged
}

func appendLimitClassDigestAssertionBundleDiffSuiteProfileNames(base []string, profileNames ...string) []string {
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

func mergeLimitClassDigestAssertionBundleDiffSuiteWaiver(defaults, override limitClassDigestAssertionBundleDiffSuiteWaiver) limitClassDigestAssertionBundleDiffSuiteWaiver {
	merged := defaults
	if strings.TrimSpace(override.Until) != "" {
		merged.Until = override.Until
	}
	if strings.TrimSpace(override.Reason) != "" {
		merged.Reason = override.Reason
	}
	if len(override.BlockedReasons) > 0 {
		merged.BlockedReasons = limitClassDigestAssertionBundleDiffSuiteStringList(limitClassDigestAssertionBundleDiffSuiteMergeLists(defaults.BlockedReasons, override.BlockedReasons))
	}
	return merged
}

func (suiteCase limitClassDigestAssertionBundleDiffSuiteCase) effectiveWaiver() limitClassDigestAssertionBundleDiffSuiteWaiver {
	waiver := suiteCase.Waiver
	if strings.TrimSpace(suiteCase.WaiverUntil) != "" {
		waiver.Until = suiteCase.WaiverUntil
	}
	if strings.TrimSpace(suiteCase.WaiverReason) != "" {
		waiver.Reason = suiteCase.WaiverReason
	}
	if len(suiteCase.WaiverBlockedReasons) > 0 {
		waiver.BlockedReasons = append(limitClassDigestAssertionBundleDiffSuiteStringList(nil), suiteCase.WaiverBlockedReasons...)
	}
	return waiver
}

func (suiteCase limitClassDigestAssertionBundleDiffSuiteCase) normalizedSuiteProfiles() []string {
	return normalizedLimitClassDigestAssertionBundleDiffSuiteList(append(append([]string(nil), suiteCase.SuiteProfiles...), suiteCase.SuiteProfile...))
}

func validateLimitClassDigestAssertionBundleDiffSuiteCase(suiteCase limitClassDigestAssertionBundleDiffSuiteCase) error {
	if _, err := normalizeLimitClassDigestAssertionBundleDiffSuiteSeverity(suiteCase.Severity); err != nil {
		return err
	}
	if strings.TrimSpace(suiteCase.FromProfile) == "" || strings.TrimSpace(suiteCase.ToProfile) == "" {
		return fmt.Errorf("from_profile and to_profile are required")
	}
	if len(limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(suiteCase)) == 0 && len(limitClassDigestAssertionBundleDiffSuiteSelectedBundles(suiteCase)) == 0 && len(limitClassDigestAssertionBundleDiffSuiteSelectedFields(suiteCase)) == 0 {
		return fmt.Errorf("at least one diff_profile, bundle, or field is required")
	}
	return nil
}

func validateLimitClassDigestAssertionBundleDiffSuiteWaiver(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, suiteCase limitClassDigestAssertionBundleDiffSuiteCase, now time.Time, waiverExpiringWithin time.Duration) (limitClassDigestAssertionBundleDiffSuiteCaseReport, error) {
	waiver := suiteCase.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) == "" {
		return caseReport, nil
	}
	if strings.TrimSpace(waiver.Reason) == "" {
		return caseReport, fmt.Errorf("waiver_reason is required when waiver_until is set")
	}
	expiresAt, err := parseLimitClassDigestAssertionBundleDiffSuiteWaiverUntil(waiver.Until)
	if err != nil {
		return caseReport, err
	}
	caseReport.Waiver = &limitClassDigestAssertionBundleDiffSuiteWaiverReport{
		Until:          strings.TrimSpace(waiver.Until),
		ExpiresAt:      expiresAt.Format(time.RFC3339Nano),
		Reason:         strings.TrimSpace(waiver.Reason),
		BlockedReasons: normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons([]string(waiver.BlockedReasons)),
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

func limitClassDigestAssertionBundleDiffSuiteCaseMetadataErrors(suiteCase limitClassDigestAssertionBundleDiffSuiteCase, options limitClassDigestAssertionBundleDiffSuiteOptions) []string {
	metadataErrors := []string{}
	if options.RequireOwner && strings.TrimSpace(suiteCase.Owner) == "" {
		metadataErrors = append(metadataErrors, "owner_required")
	}
	if options.RequireTag && len(normalizedLimitClassDigestAssertionBundleDiffSuiteTags([]string(suiteCase.Tags))) == 0 {
		metadataErrors = append(metadataErrors, "tag_required")
	}
	if options.RequireSuiteProfile && len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(suiteCase.AppliedSuiteProfiles)) == 0 {
		metadataErrors = append(metadataErrors, "suite_profile_required")
	}
	return metadataErrors
}

func limitClassDigestAssertionBundleDiffSuiteCaseIncluded(suiteCase limitClassDigestAssertionBundleDiffSuiteCase, options limitClassDigestAssertionBundleDiffSuiteOptions) (bool, string) {
	owner := strings.TrimSpace(suiteCase.Owner)
	if !limitClassDigestAssertionBundleDiffSuiteMatchesAny(owner, options.Owners) {
		return false, "owner filter"
	}
	tags := normalizedLimitClassDigestAssertionBundleDiffSuiteTags([]string(suiteCase.Tags))
	if len(normalizedLimitClassDigestAssertionBundleDiffSuiteTags(options.IncludeTags)) > 0 && !limitClassDigestAssertionBundleDiffSuiteTagsMatchAny(tags, options.IncludeTags) {
		return false, "include-tag filter"
	}
	if len(normalizedLimitClassDigestAssertionBundleDiffSuiteTags(options.ExcludeTags)) > 0 && limitClassDigestAssertionBundleDiffSuiteTagsMatchAny(tags, options.ExcludeTags) {
		return false, "exclude-tag filter"
	}
	suiteProfiles := normalizedLimitClassDigestAssertionBundleDiffSuiteList(suiteCase.AppliedSuiteProfiles)
	if len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(options.IncludeSuiteProfiles)) > 0 && !limitClassDigestAssertionBundleDiffSuiteTagsMatchAny(suiteProfiles, options.IncludeSuiteProfiles) {
		return false, "include-suite-profile filter"
	}
	if len(normalizedLimitClassDigestAssertionBundleDiffSuiteList(options.ExcludeSuiteProfiles)) > 0 && limitClassDigestAssertionBundleDiffSuiteTagsMatchAny(suiteProfiles, options.ExcludeSuiteProfiles) {
		return false, "exclude-suite-profile filter"
	}
	return true, ""
}

func baseLimitClassDigestAssertionBundleDiffSuiteCaseReport(index int, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) limitClassDigestAssertionBundleDiffSuiteCaseReport {
	severity, _ := normalizeLimitClassDigestAssertionBundleDiffSuiteSeverity(suiteCase.Severity)
	return limitClassDigestAssertionBundleDiffSuiteCaseReport{
		Name:          limitClassDigestAssertionBundleDiffSuiteCaseName(index, suiteCase),
		Owner:         strings.TrimSpace(suiteCase.Owner),
		Tags:          normalizedLimitClassDigestAssertionBundleDiffSuiteTags([]string(suiteCase.Tags)),
		Severity:      severity,
		SuiteProfiles: normalizedLimitClassDigestAssertionBundleDiffSuiteList(suiteCase.AppliedSuiteProfiles),
		FromProfile:   strings.TrimSpace(suiteCase.FromProfile),
		ToProfile:     strings.TrimSpace(suiteCase.ToProfile),
		DiffProfiles:  limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(suiteCase),
		Bundles:       limitClassDigestAssertionBundleDiffSuiteSelectedBundles(suiteCase),
		Fields:        limitClassDigestAssertionBundleDiffSuiteSelectedFields(suiteCase),
		FailOnChange:  suiteCase.FailOnChange,
	}
}

func skippedLimitClassDigestAssertionBundleDiffSuiteCaseReport(index int, suiteCase limitClassDigestAssertionBundleDiffSuiteCase, reason string) limitClassDigestAssertionBundleDiffSuiteCaseReport {
	caseReport := baseLimitClassDigestAssertionBundleDiffSuiteCaseReport(index, suiteCase)
	caseReport.Status = "skipped"
	caseReport.Reason = reason
	return caseReport
}

func evaluateLimitClassDigestAssertionBundleDiffSuiteResponse(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, suiteCase limitClassDigestAssertionBundleDiffSuiteCase, body []byte) limitClassDigestAssertionBundleDiffSuiteCaseReport {
	var payload limitClassDigestAssertionBundleDiffSuiteResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		caseReport.Status = "error"
		caseReport.Error = fmt.Sprintf("failed to parse bundle-diff response: %v", err)
		return caseReport
	}
	if payload.Diff == nil {
		caseReport.Status = "error"
		caseReport.Error = "bundle-diff response is missing diff"
		return caseReport
	}
	caseReport.DiffProfiles = normalizedLimitClassDigestAssertionBundleDiffSuiteList(payload.Diff.DiffProfiles)
	caseReport.Bundles = normalizedLimitClassDigestAssertionBundleDiffSuiteList(payload.Diff.Bundles)
	caseReport.Fields = normalizedLimitClassDigestAssertionBundleDiffSuiteList(payload.Diff.Fields)
	caseReport.ChangedFields = normalizedLimitClassDigestAssertionBundleDiffSuiteList(payload.Diff.ChangedFields)
	caseReport.UnexpectedChangedFields = normalizedLimitClassDigestAssertionBundleDiffSuiteList(payload.Diff.UnexpectedChangedFields)
	caseReport.AssertionFailures = payload.Diff.AssertionFailures

	blockedReasons := limitClassDigestAssertionBundleDiffSuiteBlockedReasons(caseReport, suiteCase)
	if len(blockedReasons) == 0 {
		caseReport.Status = "passed"
		return caseReport
	}
	caseReport.BlockedReasons = blockedReasons
	caseReport.Reason = strings.Join(blockedReasons, ",")
	severity, err := normalizeLimitClassDigestAssertionBundleDiffSuiteSeverity(suiteCase.Severity)
	if err != nil {
		caseReport.Status = "error"
		caseReport.Error = err.Error()
		return caseReport
	}
	caseReport.Severity = severity
	if severity == "warn" {
		caseReport.Status = "warned"
		return caseReport
	}
	caseReport.Status = "blocked"
	return caseReport
}

func limitClassDigestAssertionBundleDiffSuiteBlockedReasons(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) []string {
	reasons := []string{}
	if len(caseReport.UnexpectedChangedFields) > 0 {
		reasons = append(reasons, "unexpected_changed_fields")
	}
	if len(caseReport.AssertionFailures) > 0 {
		reasons = append(reasons, "assertion_failures")
	}
	if suiteCase.FailOnChange != nil && *suiteCase.FailOnChange && len(caseReport.ChangedFields) > 0 {
		reasons = append(reasons, "changed_fields")
	}
	return reasons
}

func applyLimitClassDigestAssertionBundleDiffSuiteWaiver(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) limitClassDigestAssertionBundleDiffSuiteCaseReport {
	if caseReport.Status != "blocked" && caseReport.Status != "warned" {
		return caseReport
	}
	waiver := suiteCase.effectiveWaiver()
	if strings.TrimSpace(waiver.Until) == "" || caseReport.Waiver == nil || caseReport.WaiverExpired {
		return caseReport
	}
	if !limitClassDigestAssertionBundleDiffSuiteWaiverCoversBlockedReasons([]string(waiver.BlockedReasons), caseReport.BlockedReasons) {
		return caseReport
	}
	caseReport.OriginalStatus = caseReport.Status
	caseReport.Status = "waived"
	return caseReport
}

func limitClassDigestAssertionBundleDiffSuiteCasePath(suiteCase limitClassDigestAssertionBundleDiffSuiteCase) string {
	values := url.Values{}
	values.Set("from_profile", strings.TrimSpace(suiteCase.FromProfile))
	values.Set("to_profile", strings.TrimSpace(suiteCase.ToProfile))
	for _, diffProfile := range limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(suiteCase) {
		values.Add("diff_profile", diffProfile)
	}
	for _, bundle := range limitClassDigestAssertionBundleDiffSuiteSelectedBundles(suiteCase) {
		values.Add("bundle", bundle)
	}
	for _, field := range limitClassDigestAssertionBundleDiffSuiteSelectedFields(suiteCase) {
		values.Add("field", field)
	}
	return limitClassDigestAssertionBundleDiffSuiteAPIPath + "?" + values.Encode()
}

func limitClassDigestAssertionBundleDiffSuiteSelectedDiffProfiles(suiteCase limitClassDigestAssertionBundleDiffSuiteCase) []string {
	return normalizedLimitClassDigestAssertionBundleDiffSuiteList([]string(suiteCase.DiffProfiles))
}

func limitClassDigestAssertionBundleDiffSuiteSelectedBundles(suiteCase limitClassDigestAssertionBundleDiffSuiteCase) []string {
	return normalizedLimitClassDigestAssertionBundleDiffSuiteList([]string(suiteCase.Bundles))
}

func limitClassDigestAssertionBundleDiffSuiteSelectedFields(suiteCase limitClassDigestAssertionBundleDiffSuiteCase) []string {
	return normalizedLimitClassDigestAssertionBundleDiffSuiteList([]string(suiteCase.Fields))
}

func limitClassDigestAssertionBundleDiffSuiteMergeLists(lists ...limitClassDigestAssertionBundleDiffSuiteStringList) []string {
	merged := []string{}
	seen := map[string]struct{}{}
	for _, list := range lists {
		for _, value := range list {
			trimmed := strings.TrimSpace(value)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, trimmed)
		}
	}
	return merged
}

func normalizedLimitClassDigestAssertionBundleDiffSuiteList(values []string) []string {
	normalized := []string{}
	seen := map[string]struct{}{}
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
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

func normalizedLimitClassDigestAssertionBundleDiffSuiteTags(values []string) []string {
	tags := make([]string, 0, len(values))
	for _, value := range normalizedLimitClassDigestAssertionBundleDiffSuiteList(values) {
		tags = append(tags, strings.ToLower(value))
	}
	sort.Slice(tags, func(i, j int) bool {
		return tags[i] < tags[j]
	})
	return tags
}

func limitClassDigestAssertionBundleDiffSuiteMatchesAny(value string, filters []string) bool {
	normalizedFilters := normalizedLimitClassDigestAssertionBundleDiffSuiteTags(filters)
	if len(normalizedFilters) == 0 {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if trimmed == "" {
		return false
	}
	for _, filter := range normalizedFilters {
		if trimmed == filter {
			return true
		}
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteTagsMatchAny(tags []string, filters []string) bool {
	normalizedTags := normalizedLimitClassDigestAssertionBundleDiffSuiteTags(tags)
	normalizedFilters := normalizedLimitClassDigestAssertionBundleDiffSuiteTags(filters)
	for _, tag := range normalizedTags {
		for _, filter := range normalizedFilters {
			if tag == filter {
				return true
			}
		}
	}
	return false
}

func normalizeLimitClassDigestAssertionBundleDiffSuiteSeverity(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "block", "blocked", "fail", "failure", "error":
		return "block", nil
	case "warn", "warning":
		return "warn", nil
	default:
		return "", fmt.Errorf("unsupported severity %q; choose block or warn", value)
	}
}

func parseLimitClassDigestAssertionBundleDiffSuiteWaiverUntil(value string) (time.Time, error) {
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

func parseLimitClassDigestAssertionBundleDiffSuiteWaiverExpiringWithin(value string) (time.Duration, error) {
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

func limitClassDigestAssertionBundleDiffSuiteWaiverCoversBlockedReasons(waivedReasons []string, blockedReasons []string) bool {
	normalizedWaived := normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(waivedReasons)
	if len(normalizedWaived) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(normalizedWaived))
	for _, reason := range normalizedWaived {
		allowed[reason] = struct{}{}
	}
	for _, reason := range normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(blockedReasons) {
		if _, ok := allowed[reason]; !ok {
			return false
		}
	}
	return true
}

func normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(value string) (string, error) {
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
		return "", fmt.Errorf("unsupported limit-class-digest-assertion-bundle-diff-suite report format %q; choose json, junit, sarif, or markdown", value)
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteReport(report limitClassDigestAssertionBundleDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(report, "", "  ")
	case "junit":
		return formatLimitClassDigestAssertionBundleDiffSuiteJUnit(report)
	case "sarif":
		return formatLimitClassDigestAssertionBundleDiffSuiteSARIF(report)
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteMarkdown(report)), nil
	default:
		return nil, fmt.Errorf("unsupported limit-class-digest-assertion-bundle-diff-suite report format %q", format)
	}
}

type limitClassDigestAssertionBundleDiffSuiteJUnitTestSuites struct {
	XMLName  xml.Name                                                 `xml:"testsuites"`
	Name     string                                                   `xml:"name,attr,omitempty"`
	Tests    int                                                      `xml:"tests,attr"`
	Failures int                                                      `xml:"failures,attr"`
	Errors   int                                                      `xml:"errors,attr"`
	Skipped  int                                                      `xml:"skipped,attr"`
	Suites   []limitClassDigestAssertionBundleDiffSuiteJUnitTestSuite `xml:"testsuite"`
}

type limitClassDigestAssertionBundleDiffSuiteJUnitTestSuite struct {
	Name      string                                                  `xml:"name,attr"`
	Tests     int                                                     `xml:"tests,attr"`
	Failures  int                                                     `xml:"failures,attr"`
	Errors    int                                                     `xml:"errors,attr"`
	Skipped   int                                                     `xml:"skipped,attr"`
	TestCases []limitClassDigestAssertionBundleDiffSuiteJUnitTestCase `xml:"testcase"`
}

type limitClassDigestAssertionBundleDiffSuiteJUnitTestCase struct {
	Name      string                                                `xml:"name,attr"`
	ClassName string                                                `xml:"classname,attr,omitempty"`
	Failure   *limitClassDigestAssertionBundleDiffSuiteJUnitProblem `xml:"failure,omitempty"`
	Error     *limitClassDigestAssertionBundleDiffSuiteJUnitProblem `xml:"error,omitempty"`
	Skipped   *limitClassDigestAssertionBundleDiffSuiteJUnitSkipped `xml:"skipped,omitempty"`
	SystemOut string                                                `xml:"system-out,omitempty"`
}

type limitClassDigestAssertionBundleDiffSuiteJUnitProblem struct {
	Message string `xml:"message,attr,omitempty"`
	Type    string `xml:"type,attr,omitempty"`
	Text    string `xml:",chardata"`
}

type limitClassDigestAssertionBundleDiffSuiteJUnitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
	Text    string `xml:",chardata"`
}

func formatLimitClassDigestAssertionBundleDiffSuiteJUnit(report limitClassDigestAssertionBundleDiffSuiteReport) ([]byte, error) {
	suiteName := limitClassDigestAssertionBundleDiffSuiteReportName(report)
	profileCatalogEntries := limitClassDigestAssertionBundleDiffSuiteJUnitProfileCatalogEntries(report)
	suiteGateFailures := limitClassDigestAssertionBundleDiffSuiteStructuredSuiteGateFailures(report)
	suite := limitClassDigestAssertionBundleDiffSuiteJUnitTestSuite{
		Name:      suiteName,
		Tests:     len(report.Cases) + len(profileCatalogEntries) + len(suiteGateFailures),
		TestCases: make([]limitClassDigestAssertionBundleDiffSuiteJUnitTestCase, 0, len(report.Cases)+len(profileCatalogEntries)+len(suiteGateFailures)),
	}
	for _, caseReport := range report.Cases {
		testCase := limitClassDigestAssertionBundleDiffSuiteJUnitTestCase{
			Name:      limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
			ClassName: "iket.limit_class_digest_assertion_bundle_diff_suite",
			SystemOut: limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report, caseReport),
		}
		switch {
		case caseReport.Status == "error":
			suite.Errors++
			testCase.Error = &limitClassDigestAssertionBundleDiffSuiteJUnitProblem{
				Message: limitClassDigestAssertionBundleDiffSuiteCaseIssueTitle(caseReport),
				Type:    "limit-class-digest-assertion-bundle-diff-suite-error",
				Text:    limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report, caseReport),
			}
		case limitClassDigestAssertionBundleDiffSuiteCaseGateFailed(report, caseReport):
			suite.Failures++
			testCase.Failure = &limitClassDigestAssertionBundleDiffSuiteJUnitProblem{
				Message: limitClassDigestAssertionBundleDiffSuiteCaseIssueTitle(caseReport),
				Type:    "limit-class-digest-assertion-bundle-diff-suite-gate",
				Text:    limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report, caseReport),
			}
		case caseReport.Status == "skipped":
			suite.Skipped++
			testCase.Skipped = &limitClassDigestAssertionBundleDiffSuiteJUnitSkipped{
				Message: limitClassDigestAssertionBundleDiffSuiteCaseIssueTitle(caseReport),
				Text:    limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report, caseReport),
			}
		}
		suite.TestCases = append(suite.TestCases, testCase)
	}
	for _, entry := range profileCatalogEntries {
		suite.Errors++
		suite.TestCases = append(suite.TestCases, limitClassDigestAssertionBundleDiffSuiteJUnitProfileCatalogTestCase(report, entry))
	}
	for _, gateFailure := range suiteGateFailures {
		suite.Failures++
		suite.TestCases = append(suite.TestCases, limitClassDigestAssertionBundleDiffSuiteJUnitSuiteGateTestCase(report, gateFailure))
	}
	testSuites := limitClassDigestAssertionBundleDiffSuiteJUnitTestSuites{
		Name:     suiteName,
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Errors:   suite.Errors,
		Skipped:  suite.Skipped,
		Suites:   []limitClassDigestAssertionBundleDiffSuiteJUnitTestSuite{suite},
	}
	data, err := xml.MarshalIndent(testSuites, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), data...), nil
}

func limitClassDigestAssertionBundleDiffSuiteJUnitProfileCatalogEntries(report limitClassDigestAssertionBundleDiffSuiteReport) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
	if !(report.ValidationOnly || report.FailOnSuiteProfileError || report.RequireSuiteProfileOwner || report.RequireSuiteProfileTag || report.RequireSuiteProfileSelector || len(report.SuiteProfileErrors) > 0) {
		return nil
	}
	entries := []limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}
	for _, entry := range report.SuiteProfileCatalog {
		if len(entry.Errors) == 0 {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func limitClassDigestAssertionBundleDiffSuiteJUnitProfileCatalogTestCase(report limitClassDigestAssertionBundleDiffSuiteReport, entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog) limitClassDigestAssertionBundleDiffSuiteJUnitTestCase {
	profileName := strings.TrimSpace(entry.Name)
	if profileName == "" {
		profileName = "unnamed-suite-profile"
	}
	message := limitClassDigestAssertionBundleDiffSuiteProfileCatalogIssueTitle(entry)
	text := limitClassDigestAssertionBundleDiffSuiteProfileCatalogCIMessage(report, entry)
	return limitClassDigestAssertionBundleDiffSuiteJUnitTestCase{
		Name:      "suite-profile/" + profileName,
		ClassName: "iket.limit_class_digest_assertion_bundle_diff_suite.profile_catalog",
		Error: &limitClassDigestAssertionBundleDiffSuiteJUnitProblem{
			Message: message,
			Type:    "limit-class-digest-assertion-bundle-diff-suite-profile-catalog",
			Text:    text,
		},
		SystemOut: text,
	}
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogIssueTitle(entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog) string {
	if len(entry.Errors) == 0 {
		return "suite profile catalog error"
	}
	return "suite_profile_errors=" + strings.Join(entry.Errors, ",")
}

func limitClassDigestAssertionBundleDiffSuiteStructuredSuiteGateFailures(report limitClassDigestAssertionBundleDiffSuiteReport) []string {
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

func limitClassDigestAssertionBundleDiffSuiteJUnitSuiteGateTestCase(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) limitClassDigestAssertionBundleDiffSuiteJUnitTestCase {
	text := limitClassDigestAssertionBundleDiffSuiteSuiteGateCIMessage(report, gateFailure)
	return limitClassDigestAssertionBundleDiffSuiteJUnitTestCase{
		Name:      "suite-gate/" + strings.TrimSpace(gateFailure),
		ClassName: "iket.limit_class_digest_assertion_bundle_diff_suite.gate",
		Failure: &limitClassDigestAssertionBundleDiffSuiteJUnitProblem{
			Message: limitClassDigestAssertionBundleDiffSuiteSuiteGateIssueTitle(report, gateFailure),
			Type:    "limit-class-digest-assertion-bundle-diff-suite-gate",
			Text:    text,
		},
		SystemOut: text,
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteSARIF(report limitClassDigestAssertionBundleDiffSuiteReport) ([]byte, error) {
	payload := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []interface{}{
			map[string]interface{}{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":            "iket limit-class-digest-assertion-bundle-diff-suite",
						"semanticVersion": "1.0.0",
						"rules":           limitClassDigestAssertionBundleDiffSuiteSARIFRules(),
					},
				},
				"results": limitClassDigestAssertionBundleDiffSuiteSARIFResults(report),
			},
		},
	}
	return json.MarshalIndent(payload, "", "  ")
}

func limitClassDigestAssertionBundleDiffSuiteSARIFRules() []interface{} {
	return []interface{}{
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.blocked", "Blocked assertion bundle diff", "An assertion bundle-diff suite case failed an enforcing gate."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.warning", "Warning assertion bundle diff", "An assertion bundle-diff suite case matched warning severity."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.error", "Suite execution error", "An assertion bundle-diff suite case could not be evaluated."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.metadata", "Suite metadata error", "A selected assertion bundle-diff suite case is missing required governance metadata."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.expired-waiver", "Expired waiver", "A selected assertion bundle-diff suite case contains an expired waiver."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.expiring-waiver", "Expiring waiver", "An active selected assertion bundle-diff suite waiver is close to expiry."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.skipped", "Skipped suite case breached selection gate", "An assertion bundle-diff suite case was skipped while the skipped-case gate was enforcing."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.gate", "Suite-level gate failure", "An assertion bundle-diff suite-level policy gate failed."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.baseline-miss", "Unbaselined assertion bundle diff", "An assertion bundle-diff finding is new or changed compared with the supplied baseline."),
		limitClassDigestAssertionBundleDiffSuiteSARIFRule("limit-class-digest-assertion-bundle-diff-suite.suite-profile", "Suite profile catalog error", "An assertion bundle-diff suite profile has invalid references, cycles, duplicate names, empty names, or required metadata gaps."),
	}
}

func limitClassDigestAssertionBundleDiffSuiteSARIFRule(id, name, text string) map[string]interface{} {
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

func limitClassDigestAssertionBundleDiffSuiteSARIFResults(report limitClassDigestAssertionBundleDiffSuiteReport) []interface{} {
	results := []interface{}{}
	for _, entry := range report.SuiteProfileCatalog {
		if len(entry.Errors) == 0 {
			continue
		}
		level := "warning"
		if report.ValidationOnly || limitClassDigestAssertionBundleDiffSuiteSuiteProfileErrorGateFailed(report) {
			level = "error"
		}
		results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFProfileCatalogResult(report, entry, level))
	}
	for _, caseReport := range report.Cases {
		if len(caseReport.MetadataErrors) > 0 {
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, "limit-class-digest-assertion-bundle-diff-suite.metadata", "error"))
		} else if caseReport.Status == "error" {
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, "limit-class-digest-assertion-bundle-diff-suite.error", "error"))
		}
		if caseReport.Status == "blocked" {
			ruleID := "limit-class-digest-assertion-bundle-diff-suite.blocked"
			if report.BaselineApplied && !caseReport.BaselineMatched {
				ruleID = "limit-class-digest-assertion-bundle-diff-suite.baseline-miss"
			}
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, ruleID, "error"))
		}
		if caseReport.Status == "warned" {
			level := "warning"
			ruleID := "limit-class-digest-assertion-bundle-diff-suite.warning"
			if report.BaselineApplied && !caseReport.BaselineMatched {
				ruleID = "limit-class-digest-assertion-bundle-diff-suite.baseline-miss"
			}
			if limitClassDigestAssertionBundleDiffSuiteCaseGateFailed(report, caseReport) {
				level = "error"
			}
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, ruleID, level))
		}
		if limitClassDigestAssertionBundleDiffSuiteSkippedCaseGateFailed(report, caseReport) {
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, "limit-class-digest-assertion-bundle-diff-suite.skipped", "error"))
		}
		if caseReport.WaiverExpired {
			level := "warning"
			if limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report) {
				level = "error"
			}
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, "limit-class-digest-assertion-bundle-diff-suite.expired-waiver", level))
		}
		if caseReport.WaiverExpiring {
			level := "warning"
			if limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report) {
				level = "error"
			}
			results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFResult(report, caseReport, "limit-class-digest-assertion-bundle-diff-suite.expiring-waiver", level))
		}
	}
	for _, gateFailure := range limitClassDigestAssertionBundleDiffSuiteStructuredSuiteGateFailures(report) {
		results = append(results, limitClassDigestAssertionBundleDiffSuiteSARIFSuiteGateResult(report, gateFailure))
	}
	return results
}

func limitClassDigestAssertionBundleDiffSuiteSARIFProfileCatalogResult(report limitClassDigestAssertionBundleDiffSuiteReport, entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog, level string) map[string]interface{} {
	profileName := strings.TrimSpace(entry.Name)
	if profileName == "" {
		profileName = "unnamed-suite-profile"
	}
	return map[string]interface{}{
		"ruleId": "limit-class-digest-assertion-bundle-diff-suite.suite-profile",
		"level":  level,
		"message": map[string]interface{}{
			"text": limitClassDigestAssertionBundleDiffSuiteProfileCatalogCIMessage(report, entry),
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               profileName,
						"fullyQualifiedName": "limit-class-digest-assertion-bundle-diff-suite.suite-profile." + profileName,
						"kind":               "configuration",
					},
				},
			},
		},
		"partialFingerprints": map[string]interface{}{
			"suiteProfileCatalogError": limitClassDigestAssertionBundleDiffSuiteProfileCatalogFingerprint(entry),
		},
		"properties": limitClassDigestAssertionBundleDiffSuiteSARIFProfileCatalogProperties(entry),
	}
}

func limitClassDigestAssertionBundleDiffSuiteSARIFSuiteGateResult(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) map[string]interface{} {
	gateFailure = strings.TrimSpace(gateFailure)
	return map[string]interface{}{
		"ruleId": "limit-class-digest-assertion-bundle-diff-suite.gate",
		"level":  "error",
		"message": map[string]interface{}{
			"text": limitClassDigestAssertionBundleDiffSuiteSuiteGateCIMessage(report, gateFailure),
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               gateFailure,
						"fullyQualifiedName": "limit-class-digest-assertion-bundle-diff-suite.gate." + gateFailure,
						"kind":               "configuration",
					},
				},
			},
		},
		"partialFingerprints": map[string]interface{}{
			"suiteGate": limitClassDigestAssertionBundleDiffSuiteSuiteGateFingerprint(report, gateFailure),
		},
		"properties": limitClassDigestAssertionBundleDiffSuiteSARIFSuiteGateProperties(report, gateFailure),
	}
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogFingerprint(entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog) string {
	payload := struct {
		Name   string   `json:"name"`
		Errors []string `json:"errors"`
	}{
		Name:   strings.TrimSpace(entry.Name),
		Errors: uniqueSortedLimitClassDigestAssertionBundleDiffSuiteErrors(entry.Errors),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func limitClassDigestAssertionBundleDiffSuiteSuiteGateFingerprint(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) string {
	payload := struct {
		Suite   string `json:"suite"`
		Gate    string `json:"gate"`
		Message string `json:"message"`
	}{
		Suite:   limitClassDigestAssertionBundleDiffSuiteReportName(report),
		Gate:    strings.TrimSpace(gateFailure),
		Message: limitClassDigestAssertionBundleDiffSuiteSuiteGateIssueTitle(report, gateFailure),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func limitClassDigestAssertionBundleDiffSuiteSARIFResult(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, ruleID, level string) map[string]interface{} {
	result := map[string]interface{}{
		"ruleId": ruleID,
		"level":  level,
		"message": map[string]interface{}{
			"text": limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report, caseReport),
		},
		"locations": []interface{}{
			map[string]interface{}{
				"logicalLocations": []interface{}{
					map[string]interface{}{
						"name":               limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
						"fullyQualifiedName": "limit-class-digest-assertion-bundle-diff-suite." + limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
						"kind":               "test",
					},
				},
			},
		},
		"properties": limitClassDigestAssertionBundleDiffSuiteSARIFProperties(caseReport),
	}
	if partialFingerprints := limitClassDigestAssertionBundleDiffSuiteSARIFPartialFingerprints(report, caseReport, ruleID); len(partialFingerprints) > 0 {
		result["partialFingerprints"] = partialFingerprints
	}
	return result
}

func limitClassDigestAssertionBundleDiffSuiteSARIFPartialFingerprints(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, ruleID string) map[string]interface{} {
	switch ruleID {
	case "limit-class-digest-assertion-bundle-diff-suite.skipped":
		return map[string]interface{}{
			"skippedGate": limitClassDigestAssertionBundleDiffSuiteSkippedGateFingerprint(report, caseReport),
		}
	default:
		return nil
	}
}

func limitClassDigestAssertionBundleDiffSuiteSkippedGateFingerprint(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	payload := struct {
		Suite  string `json:"suite"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Reason string `json:"reason,omitempty"`
	}{
		Suite:  limitClassDigestAssertionBundleDiffSuiteReportName(report),
		Name:   limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
		Status: strings.TrimSpace(caseReport.Status),
		Reason: strings.TrimSpace(caseReport.Reason),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func limitClassDigestAssertionBundleDiffSuiteSARIFProfileCatalogProperties(entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog) map[string]interface{} {
	properties := map[string]interface{}{
		"suite_profile": entry.Name,
		"errors":        entry.Errors,
	}
	if entry.Owner != "" {
		properties["owner"] = entry.Owner
	}
	if len(entry.Tags) > 0 {
		properties["tags"] = entry.Tags
	}
	if entry.Severity != "" {
		properties["severity"] = entry.Severity
	}
	if len(entry.SuiteProfiles) > 0 {
		properties["suite_profiles"] = entry.SuiteProfiles
	}
	if len(entry.ResolvedSuiteProfiles) > 0 {
		properties["resolved_suite_profiles"] = entry.ResolvedSuiteProfiles
	}
	if len(entry.DiffProfiles) > 0 {
		properties["diff_profiles"] = entry.DiffProfiles
	}
	if len(entry.Bundles) > 0 {
		properties["bundles"] = entry.Bundles
	}
	if len(entry.Fields) > 0 {
		properties["fields"] = entry.Fields
	}
	if entry.FailOnChange != nil {
		properties["fail_on_change"] = *entry.FailOnChange
	}
	return properties
}

func limitClassDigestAssertionBundleDiffSuiteSARIFSuiteGateProperties(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) map[string]interface{} {
	properties := map[string]interface{}{
		"gate_failure": gateFailure,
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
		properties["unused_baseline_cases"] = limitClassDigestAssertionBundleDiffSuiteBaselineCasesText(report.UnusedBaselineCases)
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

func limitClassDigestAssertionBundleDiffSuiteSARIFProperties(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) map[string]interface{} {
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
	if caseReport.Reason != "" {
		properties["reason"] = caseReport.Reason
	}
	if len(caseReport.MetadataErrors) > 0 {
		properties["metadata_errors"] = caseReport.MetadataErrors
	}
	if caseReport.Waiver != nil {
		properties["waiver_until"] = caseReport.Waiver.Until
		properties["waiver_expires_at"] = caseReport.Waiver.ExpiresAt
	}
	if len(caseReport.ChangedFields) > 0 {
		properties["changed_fields"] = caseReport.ChangedFields
	}
	if len(caseReport.UnexpectedChangedFields) > 0 {
		properties["unexpected_changed_fields"] = caseReport.UnexpectedChangedFields
	}
	if len(caseReport.AssertionFailures) > 0 {
		properties["assertion_failure_count"] = len(caseReport.AssertionFailures)
	}
	return properties
}

func emitLimitClassDigestAssertionBundleDiffSuiteReport(report []byte, outputPath string) error {
	path := strings.TrimSpace(outputPath)
	if path == "" || path == "-" {
		printResponse(report)
		return nil
	}
	if len(report) == 0 || report[len(report)-1] != '\n' {
		report = append(append([]byte(nil), report...), '\n')
	}
	if err := os.WriteFile(path, report, 0o644); err != nil {
		return fmt.Errorf("failed to write limit-class-digest-assertion-bundle-diff-suite report: %w", err)
	}
	return nil
}

func limitClassDigestAssertionBundleDiffSuiteExplainCaseFromReport(report limitClassDigestAssertionBundleDiffSuiteReport, caseName string) (limitClassDigestAssertionBundleDiffSuiteCaseExplain, error) {
	trimmed := strings.TrimSpace(caseName)
	if trimmed == "" {
		return limitClassDigestAssertionBundleDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case requires a case name")
	}
	matches := []limitClassDigestAssertionBundleDiffSuiteCaseReport{}
	for _, caseReport := range report.Cases {
		if strings.EqualFold(limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport), trimmed) {
			matches = append(matches, caseReport)
		}
	}
	if len(matches) == 0 {
		return limitClassDigestAssertionBundleDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case %q did not match any suite case", trimmed)
	}
	if len(matches) > 1 {
		return limitClassDigestAssertionBundleDiffSuiteCaseExplain{}, fmt.Errorf("--explain-case %q matched %d suite cases; case names must be unique for explain mode", trimmed, len(matches))
	}
	return limitClassDigestAssertionBundleDiffSuiteCaseExplain{
		Suite:               strings.TrimSpace(report.Name),
		Query:               trimmed,
		Case:                matches[0],
		SuiteProfileCatalog: limitClassDigestAssertionBundleDiffSuiteExplainCaseCatalogEntries(report, matches[0]),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func limitClassDigestAssertionBundleDiffSuiteExplainCaseCatalogEntries(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
	return limitClassDigestAssertionBundleDiffSuiteProfileCatalogEntriesByNames(report, caseReport.SuiteProfiles)
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogEntriesByNames(report limitClassDigestAssertionBundleDiffSuiteReport, names []string) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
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
	entries := []limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}
	for _, entry := range report.SuiteProfileCatalog {
		if _, ok := profileNames[strings.ToLower(strings.TrimSpace(entry.Name))]; ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func limitClassDigestAssertionBundleDiffSuiteExplainSelectionFromReport(report limitClassDigestAssertionBundleDiffSuiteReport, caseName string, options limitClassDigestAssertionBundleDiffSuiteOptions) (limitClassDigestAssertionBundleDiffSuiteSelectionExplain, error) {
	trimmed := strings.TrimSpace(caseName)
	if trimmed == "" {
		return limitClassDigestAssertionBundleDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection requires a case name")
	}
	catalog := limitClassDigestAssertionBundleDiffSuiteCaseCatalogFromReport(report)
	matches := []limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry{}
	for _, entry := range catalog.Cases {
		if strings.EqualFold(strings.TrimSpace(entry.Name), trimmed) {
			matches = append(matches, entry)
		}
	}
	if len(matches) == 0 {
		return limitClassDigestAssertionBundleDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection %q did not match any suite case", trimmed)
	}
	if len(matches) > 1 {
		return limitClassDigestAssertionBundleDiffSuiteSelectionExplain{}, fmt.Errorf("--explain-selection %q matched %d suite cases; case names must be unique for selection explain mode", trimmed, len(matches))
	}
	entry := matches[0]
	reason := limitClassDigestAssertionBundleDiffSuiteSelectionReason(entry)
	return limitClassDigestAssertionBundleDiffSuiteSelectionExplain{
		Suite:               strings.TrimSpace(report.Name),
		Query:               trimmed,
		Selected:            entry.Selected,
		Status:              strings.TrimSpace(entry.Status),
		Reason:              reason,
		Case:                entry,
		Filters:             limitClassDigestAssertionBundleDiffSuiteSelectionFiltersFromOptions(options),
		SuiteProfileCatalog: limitClassDigestAssertionBundleDiffSuiteProfileCatalogEntriesByNames(report, entry.SuiteProfiles),
		SuiteProfileErrors:  append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func limitClassDigestAssertionBundleDiffSuiteSelectionReason(entry limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry) string {
	if reason := strings.TrimSpace(entry.Reason); reason != "" {
		return reason
	}
	if errText := strings.TrimSpace(entry.Error); errText != "" {
		return errText
	}
	if len(entry.MetadataErrors) > 0 {
		return strings.Join(entry.MetadataErrors, ", ")
	}
	if entry.Selected {
		return "selected"
	}
	return ""
}

func limitClassDigestAssertionBundleDiffSuiteSelectionFiltersFromOptions(options limitClassDigestAssertionBundleDiffSuiteOptions) limitClassDigestAssertionBundleDiffSuiteSelectionFilters {
	return limitClassDigestAssertionBundleDiffSuiteSelectionFilters{
		IncludeTags:          append([]string(nil), options.IncludeTags...),
		ExcludeTags:          append([]string(nil), options.ExcludeTags...),
		IncludeSuiteProfiles: append([]string(nil), options.IncludeSuiteProfiles...),
		ExcludeSuiteProfiles: append([]string(nil), options.ExcludeSuiteProfiles...),
		Owners:               append([]string(nil), options.Owners...),
		RequireOwner:         options.RequireOwner,
		RequireTag:           options.RequireTag,
		RequireSuiteProfile:  options.RequireSuiteProfile,
		MinSelected:          options.MinSelected,
	}
}

func limitClassDigestAssertionBundleDiffSuiteExplainProfileFromReport(report limitClassDigestAssertionBundleDiffSuiteReport, profileName string) (limitClassDigestAssertionBundleDiffSuiteProfileExplain, error) {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return limitClassDigestAssertionBundleDiffSuiteProfileExplain{}, fmt.Errorf("--explain-profile requires a suite profile name")
	}
	matches := []limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}
	for _, entry := range report.SuiteProfileCatalog {
		if strings.EqualFold(strings.TrimSpace(entry.Name), trimmed) {
			matches = append(matches, entry)
		}
	}
	if len(matches) == 0 {
		return limitClassDigestAssertionBundleDiffSuiteProfileExplain{}, fmt.Errorf("--explain-profile %q did not match any suite profile", trimmed)
	}
	if len(matches) > 1 {
		return limitClassDigestAssertionBundleDiffSuiteProfileExplain{}, fmt.Errorf("--explain-profile %q matched %d suite profiles; profile names must be unique for explain mode", trimmed, len(matches))
	}
	return limitClassDigestAssertionBundleDiffSuiteProfileExplain{
		Suite:              strings.TrimSpace(report.Name),
		Query:              trimmed,
		Profile:            matches[0],
		IncludedProfiles:   limitClassDigestAssertionBundleDiffSuiteExplainProfileIncludedCatalogEntries(report, matches[0]),
		SuiteProfileErrors: append([]string(nil), report.SuiteProfileErrors...),
	}, nil
}

func limitClassDigestAssertionBundleDiffSuiteExplainProfileIncludedCatalogEntries(report limitClassDigestAssertionBundleDiffSuiteReport, profile limitClassDigestAssertionBundleDiffSuiteProfileCatalog) []limitClassDigestAssertionBundleDiffSuiteProfileCatalog {
	if len(profile.ResolvedSuiteProfiles) == 0 || len(report.SuiteProfileCatalog) == 0 {
		return nil
	}
	catalogByName := map[string]limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}
	for _, entry := range report.SuiteProfileCatalog {
		name := strings.TrimSpace(entry.Name)
		if name != "" {
			catalogByName[strings.ToLower(name)] = entry
		}
	}
	self := strings.ToLower(strings.TrimSpace(profile.Name))
	seen := map[string]struct{}{}
	entries := []limitClassDigestAssertionBundleDiffSuiteProfileCatalog{}
	for _, profileName := range profile.ResolvedSuiteProfiles {
		key := strings.ToLower(strings.TrimSpace(profileName))
		if key == "" || key == self {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		entry, ok := catalogByName[key]
		if !ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, entry)
	}
	return entries
}

func formatLimitClassDigestAssertionBundleDiffSuiteCaseExplain(explain limitClassDigestAssertionBundleDiffSuiteCaseExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteCaseExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-case supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteCIPresetExplain(explain limitClassDigestAssertionBundleDiffSuiteCIPresetExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteCIPresetExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-ci-preset supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteCIPresetExplainMarkdown(explain limitClassDigestAssertionBundleDiffSuiteCIPresetExplain) string {
	name := strings.TrimSpace(explain.Name)
	if name == "" {
		name = "ci-preset"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite CI Preset: %s\n\n", name)
	fmt.Fprintf(&builder, "- description: %s\n", explain.Description)
	fmt.Fprintf(&builder, "- honors_explicit_overrides: %t\n", explain.HonorsExplicitOverrides)
	if len(explain.MutuallyExclusive) > 0 {
		fmt.Fprintf(&builder, "- mutually_exclusive: %s\n", strings.Join(explain.MutuallyExclusive, ", "))
	}
	builder.WriteString("\n## Defaults\n\n")
	builder.WriteString("| flag | value | description |\n")
	builder.WriteString("| --- | --- | --- |\n")
	for _, setting := range explain.Defaults {
		fmt.Fprintf(&builder, "| %s | %s | %s |\n", setting.Flag, limitClassDigestAssertionBundleDiffSuiteCIPresetValueText(setting.Value), setting.Description)
	}
	if len(explain.UnsetByDefault) > 0 {
		builder.WriteString("\n## Unset By Default\n\n")
		for _, flag := range explain.UnsetByDefault {
			fmt.Fprintf(&builder, "- %s\n", flag)
		}
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteCIPresetValueText(value interface{}) string {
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

func limitClassDigestAssertionBundleDiffSuiteExplainGateFailuresFromReport(report limitClassDigestAssertionBundleDiffSuiteReport) limitClassDigestAssertionBundleDiffSuiteGateFailureExplain {
	failures := make([]limitClassDigestAssertionBundleDiffSuiteGateFailureDetail, 0, len(report.GateFailures))
	for _, gateFailure := range report.GateFailures {
		gateFailure = strings.TrimSpace(gateFailure)
		if gateFailure == "" {
			continue
		}
		failures = append(failures, limitClassDigestAssertionBundleDiffSuiteExplainGateFailure(report, gateFailure))
	}
	return limitClassDigestAssertionBundleDiffSuiteGateFailureExplain{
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

func limitClassDigestAssertionBundleDiffSuiteExplainGateFailure(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) limitClassDigestAssertionBundleDiffSuiteGateFailureDetail {
	item := limitClassDigestAssertionBundleDiffSuiteGateFailureDetail{
		Gate:        strings.TrimSpace(gateFailure),
		Scope:       limitClassDigestAssertionBundleDiffSuiteGateFailureScope(gateFailure),
		IssueTitle:  limitClassDigestAssertionBundleDiffSuiteGateFailureIssueTitle(report, gateFailure),
		Remediation: limitClassDigestAssertionBundleDiffSuiteGateFailureRemediation(gateFailure),
		CommandHint: limitClassDigestAssertionBundleDiffSuiteGateFailureCommandHint(gateFailure),
	}
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error":
		count := report.SuiteProfileErrorCount
		if count == 0 {
			count = len(report.SuiteProfileErrors)
		}
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(count)
		item.Errors = append([]string(nil), report.SuiteProfileErrors...)
	case "min_selected":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Selected)
		item.Required = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.MinSelected)
	case "expired_waiver":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.ExpiredWaivers)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.WaiverExpired
		})
	case "waiver_expiring":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.ExpiringWaivers)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.WaiverExpiring
		})
	case "fail_on_warning":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Warned)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "warned"
		})
	case "max_warnings":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Warned)
		item.Limit = limitClassDigestAssertionBundleDiffSuiteOptionalLimit(report.MaxWarnings)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "warned"
		})
	case "max_waivers":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Waived)
		item.Limit = limitClassDigestAssertionBundleDiffSuiteOptionalLimit(report.MaxWaivers)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "waived"
		})
	case "fail_on_skipped":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Skipped)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "skipped"
		})
	case "max_skipped":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Skipped)
		item.Limit = limitClassDigestAssertionBundleDiffSuiteOptionalLimit(report.MaxSkipped)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "skipped"
		})
	case "unused_suite_profile":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(len(report.UnusedSuiteProfiles))
		item.Profiles = append([]string(nil), report.UnusedSuiteProfiles...)
	case "unused_baseline":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.UnusedBaselineCount)
		item.BaselineCases = limitClassDigestAssertionBundleDiffSuiteBaselineCaseNames(report.UnusedBaselineCases)
	case "duplicate_case_name":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.DuplicateCaseNameCount)
		item.Cases = append([]string(nil), report.DuplicateCaseNames...)
	case "suite_profile_coverage":
		item.CoveragePercent = limitClassDigestAssertionBundleDiffSuiteFloat64Ptr(report.SuiteProfileCoveragePercent)
		item.RequiredPercent = limitClassDigestAssertionBundleDiffSuiteOptionalLimit(report.MinSuiteProfileCoverage)
		item.Cases = append([]string(nil), report.UnprofiledSelectedCaseNames...)
	case "blocked":
		item.Current = limitClassDigestAssertionBundleDiffSuiteIntPtr(report.Blocked)
		item.Cases = limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report, func(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
			return caseReport.Status == "blocked"
		})
	}
	return item
}

func formatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplain(explain limitClassDigestAssertionBundleDiffSuiteGateFailureExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-gate-failures supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteGateFailureExplainMarkdown(explain limitClassDigestAssertionBundleDiffSuiteGateFailureExplain) string {
	name := strings.TrimSpace(explain.Suite)
	if name == "" {
		name = "limit-class-digest-assertion-bundle-diff-suite"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite Gate Failure Explain: %s\n\n", name)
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
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(gateFailure.Gate),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(gateFailure.Scope),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(gateFailure.IssueTitle),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteOptionalIntText(gateFailure.Current)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteOptionalLimitText(gateFailure.Limit, gateFailure.CoveragePercent, gateFailure.RequiredPercent)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteOptionalIntText(gateFailure.Required)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(gateFailure.Cases, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(gateFailure.Profiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(gateFailure.BaselineCases, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(gateFailure.Errors, "; ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(gateFailure.Remediation),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(gateFailure.CommandHint),
		)
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteGateFailureIssueTitle(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) string {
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
		return limitClassDigestAssertionBundleDiffSuiteSuiteGateIssueTitle(report, gateFailure)
	}
}

func limitClassDigestAssertionBundleDiffSuiteGateFailureScope(gateFailure string) string {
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

func limitClassDigestAssertionBundleDiffSuiteGateFailureRemediation(gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error":
		return "Fix invalid profile references, cycles, duplicate names, empty names, or missing required profile metadata."
	case "min_selected":
		return "Loosen filters or add matching suite cases so the CI job proves the intended assertion surface."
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
		return "Review blocked assertion bundle diffs, fix unexpected drift, or add a time-boxed waiver for accepted drift."
	default:
		return "Inspect the suite report and adjust the manifest or CI gate configuration deliberately."
	}
}

func limitClassDigestAssertionBundleDiffSuiteGateFailureCommandHint(gateFailure string) string {
	switch strings.TrimSpace(gateFailure) {
	case "suite_profile_error", "unused_suite_profile", "suite_profile_coverage":
		return "iket gateway limit-class-digest-assertion-bundle-diff-suite --file <suite> --list-suite-profiles --format markdown"
	case "min_selected", "fail_on_skipped", "max_skipped":
		return "iket gateway limit-class-digest-assertion-bundle-diff-suite --file <suite> --explain-selection <case> --format markdown"
	case "blocked", "expired_waiver", "waiver_expiring", "fail_on_warning", "max_warnings", "max_waivers":
		return "iket gateway limit-class-digest-assertion-bundle-diff-suite --file <suite> --explain-case <case> --format markdown"
	default:
		return "iket gateway limit-class-digest-assertion-bundle-diff-suite --file <suite> --format markdown"
	}
}

func limitClassDigestAssertionBundleDiffSuiteCaseNamesWhere(report limitClassDigestAssertionBundleDiffSuiteReport, matches func(limitClassDigestAssertionBundleDiffSuiteCaseReport) bool) []string {
	names := []string{}
	for _, caseReport := range report.Cases {
		if matches(caseReport) {
			names = append(names, limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport))
		}
	}
	return names
}

func limitClassDigestAssertionBundleDiffSuiteBaselineCaseNames(cases []limitClassDigestAssertionBundleDiffSuiteBaselineCase) []string {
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

func limitClassDigestAssertionBundleDiffSuiteIntPtr(value int) *int {
	return &value
}

func limitClassDigestAssertionBundleDiffSuiteFloat64Ptr(value float64) *float64 {
	return &value
}

func limitClassDigestAssertionBundleDiffSuiteOptionalLimit(value *int) *int {
	if value == nil {
		return nil
	}
	return limitClassDigestAssertionBundleDiffSuiteIntPtr(*value)
}

func limitClassDigestAssertionBundleDiffSuiteOptionalIntText(value *int) string {
	if value == nil {
		return ""
	}
	return fmt.Sprintf("%d", *value)
}

func limitClassDigestAssertionBundleDiffSuiteOptionalLimitText(limit *int, coverage *float64, requiredPercent *int) string {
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

func formatLimitClassDigestAssertionBundleDiffSuiteProfileExplain(explain limitClassDigestAssertionBundleDiffSuiteProfileExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteProfileExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-profile supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteProfileExplainMarkdown(explain limitClassDigestAssertionBundleDiffSuiteProfileExplain) string {
	profile := explain.Profile
	name := strings.TrimSpace(profile.Name)
	if name == "" {
		name = explain.Query
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite Profile Explain: %s\n\n", name)
	if explain.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", explain.Suite)
	}
	fmt.Fprintf(&builder, "- query: %s\n", explain.Query)
	if len(explain.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(explain.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Resolved Suite Profile\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "owner", profile.Owner)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(profile.Tags, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(profile.SuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "resolved_suite_profiles", strings.Join(profile.ResolvedSuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "severity", profile.Severity)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "diff_profiles", strings.Join(profile.DiffProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "bundles", strings.Join(profile.Bundles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fields", strings.Join(profile.Fields, ", "))
	if profile.FailOnChange != nil {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fail_on_change", fmt.Sprintf("%t", *profile.FailOnChange))
	}
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "errors", strings.Join(profile.Errors, "; "))
	if len(explain.IncludedProfiles) > 0 {
		builder.WriteString("\n## Included Profiles\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Diff Profiles | Bundles | Fields | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range explain.IncludedProfiles {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Name),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Owner),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.DiffProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Bundles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Fields, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteCaseCatalogFromReport(report limitClassDigestAssertionBundleDiffSuiteReport) limitClassDigestAssertionBundleDiffSuiteCaseCatalog {
	catalog := limitClassDigestAssertionBundleDiffSuiteCaseCatalog{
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
		Cases:                       make([]limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry, 0, len(report.Cases)),
		SuiteProfileCatalog:         append([]limitClassDigestAssertionBundleDiffSuiteProfileCatalog(nil), report.SuiteProfileCatalog...),
		StatusSummary:               append([]limitClassDigestAssertionBundleDiffSuiteStatusSummary(nil), report.StatusSummary...),
		OwnerSummary:                append([]limitClassDigestAssertionBundleDiffSuiteOwnerSummary(nil), report.OwnerSummary...),
		TagSummary:                  append([]limitClassDigestAssertionBundleDiffSuiteTagSummary(nil), report.TagSummary...),
		SeveritySummary:             append([]limitClassDigestAssertionBundleDiffSuiteSeveritySummary(nil), report.SeveritySummary...),
		SuiteProfileSummary:         append([]limitClassDigestAssertionBundleDiffSuiteProfileSummary(nil), report.SuiteProfileSummary...),
		WaiverSummary:               append([]limitClassDigestAssertionBundleDiffSuiteWaiverSummary(nil), report.WaiverSummary...),
	}
	for _, caseReport := range report.Cases {
		entry := limitClassDigestAssertionBundleDiffSuiteCaseCatalogEntry{
			Name:           limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
			Selected:       caseReport.Status != "skipped",
			Status:         strings.TrimSpace(caseReport.Status),
			Reason:         strings.TrimSpace(caseReport.Reason),
			Owner:          strings.TrimSpace(caseReport.Owner),
			Tags:           append([]string(nil), caseReport.Tags...),
			Severity:       strings.TrimSpace(caseReport.Severity),
			SuiteProfiles:  append([]string(nil), caseReport.SuiteProfiles...),
			FromProfile:    strings.TrimSpace(caseReport.FromProfile),
			ToProfile:      strings.TrimSpace(caseReport.ToProfile),
			DiffProfiles:   append([]string(nil), caseReport.DiffProfiles...),
			Bundles:        append([]string(nil), caseReport.Bundles...),
			Fields:         append([]string(nil), caseReport.Fields...),
			FailOnChange:   limitClassDigestAssertionBundleDiffSuiteBoolPointerCopy(caseReport.FailOnChange),
			Path:           strings.TrimSpace(caseReport.Path),
			WaiverExpired:  caseReport.WaiverExpired,
			WaiverExpiring: caseReport.WaiverExpiring,
			MetadataErrors: append([]string(nil), caseReport.MetadataErrors...),
			Error:          strings.TrimSpace(caseReport.Error),
		}
		if caseReport.Waiver != nil {
			entry.WaiverUntil = strings.TrimSpace(caseReport.Waiver.Until)
			entry.WaiverExpiresAt = strings.TrimSpace(caseReport.Waiver.ExpiresAt)
		}
		catalog.Cases = append(catalog.Cases, entry)
	}
	return catalog
}

func formatLimitClassDigestAssertionBundleDiffSuiteCaseCatalog(report limitClassDigestAssertionBundleDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	catalog := limitClassDigestAssertionBundleDiffSuiteCaseCatalogFromReport(report)
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(catalog, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteCaseCatalogMarkdown(catalog)), nil
	default:
		return nil, fmt.Errorf("--list-cases supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteCaseCatalogMarkdown(catalog limitClassDigestAssertionBundleDiffSuiteCaseCatalog) string {
	var builder strings.Builder
	builder.WriteString("# Iket Limit Class Digest Assertion Bundle Diff Suite Case Catalog\n\n")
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
	builder.WriteString("\n| Case | Selected | Status | Owner | Tags | Suite Profiles | Severity | From Profile | To Profile | Diff Profiles | Bundles | Fields | Fail On Change | Waiver | Reason |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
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
			"| %s | %t | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Name),
			entry.Selected,
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Status),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Owner),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Severity),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.FromProfile),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.ToProfile),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.DiffProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Bundles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Fields, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteBoolPointerText(entry.FailOnChange)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(waiver),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(reason),
		)
	}
	return builder.String()
}

func formatLimitClassDigestAssertionBundleDiffSuiteSelectionExplain(explain limitClassDigestAssertionBundleDiffSuiteSelectionExplain, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(explain, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteSelectionExplainMarkdown(explain)), nil
	default:
		return nil, fmt.Errorf("--explain-selection supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteSelectionExplainMarkdown(explain limitClassDigestAssertionBundleDiffSuiteSelectionExplain) string {
	entry := explain.Case
	name := strings.TrimSpace(entry.Name)
	if name == "" {
		name = explain.Query
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite Selection Explain: %s\n\n", name)
	if explain.Suite != "" {
		fmt.Fprintf(&builder, "- suite: %s\n", explain.Suite)
	}
	fmt.Fprintf(&builder, "- query: %s\n", explain.Query)
	fmt.Fprintf(&builder, "- selected: %t\n", explain.Selected)
	if explain.Status != "" {
		fmt.Fprintf(&builder, "- status: %s\n", explain.Status)
	}
	if explain.Reason != "" {
		fmt.Fprintf(&builder, "- reason: %s\n", explain.Reason)
	}
	if len(explain.SuiteProfileErrors) > 0 {
		fmt.Fprintf(&builder, "- suite_profile_errors: %s\n", strings.Join(explain.SuiteProfileErrors, "; "))
	}
	builder.WriteString("\n## Resolved Case\n\n")
	builder.WriteString("| Field | Value |\n")
	builder.WriteString("| --- | --- |\n")
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "owner", entry.Owner)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(entry.Tags, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(entry.SuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "severity", entry.Severity)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "from_profile", entry.FromProfile)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "to_profile", entry.ToProfile)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "diff_profiles", strings.Join(entry.DiffProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "bundles", strings.Join(entry.Bundles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fields", strings.Join(entry.Fields, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fail_on_change", limitClassDigestAssertionBundleDiffSuiteBoolPointerText(entry.FailOnChange))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "path", entry.Path)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_until", entry.WaiverUntil)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expires_at", entry.WaiverExpiresAt)
	if entry.WaiverExpired {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expired", "true")
	}
	if entry.WaiverExpiring {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expiring", "true")
	}
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "metadata_errors", strings.Join(entry.MetadataErrors, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "error", entry.Error)

	builder.WriteString("\n## Selection Inputs\n\n")
	builder.WriteString("| Filter | Value |\n")
	builder.WriteString("| --- | --- |\n")
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "include_tags", strings.Join(explain.Filters.IncludeTags, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "exclude_tags", strings.Join(explain.Filters.ExcludeTags, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "include_suite_profiles", strings.Join(explain.Filters.IncludeSuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "exclude_suite_profiles", strings.Join(explain.Filters.ExcludeSuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "owners", strings.Join(explain.Filters.Owners, ", "))
	if explain.Filters.RequireOwner {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "require_owner", "true")
	}
	if explain.Filters.RequireTag {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "require_tag", "true")
	}
	if explain.Filters.RequireSuiteProfile {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "require_suite_profile", "true")
	}
	if explain.Filters.MinSelected > 0 {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "min_selected", strconv.Itoa(explain.Filters.MinSelected))
	}
	if len(explain.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Matching Suite Profiles\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Diff Profiles | Bundles | Fields | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, profile := range explain.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(profile.Name),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(profile.Owner),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.Tags, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.SuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.ResolvedSuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.DiffProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.Bundles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.Fields, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(profile.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogReportFromReport(report limitClassDigestAssertionBundleDiffSuiteReport) limitClassDigestAssertionBundleDiffSuiteProfileCatalogReport {
	return limitClassDigestAssertionBundleDiffSuiteProfileCatalogReport{
		Suite:                       strings.TrimSpace(report.Name),
		Total:                       len(report.SuiteProfileCatalog),
		ErrorCount:                  report.SuiteProfileErrorCount,
		Errors:                      append([]string(nil), report.SuiteProfileErrors...),
		DefinedSuiteProfiles:        append([]string(nil), report.DefinedSuiteProfiles...),
		UnusedSuiteProfiles:         append([]string(nil), report.UnusedSuiteProfiles...),
		SuiteProfileSummary:         append([]limitClassDigestAssertionBundleDiffSuiteProfileSummary(nil), report.SuiteProfileSummary...),
		SuiteProfileCatalog:         append([]limitClassDigestAssertionBundleDiffSuiteProfileCatalog(nil), report.SuiteProfileCatalog...),
		ProfiledSelectedCases:       report.ProfiledSelectedCases,
		UnprofiledSelectedCases:     report.UnprofiledSelectedCases,
		SuiteProfileCoveragePercent: report.SuiteProfileCoveragePercent,
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteProfileCatalogReport(report limitClassDigestAssertionBundleDiffSuiteReport, format string) ([]byte, error) {
	normalizedFormat, err := normalizeLimitClassDigestAssertionBundleDiffSuiteReportFormat(format)
	if err != nil {
		return nil, err
	}
	catalog := limitClassDigestAssertionBundleDiffSuiteProfileCatalogReportFromReport(report)
	switch normalizedFormat {
	case "json":
		return json.MarshalIndent(catalog, "", "  ")
	case "markdown":
		return []byte(formatLimitClassDigestAssertionBundleDiffSuiteProfileCatalogMarkdown(catalog)), nil
	default:
		return nil, fmt.Errorf("--list-suite-profiles supports --format json or markdown")
	}
}

func formatLimitClassDigestAssertionBundleDiffSuiteProfileCatalogMarkdown(catalog limitClassDigestAssertionBundleDiffSuiteProfileCatalogReport) string {
	var builder strings.Builder
	builder.WriteString("# Iket Limit Class Digest Assertion Bundle Diff Suite Profile Catalog\n\n")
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
	builder.WriteString("\n| Suite Profile | Owner | Tags | Severity | Includes | Resolved | Diff Profiles | Bundles | Fields | Fail On Change | Cases | Selected | Case Names | Selected Case Names | Errors |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- |\n")
	summaryByName := map[string]limitClassDigestAssertionBundleDiffSuiteProfileSummary{}
	for _, summary := range catalog.SuiteProfileSummary {
		summaryByName[strings.ToLower(strings.TrimSpace(summary.Name))] = summary
	}
	for _, entry := range catalog.SuiteProfileCatalog {
		summary := summaryByName[strings.ToLower(strings.TrimSpace(entry.Name))]
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %d | %s | %s | %s |\n",
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Name),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Owner),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Severity),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.DiffProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Bundles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Fields, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteBoolPointerText(entry.FailOnChange)),
			summary.Total,
			summary.Selected,
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.CaseNames, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SelectedCaseNames, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
		)
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteBoolPointerText(value *bool) string {
	if value == nil {
		return ""
	}
	return fmt.Sprintf("%t", *value)
}

func limitClassDigestAssertionBundleDiffSuiteBoolPointerCopy(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func formatLimitClassDigestAssertionBundleDiffSuiteCaseExplainMarkdown(explain limitClassDigestAssertionBundleDiffSuiteCaseExplain) string {
	caseReport := explain.Case
	name := limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport)
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite Case Explain: %s\n\n", name)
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
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "owner", caseReport.Owner)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "tags", strings.Join(caseReport.Tags, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "suite_profiles", strings.Join(caseReport.SuiteProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "severity", caseReport.Severity)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "from_profile", caseReport.FromProfile)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "to_profile", caseReport.ToProfile)
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "diff_profiles", strings.Join(caseReport.DiffProfiles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "bundles", strings.Join(caseReport.Bundles, ", "))
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fields", strings.Join(caseReport.Fields, ", "))
	if caseReport.FailOnChange != nil {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "fail_on_change", fmt.Sprintf("%t", *caseReport.FailOnChange))
	}
	limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "path", caseReport.Path)
	if caseReport.Waiver != nil {
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_until", caseReport.Waiver.Until)
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_reason", caseReport.Waiver.Reason)
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_blocked_reasons", strings.Join(caseReport.Waiver.BlockedReasons, ", "))
		if caseReport.Waiver.ExpiresAt != "" {
			limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expires_at", caseReport.Waiver.ExpiresAt)
		}
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expired", fmt.Sprintf("%t", caseReport.WaiverExpired))
		limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(&builder, "waiver_expiring", fmt.Sprintf("%t", caseReport.WaiverExpiring))
	}
	if len(explain.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Resolved Suite Profiles\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Diff Profiles | Bundles | Fields | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range explain.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Name),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Owner),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.DiffProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Bundles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Fields, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteExplainMarkdownRow(builder *strings.Builder, field string, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	fmt.Fprintf(builder, "| %s | %s |\n", limitClassDigestAssertionBundleDiffSuiteMarkdownCell(field), limitClassDigestAssertionBundleDiffSuiteMarkdownCell(value))
}

func formatLimitClassDigestAssertionBundleDiffSuiteMarkdown(report limitClassDigestAssertionBundleDiffSuiteReport) string {
	name := strings.TrimSpace(report.Name)
	if name == "" {
		name = "limit-class-digest-assertion-bundle-diff-suite"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "# Iket Limit Class Digest Assertion Bundle Diff Suite: %s\n\n", name)
	if report.ValidationOnly {
		builder.WriteString("- validation_only: true\n")
	}
	if report.StrictCI {
		builder.WriteString("- strict_ci: true\n")
	}
	if report.AdoptionCI {
		builder.WriteString("- adoption_ci: true\n")
	}
	fmt.Fprintf(&builder, "- total: %d\n", report.Total)
	fmt.Fprintf(&builder, "- selected: %d\n", report.Selected)
	if report.Validated > 0 || report.ValidationOnly {
		fmt.Fprintf(&builder, "- validated: %d\n", report.Validated)
	}
	fmt.Fprintf(&builder, "- passed: %d\n", report.Passed)
	fmt.Fprintf(&builder, "- blocked: %d\n", report.Blocked)
	fmt.Fprintf(&builder, "- warned: %d\n", report.Warned)
	fmt.Fprintf(&builder, "- waived: %d\n", report.Waived)
	if report.BaselineApplied || report.Baselined > 0 || report.BaselineMisses > 0 {
		fmt.Fprintf(&builder, "- baselined: %d\n", report.Baselined)
		fmt.Fprintf(&builder, "- baseline_misses: %d\n", report.BaselineMisses)
		if report.UnusedBaselineCount > 0 {
			fmt.Fprintf(&builder, "- unused_baseline_count: %d\n", report.UnusedBaselineCount)
			fmt.Fprintf(&builder, "- unused_baseline_cases: %s\n", limitClassDigestAssertionBundleDiffSuiteBaselineCasesText(report.UnusedBaselineCases))
		}
	}
	if report.ExpiredWaivers > 0 || report.ExpiringWaivers > 0 {
		fmt.Fprintf(&builder, "- expired_waivers: %d\n", report.ExpiredWaivers)
		fmt.Fprintf(&builder, "- expiring_waivers: %d\n", report.ExpiringWaivers)
	}
	if report.MetadataErrors > 0 {
		fmt.Fprintf(&builder, "- metadata_errors: %d\n", report.MetadataErrors)
	}
	fmt.Fprintf(&builder, "- skipped: %d\n", report.Skipped)
	if report.FailOnSkipped {
		fmt.Fprintf(&builder, "- fail_on_skipped: true\n")
	}
	if report.MaxSkipped != nil {
		fmt.Fprintf(&builder, "- max_skipped: %d\n", *report.MaxSkipped)
	}
	fmt.Fprintf(&builder, "- errors: %d\n", report.Errors)
	if len(report.GateFailures) > 0 {
		fmt.Fprintf(&builder, "- gate_failures: %s\n", strings.Join(report.GateFailures, ", "))
	}
	if report.Selected > 0 || report.MinSuiteProfileCoverage != nil {
		fmt.Fprintf(&builder, "- profiled_selected_cases: %d\n", report.ProfiledSelectedCases)
		fmt.Fprintf(&builder, "- unprofiled_selected_cases: %d\n", report.UnprofiledSelectedCases)
		if len(report.UnprofiledSelectedCaseNames) > 0 {
			fmt.Fprintf(&builder, "- unprofiled_selected_case_names: %s\n", strings.Join(report.UnprofiledSelectedCaseNames, ", "))
		}
		fmt.Fprintf(&builder, "- suite_profile_coverage_percent: %.2f\n", report.SuiteProfileCoveragePercent)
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
			fmt.Fprintf(&builder, "- duplicate_case_name_details: %s\n", limitClassDigestAssertionBundleDiffSuiteDuplicateNameDetailsText(report.DuplicateCaseNameDetails))
		}
	}
	if len(report.UnprofiledCases) > 0 {
		fmt.Fprintf(&builder, "- unprofiled_cases: %s\n", strings.Join(report.UnprofiledCases, ", "))
	}
	if len(report.SuiteProfileCatalog) > 0 {
		builder.WriteString("\n## Suite Profile Catalog\n\n")
		builder.WriteString("| Suite Profile | Owner | Tags | Includes | Resolved | Diff Profiles | Bundles | Fields | Errors |\n")
		builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, entry := range report.SuiteProfileCatalog {
			fmt.Fprintf(
				&builder,
				"| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Name),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(entry.Owner),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Tags, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.SuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.ResolvedSuiteProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.DiffProfiles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Bundles, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Fields, ", ")),
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(entry.Errors, "; ")),
			)
		}
	}
	if len(report.StatusSummary) > 0 {
		builder.WriteString("\n## Status Summary\n\n")
		builder.WriteString("| Status | Cases | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
		for _, status := range report.StatusSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(status.Status),
				status.Cases,
				status.MetadataErrors,
				status.ExpiredWaivers,
				status.ExpiringWaivers,
			)
		}
	}
	if len(report.WaiverSummary) > 0 {
		builder.WriteString("\n## Waiver Summary\n\n")
		builder.WriteString("| Waiver State | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, waiver := range report.WaiverSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(waiver.State),
				waiver.Cases,
				waiver.Selected,
				waiver.Skipped,
				waiver.Passed,
				waiver.Validated,
				waiver.Blocked,
				waiver.Warned,
				waiver.Waived,
				waiver.Baselined,
				waiver.Errors,
				waiver.MetadataErrors,
				waiver.ExpiredWaivers,
				waiver.ExpiringWaivers,
			)
		}
	}
	if len(report.BaselineSummary) > 0 {
		builder.WriteString("\n## Baseline Summary\n\n")
		builder.WriteString("| Baseline State | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, baseline := range report.BaselineSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(baseline.State),
				baseline.Cases,
				baseline.Selected,
				baseline.Skipped,
				baseline.Passed,
				baseline.Validated,
				baseline.Blocked,
				baseline.Warned,
				baseline.Waived,
				baseline.Baselined,
				baseline.Errors,
				baseline.MetadataErrors,
				baseline.ExpiredWaivers,
				baseline.ExpiringWaivers,
			)
		}
	}
	if len(report.ReasonSummary) > 0 {
		builder.WriteString("\n## Reason Summary\n\n")
		builder.WriteString("| Reason | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, reason := range report.ReasonSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(reason.Reason),
				reason.Cases,
				reason.Selected,
				reason.Skipped,
				reason.Passed,
				reason.Validated,
				reason.Blocked,
				reason.Warned,
				reason.Waived,
				reason.Baselined,
				reason.Errors,
				reason.MetadataErrors,
				reason.ExpiredWaivers,
				reason.ExpiringWaivers,
			)
		}
	}
	if len(report.SuiteProfileSummary) > 0 {
		builder.WriteString("\n## Suite Profile Summary\n\n")
		builder.WriteString("| Suite Profile | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, profile := range report.SuiteProfileSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(profile.Name),
				profile.Total,
				profile.Selected,
				profile.Skipped,
				profile.Passed,
				profile.Validated,
				profile.Blocked,
				profile.Warned,
				profile.Waived,
				profile.Baselined,
				profile.Errors,
				profile.MetadataErrors,
				profile.ExpiredWaivers,
				profile.ExpiringWaivers,
			)
		}
	}
	if len(report.OwnerSummary) > 0 {
		builder.WriteString("\n## Owner Summary\n\n")
		builder.WriteString("| Owner | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, owner := range report.OwnerSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(owner.Owner),
				owner.Cases,
				owner.Selected,
				owner.Skipped,
				owner.Passed,
				owner.Validated,
				owner.Blocked,
				owner.Warned,
				owner.Waived,
				owner.Baselined,
				owner.Errors,
				owner.MetadataErrors,
				owner.ExpiredWaivers,
				owner.ExpiringWaivers,
			)
		}
	}
	if len(report.TagSummary) > 0 {
		builder.WriteString("\n## Tag Summary\n\n")
		builder.WriteString("| Tag | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, tag := range report.TagSummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(tag.Tag),
				tag.Cases,
				tag.Selected,
				tag.Skipped,
				tag.Passed,
				tag.Validated,
				tag.Blocked,
				tag.Warned,
				tag.Waived,
				tag.Baselined,
				tag.Errors,
				tag.MetadataErrors,
				tag.ExpiredWaivers,
				tag.ExpiringWaivers,
			)
		}
	}
	if len(report.SeveritySummary) > 0 {
		builder.WriteString("\n## Severity Summary\n\n")
		builder.WriteString("| Severity | Cases | Selected | Skipped | Passed | Validated | Blocked | Warned | Waived | Baselined | Errors | Metadata Errors | Expired Waivers | Expiring Waivers |\n")
		builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, severity := range report.SeveritySummary {
			fmt.Fprintf(
				&builder,
				"| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
				limitClassDigestAssertionBundleDiffSuiteMarkdownCell(severity.Severity),
				severity.Cases,
				severity.Selected,
				severity.Skipped,
				severity.Passed,
				severity.Validated,
				severity.Blocked,
				severity.Warned,
				severity.Waived,
				severity.Baselined,
				severity.Errors,
				severity.MetadataErrors,
				severity.ExpiredWaivers,
				severity.ExpiringWaivers,
			)
		}
	}
	builder.WriteString("\n| Case | Owner | Tags | Suite Profiles | Severity | Status | Reason | Waiver | Baseline | From | To | Diff Profiles | Bundles | Fields |\n")
	builder.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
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
		baseline := ""
		if caseReport.BaselineMatched {
			baseline = "matched"
		} else if caseReport.BaselineFingerprint != "" {
			baseline = caseReport.BaselineFingerprint
		}
		fmt.Fprintf(
			&builder,
			"| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(caseReport.Owner),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(caseReport.Tags, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(caseReport.SuiteProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(caseReport.Severity),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(caseReport.Status),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(limitClassDigestAssertionBundleDiffSuiteCaseIssueTitle(caseReport)),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(waiver),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(baseline),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(caseReport.FromProfile),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(caseReport.ToProfile),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(caseReport.DiffProfiles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(caseReport.Bundles, ", ")),
			limitClassDigestAssertionBundleDiffSuiteMarkdownCell(strings.Join(caseReport.Fields, ", ")),
		)
	}
	return builder.String()
}

func limitClassDigestAssertionBundleDiffSuiteMarkdownCell(value string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(value, "\n", "<br>"))
	if trimmed == "" {
		return "-"
	}
	return strings.ReplaceAll(trimmed, "|", "\\|")
}

func limitClassDigestAssertionBundleDiffSuiteCaseIssueTitle(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	switch {
	case caseReport.Error != "":
		return caseReport.Error
	case len(caseReport.MetadataErrors) > 0:
		return "metadata_errors=" + strings.Join(caseReport.MetadataErrors, ",")
	case caseReport.BaselineMatched:
		return "baselined=" + limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport)
	case caseReport.WaiverExpired:
		return "waiver expired"
	case caseReport.WaiverExpiring:
		return "waiver expiring"
	case len(caseReport.BlockedReasons) > 0:
		return strings.Join(caseReport.BlockedReasons, ",")
	case caseReport.Reason != "":
		return caseReport.Reason
	case caseReport.Status != "":
		return "status=" + caseReport.Status
	default:
		return "limit-class-digest-assertion-bundle-diff-suite case"
	}
}

func limitClassDigestAssertionBundleDiffSuiteCaseCIMessage(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	lines := []string{
		"suite=" + limitClassDigestAssertionBundleDiffSuiteReportName(report),
		"case=" + limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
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
	if caseReport.FromProfile != "" {
		lines = append(lines, "from_profile="+caseReport.FromProfile)
	}
	if caseReport.ToProfile != "" {
		lines = append(lines, "to_profile="+caseReport.ToProfile)
	}
	if len(caseReport.DiffProfiles) > 0 {
		lines = append(lines, "diff_profiles="+strings.Join(caseReport.DiffProfiles, ","))
	}
	if len(caseReport.Bundles) > 0 {
		lines = append(lines, "bundles="+strings.Join(caseReport.Bundles, ","))
	}
	if len(caseReport.Fields) > 0 {
		lines = append(lines, "fields="+strings.Join(caseReport.Fields, ","))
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
	if len(caseReport.ChangedFields) > 0 {
		lines = append(lines, "changed_fields="+strings.Join(caseReport.ChangedFields, ","))
	}
	if len(caseReport.UnexpectedChangedFields) > 0 {
		lines = append(lines, "unexpected_changed_fields="+strings.Join(caseReport.UnexpectedChangedFields, ","))
	}
	if len(caseReport.AssertionFailures) > 0 {
		lines = append(lines, fmt.Sprintf("assertion_failures=%d", len(caseReport.AssertionFailures)))
	}
	if caseReport.Error != "" {
		lines = append(lines, "error="+caseReport.Error)
	}
	return strings.Join(lines, "\n")
}

func limitClassDigestAssertionBundleDiffSuiteProfileCatalogCIMessage(report limitClassDigestAssertionBundleDiffSuiteReport, entry limitClassDigestAssertionBundleDiffSuiteProfileCatalog) string {
	lines := []string{
		"suite=" + limitClassDigestAssertionBundleDiffSuiteReportName(report),
		"suite_profile=" + strings.TrimSpace(entry.Name),
	}
	if entry.Owner != "" {
		lines = append(lines, "owner="+entry.Owner)
	}
	if len(entry.Tags) > 0 {
		lines = append(lines, "tags="+strings.Join(entry.Tags, ","))
	}
	if entry.Severity != "" {
		lines = append(lines, "severity="+entry.Severity)
	}
	if len(entry.SuiteProfiles) > 0 {
		lines = append(lines, "suite_profiles="+strings.Join(entry.SuiteProfiles, ","))
	}
	if len(entry.ResolvedSuiteProfiles) > 0 {
		lines = append(lines, "resolved_suite_profiles="+strings.Join(entry.ResolvedSuiteProfiles, ","))
	}
	if len(entry.DiffProfiles) > 0 {
		lines = append(lines, "diff_profiles="+strings.Join(entry.DiffProfiles, ","))
	}
	if len(entry.Bundles) > 0 {
		lines = append(lines, "bundles="+strings.Join(entry.Bundles, ","))
	}
	if len(entry.Fields) > 0 {
		lines = append(lines, "fields="+strings.Join(entry.Fields, ","))
	}
	if entry.FailOnChange != nil {
		lines = append(lines, fmt.Sprintf("fail_on_change=%t", *entry.FailOnChange))
	}
	if len(entry.Errors) > 0 {
		lines = append(lines, "suite_profile_errors="+strings.Join(entry.Errors, ","))
	}
	return strings.Join(lines, "\n")
}

func limitClassDigestAssertionBundleDiffSuiteSuiteGateIssueTitle(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) string {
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

func limitClassDigestAssertionBundleDiffSuiteSuiteGateCIMessage(report limitClassDigestAssertionBundleDiffSuiteReport, gateFailure string) string {
	lines := []string{
		"suite=" + limitClassDigestAssertionBundleDiffSuiteReportName(report),
		"gate_failure=" + strings.TrimSpace(gateFailure),
		"message=" + limitClassDigestAssertionBundleDiffSuiteSuiteGateIssueTitle(report, gateFailure),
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
		lines = append(lines, "unused_baseline_cases="+limitClassDigestAssertionBundleDiffSuiteBaselineCasesText(report.UnusedBaselineCases))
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

func limitClassDigestAssertionBundleDiffSuiteReportName(report limitClassDigestAssertionBundleDiffSuiteReport) string {
	name := strings.TrimSpace(report.Name)
	if name == "" {
		return "limit-class-digest-assertion-bundle-diff-suite"
	}
	return name
}

func limitClassDigestAssertionBundleDiffSuiteCaseName(index int, suiteCase limitClassDigestAssertionBundleDiffSuiteCase) string {
	name := strings.TrimSpace(suiteCase.Name)
	if name != "" {
		return name
	}
	return fmt.Sprintf("case-%d", index+1)
}

func limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	name := strings.TrimSpace(caseReport.Name)
	if name != "" {
		return name
	}
	return "unnamed-case"
}

func applyLimitClassDigestAssertionBundleDiffSuiteBaseline(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport, baseline *limitClassDigestAssertionBundleDiffSuiteBaseline) (limitClassDigestAssertionBundleDiffSuiteCaseReport, bool, bool) {
	status := limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport)
	if !limitClassDigestAssertionBundleDiffSuiteStatusBaselineEligible(status) {
		return caseReport, false, false
	}
	fingerprint := limitClassDigestAssertionBundleDiffSuiteCaseBaselineFingerprint(caseReport)
	caseReport.BaselineFingerprint = fingerprint
	if baseline == nil {
		return caseReport, false, false
	}
	if !limitClassDigestAssertionBundleDiffSuiteBaselineContains(*baseline, limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport), fingerprint) {
		return caseReport, false, true
	}
	caseReport.OriginalStatus = status
	caseReport.BaselineMatched = true
	caseReport.Status = "baselined"
	return caseReport, true, false
}

func limitClassDigestAssertionBundleDiffSuiteBaselineContains(baseline limitClassDigestAssertionBundleDiffSuiteBaseline, name string, fingerprint string) bool {
	name = strings.TrimSpace(name)
	fingerprint = strings.TrimSpace(fingerprint)
	for _, baselineCase := range baseline.Cases {
		if strings.TrimSpace(baselineCase.Name) == name && strings.TrimSpace(baselineCase.Fingerprint) == fingerprint {
			return true
		}
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteUnusedBaselineCases(baseline *limitClassDigestAssertionBundleDiffSuiteBaseline, cases []limitClassDigestAssertionBundleDiffSuiteCaseReport) []limitClassDigestAssertionBundleDiffSuiteBaselineCase {
	if baseline == nil || len(baseline.Cases) == 0 {
		return nil
	}
	used := map[string]struct{}{}
	for _, caseReport := range cases {
		key := limitClassDigestAssertionBundleDiffSuiteBaselineCaseKey(limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport), caseReport.BaselineFingerprint)
		if key != "" {
			used[key] = struct{}{}
		}
	}
	unused := make([]limitClassDigestAssertionBundleDiffSuiteBaselineCase, 0)
	for _, baselineCase := range baseline.Cases {
		key := limitClassDigestAssertionBundleDiffSuiteBaselineCaseKey(baselineCase.Name, baselineCase.Fingerprint)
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

func limitClassDigestAssertionBundleDiffSuiteBaselineCaseKey(name string, fingerprint string) string {
	name = strings.TrimSpace(name)
	fingerprint = strings.TrimSpace(fingerprint)
	if name == "" || fingerprint == "" {
		return ""
	}
	return name + "\x00" + fingerprint
}

func limitClassDigestAssertionBundleDiffSuiteBaselineCasesText(cases []limitClassDigestAssertionBundleDiffSuiteBaselineCase) string {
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

func limitClassDigestAssertionBundleDiffSuiteCaseBaselineFingerprint(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	blockedReasons := normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(caseReport.BlockedReasons)
	changedFields := normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.ChangedFields)
	unexpectedChangedFields := normalizedLimitClassDigestAssertionBundleDiffSuiteList(caseReport.UnexpectedChangedFields)
	assertionFailures := limitClassDigestAssertionBundleDiffSuiteAssertionFailureSignatures(caseReport.AssertionFailures)
	payload := struct {
		Name                    string   `json:"name"`
		Status                  string   `json:"status"`
		Severity                string   `json:"severity,omitempty"`
		Path                    string   `json:"path,omitempty"`
		Reason                  string   `json:"reason,omitempty"`
		BlockedReasons          []string `json:"blocked_reasons,omitempty"`
		ChangedFields           []string `json:"changed_fields,omitempty"`
		UnexpectedChangedFields []string `json:"unexpected_changed_fields,omitempty"`
		AssertionFailures       []string `json:"assertion_failures,omitempty"`
	}{
		Name:                    limitClassDigestAssertionBundleDiffSuiteCaseReportName(caseReport),
		Status:                  limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport),
		Severity:                strings.TrimSpace(caseReport.Severity),
		Path:                    strings.TrimSpace(caseReport.Path),
		Reason:                  strings.TrimSpace(caseReport.Reason),
		BlockedReasons:          blockedReasons,
		ChangedFields:           changedFields,
		UnexpectedChangedFields: unexpectedChangedFields,
		AssertionFailures:       assertionFailures,
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func limitClassDigestAssertionBundleDiffSuiteAssertionFailureSignatures(failures []limitClassDigestAssertionBundleDiffSuiteAssertionFailure) []string {
	signatures := make([]string, 0, len(failures))
	for _, failure := range failures {
		data, _ := json.Marshal(failure)
		signature := strings.TrimSpace(string(data))
		if signature != "" {
			signatures = append(signatures, signature)
		}
	}
	sort.Strings(signatures)
	return signatures
}

func normalizedLimitClassDigestAssertionBundleDiffSuiteBlockedReasons(reasons []string) []string {
	normalized := normalizedLimitClassDigestAssertionBundleDiffSuiteList(reasons)
	sort.Slice(normalized, func(i, j int) bool {
		return strings.ToLower(normalized[i]) < strings.ToLower(normalized[j])
	})
	return normalized
}

func limitClassDigestAssertionBundleDiffSuiteCaseBaselineStatus(caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) string {
	if strings.TrimSpace(caseReport.OriginalStatus) != "" {
		return strings.TrimSpace(caseReport.OriginalStatus)
	}
	return strings.TrimSpace(caseReport.Status)
}

func limitClassDigestAssertionBundleDiffSuiteStatusBaselineEligible(status string) bool {
	switch strings.TrimSpace(status) {
	case "blocked", "warned":
		return true
	default:
		return false
	}
}

func limitClassDigestAssertionBundleDiffSuiteCaseGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
	if caseReport.Status == "blocked" {
		return true
	}
	if limitClassDigestAssertionBundleDiffSuiteSkippedCaseGateFailed(report, caseReport) {
		return true
	}
	if caseReport.Status == "warned" && (limitClassDigestAssertionBundleDiffSuiteWarningGateFailed(report) || limitClassDigestAssertionBundleDiffSuiteWarningBudgetGateFailed(report)) {
		return true
	}
	if caseReport.WaiverExpired && limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report) {
		return true
	}
	if caseReport.WaiverExpiring && limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report) {
		return true
	}
	return false
}

func limitClassDigestAssertionBundleDiffSuiteSkippedCaseGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport, caseReport limitClassDigestAssertionBundleDiffSuiteCaseReport) bool {
	if caseReport.Status != "skipped" {
		return false
	}
	return limitClassDigestAssertionBundleDiffSuiteSkippedGateFailed(report) || limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report)
}

func limitClassDigestAssertionBundleDiffSuiteGateFailures(report limitClassDigestAssertionBundleDiffSuiteReport) []string {
	failures := []string{}
	if limitClassDigestAssertionBundleDiffSuiteSuiteProfileErrorGateFailed(report) {
		failures = append(failures, "suite_profile_error")
	}
	if report.MinSelected > 0 && report.Selected < report.MinSelected {
		failures = append(failures, "min_selected")
	}
	if limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report) {
		failures = append(failures, "expired_waiver")
	}
	if limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report) {
		failures = append(failures, "waiver_expiring")
	}
	if limitClassDigestAssertionBundleDiffSuiteWarningGateFailed(report) {
		failures = append(failures, "fail_on_warning")
	}
	if limitClassDigestAssertionBundleDiffSuiteWarningBudgetGateFailed(report) {
		failures = append(failures, "max_warnings")
	}
	if limitClassDigestAssertionBundleDiffSuiteWaiverBudgetGateFailed(report) {
		failures = append(failures, "max_waivers")
	}
	if limitClassDigestAssertionBundleDiffSuiteSkippedGateFailed(report) {
		failures = append(failures, "fail_on_skipped")
	}
	if limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report) {
		failures = append(failures, "max_skipped")
	}
	if limitClassDigestAssertionBundleDiffSuiteUnusedSuiteProfileGateFailed(report) {
		failures = append(failures, "unused_suite_profile")
	}
	if limitClassDigestAssertionBundleDiffSuiteUnusedBaselineGateFailed(report) {
		failures = append(failures, "unused_baseline")
	}
	if limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameGateFailed(report) {
		failures = append(failures, "duplicate_case_name")
	}
	if limitClassDigestAssertionBundleDiffSuiteProfileCoverageGateFailed(report) {
		failures = append(failures, "suite_profile_coverage")
	}
	if report.Blocked > 0 {
		failures = append(failures, "blocked")
	}
	return failures
}

func limitClassDigestAssertionBundleDiffSuiteMinSelectedError(report limitClassDigestAssertionBundleDiffSuiteReport) error {
	if report.MinSelected <= 0 || report.Selected >= report.MinSelected {
		return nil
	}
	return fmt.Errorf("limit-class-digest-assertion-bundle-diff-suite selected %d case(s), below --min-selected %d", report.Selected, report.MinSelected)
}

func limitClassDigestAssertionBundleDiffSuiteWarningGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnWarning && report.Warned > 0
}

func limitClassDigestAssertionBundleDiffSuiteWarningBudgetGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.MaxWarnings != nil && report.Warned > *report.MaxWarnings
}

func limitClassDigestAssertionBundleDiffSuiteWaiverBudgetGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.MaxWaivers != nil && report.Waived > *report.MaxWaivers
}

func limitClassDigestAssertionBundleDiffSuiteSkippedGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnSkipped && report.Skipped > 0
}

func limitClassDigestAssertionBundleDiffSuiteSkippedBudgetGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.MaxSkipped != nil && report.Skipped > *report.MaxSkipped
}

func limitClassDigestAssertionBundleDiffSuiteUnusedSuiteProfileGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnUnusedSuiteProfile && len(report.UnusedSuiteProfiles) > 0
}

func limitClassDigestAssertionBundleDiffSuiteUnusedBaselineGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnUnusedBaseline && report.UnusedBaselineCount > 0
}

func limitClassDigestAssertionBundleDiffSuiteDuplicateCaseNameGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnDuplicateCaseName && len(report.DuplicateCaseNames) > 0
}

func limitClassDigestAssertionBundleDiffSuiteSuiteProfileErrorGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return (report.FailOnSuiteProfileError || report.RequireSuiteProfileOwner || report.RequireSuiteProfileTag || report.RequireSuiteProfileSelector) && len(report.SuiteProfileErrors) > 0
}

func limitClassDigestAssertionBundleDiffSuiteProfileCoverageGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.MinSuiteProfileCoverage != nil && report.SuiteProfileCoveragePercent < float64(*report.MinSuiteProfileCoverage)
}

func limitClassDigestAssertionBundleDiffSuiteExpiredWaiverGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return report.FailOnExpiredWaiver && report.ExpiredWaivers > 0
}

func limitClassDigestAssertionBundleDiffSuiteWaiverExpiringGateFailed(report limitClassDigestAssertionBundleDiffSuiteReport) bool {
	return strings.TrimSpace(report.FailOnWaiverExpiringWithin) != "" && report.ExpiringWaivers > 0
}
