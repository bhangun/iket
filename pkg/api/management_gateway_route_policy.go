package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/core/gateway"
)

func (api *ManagementAPI) getGatewayRoutePolicy(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		api.writeManagedError(w, managedRequiredFieldError("path query parameter is required"), http.StatusBadRequest)
		return
	}
	method := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("method")))
	if method == "" {
		method = http.MethodGet
	}
	bucketKey := strings.TrimSpace(r.URL.Query().Get("bucket_key"))
	graphQLOperation := routePolicyGraphQLOperationParam(r, "operation_name", "graphql_operation")
	requireOperationMatch, err := routePolicyRequireGraphQLOperationMatchParam(r)
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	headers, err := gateway.ParseRoutePolicyHeaderParams(r.URL.Query()["header"])
	if err != nil {
		api.writeManagedError(w, managedValidationError(err.Error(), nil), http.StatusBadRequest)
		return
	}
	inspection, ok := api.gateway.InspectRoutePolicyWithOperation(method, path, headers, bucketKey, graphQLOperation)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "route not found for the supplied method/path/header combination", nil), http.StatusNotFound)
		return
	}
	if requireOperationMatch {
		if err := validateRoutePolicyGraphQLOperationMatch("", graphQLOperation, inspection); err != nil {
			api.writeManagedError(w, err, http.StatusBadRequest)
			return
		}
	}
	api.writeJSON(w, map[string]interface{}{
		"inspection": inspection,
	})
}

func (api *ManagementAPI) diffGatewayRoutePolicy(w http.ResponseWriter, r *http.Request) {
	fromPath := strings.TrimSpace(r.URL.Query().Get("from_path"))
	toPath := strings.TrimSpace(r.URL.Query().Get("to_path"))
	if fromPath == "" || toPath == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_path and to_path query parameters are required"), http.StatusBadRequest)
		return
	}
	fromMethod := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("from_method")))
	if fromMethod == "" {
		fromMethod = http.MethodGet
	}
	toMethod := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("to_method")))
	if toMethod == "" {
		toMethod = http.MethodGet
	}
	fromBucketKey := strings.TrimSpace(r.URL.Query().Get("from_bucket_key"))
	toBucketKey := strings.TrimSpace(r.URL.Query().Get("to_bucket_key"))
	fromGraphQLOperation := routePolicyGraphQLOperationParam(r, "from_operation_name", "from_graphql_operation")
	toGraphQLOperation := routePolicyGraphQLOperationParam(r, "to_operation_name", "to_graphql_operation")
	requireOperationMatch, err := routePolicyRequireGraphQLOperationMatchParam(r)
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	gateOptions, err := routePolicyDiffGateOptionsFromRequest(r, api.gateway.GetConfig())
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	fromHeaders, err := gateway.ParseRoutePolicyHeaderParams(r.URL.Query()["from_header"])
	if err != nil {
		api.writeManagedError(w, managedValidationError("from_header "+err.Error(), nil), http.StatusBadRequest)
		return
	}
	toHeaders, err := gateway.ParseRoutePolicyHeaderParams(r.URL.Query()["to_header"])
	if err != nil {
		api.writeManagedError(w, managedValidationError("to_header "+err.Error(), nil), http.StatusBadRequest)
		return
	}
	diff, ok := api.gateway.DiffRoutePolicyWithOperations(fromMethod, fromPath, fromHeaders, fromBucketKey, fromGraphQLOperation, toMethod, toPath, toHeaders, toBucketKey, toGraphQLOperation)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or both routes were not found for the supplied comparison inputs", nil), http.StatusNotFound)
		return
	}
	if requireOperationMatch {
		if err := validateRoutePolicyGraphQLOperationMatch("from", fromGraphQLOperation, &diff.From); err != nil {
			api.writeManagedError(w, err, http.StatusBadRequest)
			return
		}
		if err := validateRoutePolicyGraphQLOperationMatch("to", toGraphQLOperation, &diff.To); err != nil {
			api.writeManagedError(w, err, http.StatusBadRequest)
			return
		}
	}
	response := map[string]interface{}{
		"diff": diff,
	}
	if gateOptions.enabled() {
		gate := evaluateRoutePolicyDiffGate(*diff, gateOptions)
		response["gate"] = gate
		if gate.Blocked {
			api.writeManagedError(w, routePolicyDiffGateError(gate), http.StatusConflict)
			return
		}
	}
	api.writeJSON(w, response)
}

type routePolicyDiffGateOptions struct {
	GateProfiles                        []string
	FailOnChange                        bool
	FailOnGuardrailChange               bool
	FailOnIdentityProjectionChange      bool
	FailOnGraphQLOperationChange        bool
	FailOnUnmatchedGraphQLOperation     bool
	FailOnGraphQLOperationCatalogChange bool
	FailOnPresetCatalogChange           bool
}

func (opts routePolicyDiffGateOptions) enabled() bool {
	return opts.FailOnChange ||
		opts.FailOnGuardrailChange ||
		opts.FailOnIdentityProjectionChange ||
		opts.FailOnGraphQLOperationChange ||
		opts.FailOnUnmatchedGraphQLOperation ||
		opts.FailOnGraphQLOperationCatalogChange ||
		opts.FailOnPresetCatalogChange
}

type routePolicyDiffGateEvaluation struct {
	Enabled        bool                             `json:"enabled"`
	Blocked        bool                             `json:"blocked"`
	GateProfiles   []string                         `json:"gate_profiles,omitempty"`
	EnabledGates   []string                         `json:"enabled_gates,omitempty"`
	BlockedReasons []string                         `json:"blocked_reasons,omitempty"`
	ChangeSummary  routePolicyDiffGateChangeSummary `json:"change_summary"`
}

type routePolicyDiffGateChangeSummary struct {
	GraphQLOperation          int `json:"graphql_operation"`
	UnmatchedGraphQLOperation int `json:"unmatched_graphql_operation"`
	GraphQLOperationCatalog   int `json:"graphql_operation_catalog"`
	Guardrail                 int `json:"guardrail"`
	IdentityProjection        int `json:"identity_projection"`
	PresetCatalog             int `json:"preset_catalog"`
}

func routePolicyDiffGateOptionsFromRequest(r *http.Request, cfg *config.Config) (routePolicyDiffGateOptions, error) {
	var opts routePolicyDiffGateOptions
	for _, profileName := range routePolicyDiffGateProfileParams(r) {
		profile, ok := routePolicyDiffGateProfile(cfg, profileName)
		if !ok {
			return opts, managedValidationError(fmt.Sprintf("unknown route-policy-diff gate profile %q", profileName), nil)
		}
		opts.GateProfiles = append(opts.GateProfiles, profileName)
		opts.applyProfile(profile)
	}

	failOnChange, err := routePolicyBoolParam(r, "fail_on_change", "fail_on_change")
	if err != nil {
		return opts, err
	}
	if failOnChange {
		opts.FailOnChange = true
	}
	failOnGuardrailChange, err := routePolicyBoolParam(r, "fail_on_guardrail_change", "fail_on_guardrail_change")
	if err != nil {
		return opts, err
	}
	if failOnGuardrailChange {
		opts.FailOnGuardrailChange = true
	}
	failOnIdentityProjectionChange, err := routePolicyBoolParam(r, "fail_on_identity_projection_change", "fail_on_identity_projection_change")
	if err != nil {
		return opts, err
	}
	if failOnIdentityProjectionChange {
		opts.FailOnIdentityProjectionChange = true
	}
	failOnGraphQLOperationChange, err := routePolicyBoolParam(r, "fail_on_graphql_operation_change", "fail_on_graphql_operation_change")
	if err != nil {
		return opts, err
	}
	if failOnGraphQLOperationChange {
		opts.FailOnGraphQLOperationChange = true
	}
	failOnUnmatchedGraphQLOperation, err := routePolicyBoolParam(r, "fail_on_unmatched_graphql_operation", "fail_on_unmatched_graphql_operation")
	if err != nil {
		return opts, err
	}
	if failOnUnmatchedGraphQLOperation {
		opts.FailOnUnmatchedGraphQLOperation = true
	}
	failOnGraphQLOperationCatalogChange, err := routePolicyBoolParam(r, "fail_on_graphql_operation_catalog_change", "fail_on_graphql_operation_catalog_change")
	if err != nil {
		return opts, err
	}
	if failOnGraphQLOperationCatalogChange {
		opts.FailOnGraphQLOperationCatalogChange = true
	}
	failOnPresetCatalogChange, err := routePolicyBoolParam(r, "fail_on_preset_catalog_change", "fail_on_preset_catalog_change")
	if err != nil {
		return opts, err
	}
	if failOnPresetCatalogChange {
		opts.FailOnPresetCatalogChange = true
	}
	return opts, nil
}

func (opts *routePolicyDiffGateOptions) applyProfile(profile config.RoutePolicyDiffGateProfile) {
	if profile.FailOnChange {
		opts.FailOnChange = true
	}
	if profile.FailOnGuardrailChange {
		opts.FailOnGuardrailChange = true
	}
	if profile.FailOnIdentityProjectionChange {
		opts.FailOnIdentityProjectionChange = true
	}
	if profile.FailOnGraphQLOperationChange {
		opts.FailOnGraphQLOperationChange = true
	}
	if profile.FailOnUnmatchedGraphQLOperation {
		opts.FailOnUnmatchedGraphQLOperation = true
	}
	if profile.FailOnGraphQLOperationCatalogChange {
		opts.FailOnGraphQLOperationCatalogChange = true
	}
	if profile.FailOnPresetCatalogChange {
		opts.FailOnPresetCatalogChange = true
	}
}

func routePolicyDiffGateProfile(cfg *config.Config, profileName string) (config.RoutePolicyDiffGateProfile, bool) {
	if cfg == nil || cfg.Security.RoutePolicyDiffGateProfiles == nil {
		return config.RoutePolicyDiffGateProfile{}, false
	}
	profile, ok := cfg.Security.RoutePolicyDiffGateProfiles[profileName]
	return profile, ok
}

func routePolicyDiffGateProfileParams(r *http.Request) []string {
	if r == nil || r.URL == nil {
		return nil
	}
	names := make([]string, 0, len(r.URL.Query()["gate_profile"]))
	for _, value := range r.URL.Query()["gate_profile"] {
		if profileName := strings.TrimSpace(value); profileName != "" {
			names = append(names, profileName)
		}
	}
	return names
}

func evaluateRoutePolicyDiffGate(diff gateway.RoutePolicyDiff, opts routePolicyDiffGateOptions) routePolicyDiffGateEvaluation {
	gate := routePolicyDiffGateEvaluation{
		Enabled:       opts.enabled(),
		GateProfiles:  append([]string(nil), opts.GateProfiles...),
		EnabledGates:  routePolicyDiffGateNames(opts),
		ChangeSummary: routePolicyDiffGateSummary(diff),
	}
	if opts.FailOnChange && routePolicyDiffGateHasAnyChange(gate.ChangeSummary) {
		gate.BlockedReasons = append(gate.BlockedReasons, "any")
	}
	if opts.FailOnGraphQLOperationChange && gate.ChangeSummary.GraphQLOperation > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "graphql_operation")
	}
	if opts.FailOnUnmatchedGraphQLOperation && gate.ChangeSummary.UnmatchedGraphQLOperation > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "unmatched_graphql_operation")
	}
	if opts.FailOnGraphQLOperationCatalogChange && gate.ChangeSummary.GraphQLOperationCatalog > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "graphql_operation_catalog")
	}
	if opts.FailOnGuardrailChange && gate.ChangeSummary.Guardrail > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "guardrail")
	}
	if opts.FailOnIdentityProjectionChange && gate.ChangeSummary.IdentityProjection > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "identity_projection")
	}
	if opts.FailOnPresetCatalogChange && gate.ChangeSummary.PresetCatalog > 0 {
		gate.BlockedReasons = append(gate.BlockedReasons, "preset_catalog")
	}
	gate.Blocked = len(gate.BlockedReasons) > 0
	return gate
}

func routePolicyDiffGateNames(opts routePolicyDiffGateOptions) []string {
	names := make([]string, 0, 7)
	if opts.FailOnChange {
		names = append(names, "any")
	}
	if opts.FailOnGraphQLOperationChange {
		names = append(names, "graphql_operation")
	}
	if opts.FailOnUnmatchedGraphQLOperation {
		names = append(names, "unmatched_graphql_operation")
	}
	if opts.FailOnGraphQLOperationCatalogChange {
		names = append(names, "graphql_operation_catalog")
	}
	if opts.FailOnGuardrailChange {
		names = append(names, "guardrail")
	}
	if opts.FailOnIdentityProjectionChange {
		names = append(names, "identity_projection")
	}
	if opts.FailOnPresetCatalogChange {
		names = append(names, "preset_catalog")
	}
	return names
}

func routePolicyDiffGateSummary(diff gateway.RoutePolicyDiff) routePolicyDiffGateChangeSummary {
	return routePolicyDiffGateChangeSummary{
		GraphQLOperation:          diff.ChangedGraphQLOperationFieldCount,
		UnmatchedGraphQLOperation: routePolicyDiffUnmatchedGraphQLOperationCount(diff),
		GraphQLOperationCatalog:   routePolicyDiffGraphQLOperationCatalogChangeCount(diff),
		Guardrail:                 diff.ChangedFieldCount,
		IdentityProjection:        diff.ChangedIdentityProjectionFieldCount,
		PresetCatalog:             routePolicyDiffPresetCatalogChangeCount(diff),
	}
}

func routePolicyDiffGateHasAnyChange(summary routePolicyDiffGateChangeSummary) bool {
	return summary.GraphQLOperation > 0 ||
		summary.UnmatchedGraphQLOperation > 0 ||
		summary.GraphQLOperationCatalog > 0 ||
		summary.Guardrail > 0 ||
		summary.IdentityProjection > 0 ||
		summary.PresetCatalog > 0
}

func routePolicyDiffGraphQLOperationCatalogChangeCount(diff gateway.RoutePolicyDiff) int {
	return len(diff.AvailableGraphQLOperationsOnlyOnFrom) +
		len(diff.AvailableGraphQLOperationsOnlyOnTo) +
		len(diff.AvailableGraphQLOperationPresetsOnlyOnFrom) +
		len(diff.AvailableGraphQLOperationPresetsOnlyOnTo)
}

func routePolicyDiffPresetCatalogChangeCount(diff gateway.RoutePolicyDiff) int {
	return len(diff.AvailableOnlyOnFrom) +
		len(diff.AvailableOnlyOnTo) +
		len(diff.AvailableIdentityProjectionOnlyOnFrom) +
		len(diff.AvailableIdentityProjectionOnlyOnTo)
}

func routePolicyDiffUnmatchedGraphQLOperationCount(diff gateway.RoutePolicyDiff) int {
	count := 0
	if routePolicyInspectionHasUnmatchedGraphQLOperation(diff.From) {
		count++
	}
	if routePolicyInspectionHasUnmatchedGraphQLOperation(diff.To) {
		count++
	}
	return count
}

func routePolicyInspectionHasUnmatchedGraphQLOperation(inspection gateway.RoutePolicyInspection) bool {
	return strings.TrimSpace(inspection.GraphQLOperation) != "" &&
		(inspection.GraphQLOperationMatched == nil || !*inspection.GraphQLOperationMatched)
}

func routePolicyDiffGateError(gate routePolicyDiffGateEvaluation) error {
	return coreerrors.New(coreerrors.CodeConflict, "route-policy-diff gate failed").WithDetails(map[string]interface{}{
		"gate": gate,
	})
}

func routePolicyRequireGraphQLOperationMatchParam(r *http.Request) (bool, error) {
	return routePolicyBoolParam(r, "require_operation_match", "require_operation_match", "require_graphql_operation_match")
}

func routePolicyBoolParam(r *http.Request, displayName string, names ...string) (bool, error) {
	value := routePolicyGraphQLOperationParam(r, names...)
	if value == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, managedValidationError(displayName+" must be true or false", err)
	}
	return enabled, nil
}

func validateRoutePolicyGraphQLOperationMatch(side string, requestedOperation string, inspection *gateway.RoutePolicyInspection) error {
	requestedOperation = strings.TrimSpace(requestedOperation)
	if requestedOperation == "" {
		return managedRequiredFieldError("require_operation_match requires a GraphQL operation name")
	}
	if inspection != nil && inspection.GraphQLOperationMatched != nil && *inspection.GraphQLOperationMatched {
		return nil
	}

	resolvedOperation := requestedOperation
	if inspection != nil && strings.TrimSpace(inspection.GraphQLOperation) != "" {
		resolvedOperation = strings.TrimSpace(inspection.GraphQLOperation)
	}
	sidePrefix := ""
	if side = strings.TrimSpace(side); side != "" {
		sidePrefix = side + " "
	}
	return managedValidationError(fmt.Sprintf("%sGraphQL operation %q did not match a configured operation policy", sidePrefix, resolvedOperation), nil)
}

func routePolicyGraphQLOperationParam(r *http.Request, names ...string) string {
	if r == nil || r.URL == nil {
		return ""
	}
	for _, name := range names {
		if value := strings.TrimSpace(r.URL.Query().Get(name)); value != "" {
			return value
		}
	}
	return ""
}
