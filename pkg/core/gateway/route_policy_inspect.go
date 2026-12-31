package gateway

import (
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/bhangun/iket/pkg/config"
)

const redactedRoutePolicySecret = "<redacted>"

type RoutePolicyPresetStep struct {
	Name   string   `json:"name"`
	Layer  string   `json:"layer"`
	Fields []string `json:"fields,omitempty"`
}

type RoutePolicyInspection struct {
	ServiceName                        string                  `json:"service_name,omitempty"`
	RoutePath                          string                  `json:"route_path"`
	Method                             string                  `json:"method"`
	Protocol                           string                  `json:"protocol,omitempty"`
	BucketKey                          string                  `json:"bucket_key,omitempty"`
	GraphQLOperation                   string                  `json:"graphql_operation,omitempty"`
	GraphQLOperationMatched            *bool                   `json:"graphql_operation_matched,omitempty"`
	AvailablePresets                   []string                `json:"available_presets,omitempty"`
	AppliedPresets                     []RoutePolicyPresetStep `json:"applied_presets,omitempty"`
	EffectivePolicy                    map[string]interface{}  `json:"effective_policy,omitempty"`
	FieldSources                       map[string]string       `json:"field_sources,omitempty"`
	AvailableGraphQLOperations         []string                `json:"available_graphql_operations,omitempty"`
	AvailableGraphQLOperationPresets   []string                `json:"available_graphql_operation_presets,omitempty"`
	AppliedGraphQLOperationPresets     []RoutePolicyPresetStep `json:"applied_graphql_operation_presets,omitempty"`
	AvailableIdentityProjectionPresets []string                `json:"available_identity_projection_presets,omitempty"`
	AppliedIdentityProjectionPresets   []RoutePolicyPresetStep `json:"applied_identity_projection_presets,omitempty"`
	EffectiveIdentityProjection        map[string]interface{}  `json:"effective_identity_projection,omitempty"`
	IdentityProjectionFieldSources     map[string]string       `json:"identity_projection_field_sources,omitempty"`
}

type RoutePolicyDiffEntry struct {
	Field      string      `json:"field"`
	FromValue  interface{} `json:"from_value,omitempty"`
	ToValue    interface{} `json:"to_value,omitempty"`
	FromSource string      `json:"from_source,omitempty"`
	ToSource   string      `json:"to_source,omitempty"`
}

type RoutePolicyDiff struct {
	From                                       RoutePolicyInspection  `json:"from"`
	To                                         RoutePolicyInspection  `json:"to"`
	ChangedGraphQLOperationFields              []RoutePolicyDiffEntry `json:"changed_graphql_operation_fields,omitempty"`
	ChangedGraphQLOperationFieldCount          int                    `json:"changed_graphql_operation_field_count"`
	ChangedFields                              []RoutePolicyDiffEntry `json:"changed_fields,omitempty"`
	ChangedFieldCount                          int                    `json:"changed_field_count"`
	ChangedIdentityProjectionFields            []RoutePolicyDiffEntry `json:"changed_identity_projection_fields,omitempty"`
	ChangedIdentityProjectionFieldCount        int                    `json:"changed_identity_projection_field_count"`
	AvailableOnlyOnFrom                        []string               `json:"available_only_on_from,omitempty"`
	AvailableOnlyOnTo                          []string               `json:"available_only_on_to,omitempty"`
	AvailableGraphQLOperationsOnlyOnFrom       []string               `json:"available_graphql_operations_only_on_from,omitempty"`
	AvailableGraphQLOperationsOnlyOnTo         []string               `json:"available_graphql_operations_only_on_to,omitempty"`
	AvailableGraphQLOperationPresetsOnlyOnFrom []string               `json:"available_graphql_operation_presets_only_on_from,omitempty"`
	AvailableGraphQLOperationPresetsOnlyOnTo   []string               `json:"available_graphql_operation_presets_only_on_to,omitempty"`
	AvailableIdentityProjectionOnlyOnFrom      []string               `json:"available_identity_projection_only_on_from,omitempty"`
	AvailableIdentityProjectionOnlyOnTo        []string               `json:"available_identity_projection_only_on_to,omitempty"`
}

func (g *Gateway) InspectRoutePolicy(method, path string, headers http.Header, bucketKey string) (*RoutePolicyInspection, bool) {
	return g.InspectRoutePolicyWithOperation(method, path, headers, bucketKey, "")
}

func (g *Gateway) InspectRoutePolicyWithOperation(method, path string, headers http.Header, bucketKey string, graphQLOperation string) (*RoutePolicyInspection, bool) {
	match := ResolveRouteMatch(g.config.GetAllRoutesFromServices(g.logger), strings.ToUpper(strings.TrimSpace(method)), strings.TrimSpace(path), headers, strings.TrimSpace(bucketKey))
	if !match.Matched {
		return nil, false
	}
	report := inspectRoutePolicyWithOperation(match.Route, strings.ToUpper(strings.TrimSpace(method)), strings.TrimSpace(bucketKey), graphQLOperation)
	return &report, true
}

func (g *Gateway) DiffRoutePolicy(fromMethod, fromPath string, fromHeaders http.Header, fromBucketKey string, toMethod, toPath string, toHeaders http.Header, toBucketKey string) (*RoutePolicyDiff, bool) {
	return g.DiffRoutePolicyWithOperations(fromMethod, fromPath, fromHeaders, fromBucketKey, "", toMethod, toPath, toHeaders, toBucketKey, "")
}

func (g *Gateway) DiffRoutePolicyWithOperations(fromMethod, fromPath string, fromHeaders http.Header, fromBucketKey string, fromGraphQLOperation string, toMethod, toPath string, toHeaders http.Header, toBucketKey string, toGraphQLOperation string) (*RoutePolicyDiff, bool) {
	fromInspection, ok := g.InspectRoutePolicyWithOperation(fromMethod, fromPath, fromHeaders, fromBucketKey, fromGraphQLOperation)
	if !ok {
		return nil, false
	}
	toInspection, ok := g.InspectRoutePolicyWithOperation(toMethod, toPath, toHeaders, toBucketKey, toGraphQLOperation)
	if !ok {
		return nil, false
	}
	diff := buildRoutePolicyDiff(*fromInspection, *toInspection)
	return &diff, true
}

func InspectResolvedRoutePolicy(route config.RouterConfig, method string, bucketKey string) RoutePolicyInspection {
	return InspectResolvedRoutePolicyWithOperation(route, method, bucketKey, "")
}

func InspectResolvedRoutePolicyWithOperation(route config.RouterConfig, method string, bucketKey string, graphQLOperation string) RoutePolicyInspection {
	return inspectRoutePolicyWithOperation(route, method, bucketKey, graphQLOperation)
}

func inspectRoutePolicy(route config.RouterConfig, method string, bucketKey string) RoutePolicyInspection {
	return inspectRoutePolicyWithOperation(route, method, bucketKey, "")
}

func inspectRoutePolicyWithOperation(route config.RouterConfig, method string, bucketKey string, graphQLOperation string) RoutePolicyInspection {
	effectiveRoute := route
	clearRouteAIPolicyFields(&effectiveRoute)
	availablePresets := make([]string, 0, len(route.AIPolicyPresets))
	for name := range route.AIPolicyPresets {
		availablePresets = append(availablePresets, strings.TrimSpace(name))
	}
	sort.Strings(availablePresets)
	applied := make([]RoutePolicyPresetStep, 0, len(route.AIPolicyPresetChain)+1)
	fieldSources := make(map[string]string)
	for _, presetName := range route.AIPolicyPresetChain {
		if preset := resolveNamedAIPolicyPreset(route, presetName); preset != nil {
			effectiveRoute = applyAIPolicyToRoute(effectiveRoute, preset)
			fields := populatedAIPolicyFields(*preset)
			applied = append(applied, RoutePolicyPresetStep{Name: strings.TrimSpace(presetName), Layer: "chain", Fields: fields})
			for _, field := range fields {
				fieldSources[field] = "preset_chain:" + strings.TrimSpace(presetName)
			}
		}
	}
	if preset := resolveAIPolicyPreset(route); preset != nil {
		effectiveRoute = applyAIPolicyToRoute(effectiveRoute, preset)
		fields := populatedAIPolicyFields(*preset)
		applied = append(applied, RoutePolicyPresetStep{Name: strings.TrimSpace(route.AIPolicyPreset), Layer: "preset", Fields: fields})
		for _, field := range fields {
			fieldSources[field] = "preset:" + strings.TrimSpace(route.AIPolicyPreset)
		}
	}
	for _, field := range populatedRouteAIPolicyFields(route) {
		fieldSources[field] = "route"
	}
	for _, field := range populatedGeoIPPolicyFields(route.GeoIPPolicy) {
		fieldSources[field] = "route"
	}
	effectiveRoute = overlayDirectRouteAIPolicyFields(effectiveRoute, route)
	availableGraphQLOperations, availableGraphQLOperationPresets, appliedGraphQLOperationPresets, resolvedGraphQLOperation, graphQLOperationMatched := inspectGraphQLOperationPolicy(&effectiveRoute, route, strings.TrimSpace(graphQLOperation), fieldSources)
	availableIdentityProjectionPresets, appliedIdentityProjectionPresets, effectiveIdentityProjection, identityProjectionFieldSources := inspectIdentityProjectionPolicy(route)
	return RoutePolicyInspection{
		ServiceName:                        route.ServiceName,
		RoutePath:                          route.Path,
		Method:                             method,
		Protocol:                           strings.TrimSpace(route.Protocol),
		BucketKey:                          strings.TrimSpace(bucketKey),
		GraphQLOperation:                   resolvedGraphQLOperation,
		GraphQLOperationMatched:            graphQLOperationMatched,
		AvailablePresets:                   availablePresets,
		AppliedPresets:                     applied,
		EffectivePolicy:                    extractRouteAIPolicyFields(effectiveRoute),
		FieldSources:                       fieldSources,
		AvailableGraphQLOperations:         availableGraphQLOperations,
		AvailableGraphQLOperationPresets:   availableGraphQLOperationPresets,
		AppliedGraphQLOperationPresets:     appliedGraphQLOperationPresets,
		AvailableIdentityProjectionPresets: availableIdentityProjectionPresets,
		AppliedIdentityProjectionPresets:   appliedIdentityProjectionPresets,
		EffectiveIdentityProjection:        effectiveIdentityProjection,
		IdentityProjectionFieldSources:     identityProjectionFieldSources,
	}
}

func inspectGraphQLOperationPolicy(effectiveRoute *config.RouterConfig, route config.RouterConfig, graphQLOperation string, fieldSources map[string]string) ([]string, []string, []RoutePolicyPresetStep, string, *bool) {
	availableOperations := sortedTrimmedMapKeys(route.GraphQLOperationPolicies)
	availablePresets := sortedTrimmedMapKeys(route.GraphQLOperationPresets)
	appliedPresets := make([]RoutePolicyPresetStep, 0, 1)
	if strings.TrimSpace(graphQLOperation) == "" {
		return availableOperations, availablePresets, appliedPresets, "", nil
	}

	matched := false
	matchedPtr := &matched
	resolvedOperation := strings.TrimSpace(graphQLOperation)
	configuredOperation, operationPolicy, ok := graphQLOperationPolicyByName(route, graphQLOperation)
	if !ok {
		return availableOperations, availablePresets, appliedPresets, resolvedOperation, matchedPtr
	}
	matched = true
	resolvedOperation = configuredOperation

	if preset := resolveGraphQLOperationPreset(route, operationPolicy.Preset); preset != nil {
		*effectiveRoute = applyAIPolicyToRoute(*effectiveRoute, preset)
		fields := populatedGraphQLOperationPolicyFields(*preset)
		appliedPresets = append(appliedPresets, RoutePolicyPresetStep{Name: strings.TrimSpace(operationPolicy.Preset), Layer: "graphql_operation_preset", Fields: fields})
		for _, field := range fields {
			fieldSources[field] = "graphql_operation_preset:" + strings.TrimSpace(operationPolicy.Preset)
		}
	}

	operationPolicy.Preset = ""
	*effectiveRoute = applyAIPolicyToRoute(*effectiveRoute, &operationPolicy)
	for _, field := range populatedGraphQLOperationPolicyFields(operationPolicy) {
		fieldSources[field] = "graphql_operation:" + resolvedOperation
	}
	return availableOperations, availablePresets, appliedPresets, resolvedOperation, matchedPtr
}

func graphQLOperationPolicyByName(route config.RouterConfig, operationName string) (string, config.GraphQLOperationPolicy, bool) {
	resolvedName := strings.TrimSpace(operationName)
	if resolvedName == "" || len(route.GraphQLOperationPolicies) == 0 {
		return "", config.GraphQLOperationPolicy{}, false
	}
	for configuredName, policy := range route.GraphQLOperationPolicies {
		canonicalName := strings.TrimSpace(configuredName)
		if strings.EqualFold(canonicalName, resolvedName) {
			return canonicalName, policy, true
		}
	}
	return "", config.GraphQLOperationPolicy{}, false
}

func sortedTrimmedMapKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for name := range values {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			keys = append(keys, trimmed)
		}
	}
	sort.Strings(keys)
	return keys
}

func inspectIdentityProjectionPolicy(route config.RouterConfig) ([]string, []RoutePolicyPresetStep, map[string]interface{}, map[string]string) {
	availablePresets := make([]string, 0, len(route.IdentityProjectionPresets))
	for name := range route.IdentityProjectionPresets {
		availablePresets = append(availablePresets, strings.TrimSpace(name))
	}
	sort.Strings(availablePresets)

	effective := config.IdentityProjectionConfig{}
	applied := make([]RoutePolicyPresetStep, 0, len(route.IdentityProjectionPresetChain)+1)
	fieldSources := make(map[string]string)

	for _, presetName := range route.IdentityProjectionPresetChain {
		if preset := resolveNamedIdentityProjectionPreset(route, presetName); preset != nil {
			effective = applyIdentityProjectionPreset(effective, *preset)
			fields := populatedIdentityProjectionFields(*preset)
			applied = append(applied, RoutePolicyPresetStep{Name: strings.TrimSpace(presetName), Layer: "chain", Fields: fields})
			for _, field := range fields {
				fieldSources[field] = "preset_chain:" + strings.TrimSpace(presetName)
			}
		}
	}
	if preset := resolveIdentityProjectionPreset(route); preset != nil {
		effective = applyIdentityProjectionPreset(effective, *preset)
		fields := populatedIdentityProjectionFields(*preset)
		applied = append(applied, RoutePolicyPresetStep{Name: strings.TrimSpace(route.IdentityProjectionPreset), Layer: "preset", Fields: fields})
		for _, field := range fields {
			fieldSources[field] = "preset:" + strings.TrimSpace(route.IdentityProjectionPreset)
		}
	}
	if route.IdentityProjection != nil {
		effective = applyIdentityProjectionPreset(effective, *route.IdentityProjection)
		for _, field := range populatedIdentityProjectionFields(*route.IdentityProjection) {
			fieldSources[field] = "route"
		}
	}

	return availablePresets, applied, extractIdentityProjectionFields(effective), fieldSources
}

func populatedAIPolicyFields(policy config.AIPolicyPreset) []string {
	return populatedStructFields(policy)
}

func populatedGraphQLOperationPolicyFields(policy config.GraphQLOperationPolicy) []string {
	fields := populatedStructFields(policy)
	filtered := make([]string, 0, len(fields))
	for _, field := range fields {
		if field == "Preset" {
			continue
		}
		filtered = append(filtered, field)
	}
	return filtered
}

func populatedRouteAIPolicyFields(route config.RouterConfig) []string {
	fields := populatedStructFields(route)
	allowed := make(map[string]struct{}, len(populatedAIPolicyFields(config.AIPolicyPreset{})))
	presetType := reflect.TypeOf(config.AIPolicyPreset{})
	for i := 0; i < presetType.NumField(); i++ {
		allowed[presetType.Field(i).Name] = struct{}{}
	}
	filtered := make([]string, 0, len(fields))
	for _, field := range fields {
		if _, ok := allowed[field]; ok {
			filtered = append(filtered, field)
		}
	}
	return filtered
}

func populatedIdentityProjectionFields(projection config.IdentityProjectionPreset) []string {
	return populatedStructFields(projection)
}

func populatedGeoIPPolicyFields(policy *config.GeoIPPolicyConfig) []string {
	if policy == nil || geoIPPolicyEmpty(*policy) {
		return nil
	}
	fields := populatedStructFields(*policy)
	for i, field := range fields {
		fields[i] = "GeoIPPolicy." + field
	}
	return fields
}

func populatedStructFields(value interface{}) []string {
	structValue := reflect.ValueOf(value)
	structType := structValue.Type()
	fields := make([]string, 0, structValue.NumField())
	for i := 0; i < structValue.NumField(); i++ {
		fieldValue := structValue.Field(i)
		if !fieldValue.IsZero() {
			fields = append(fields, structType.Field(i).Name)
		}
	}
	sort.Strings(fields)
	return fields
}

func extractRouteAIPolicyFields(route config.RouterConfig) map[string]interface{} {
	routeValue := reflect.ValueOf(route)
	presetType := reflect.TypeOf(config.AIPolicyPreset{})
	fields := make(map[string]interface{})
	for i := 0; i < presetType.NumField(); i++ {
		fieldName := presetType.Field(i).Name
		fieldValue := routeValue.FieldByName(fieldName)
		if fieldValue.IsValid() && !fieldValue.IsZero() {
			fields[fieldName] = redactRoutePolicyFieldValue(fieldName, fieldValue.Interface())
		}
	}
	for field, value := range extractGeoIPPolicyFields(route.GeoIPPolicy) {
		fields[field] = value
	}
	return fields
}

func extractGeoIPPolicyFields(policy *config.GeoIPPolicyConfig) map[string]interface{} {
	fields := make(map[string]interface{})
	if policy == nil || geoIPPolicyEmpty(*policy) {
		return fields
	}
	policyValue := reflect.ValueOf(*policy)
	policyType := reflect.TypeOf(config.GeoIPPolicyConfig{})
	for i := 0; i < policyType.NumField(); i++ {
		fieldName := policyType.Field(i).Name
		fieldValue := policyValue.FieldByName(fieldName)
		if fieldValue.IsValid() && !fieldValue.IsZero() {
			fields["GeoIPPolicy."+fieldName] = fieldValue.Interface()
		}
	}
	return fields
}

func redactRoutePolicyFieldValue(fieldName string, value interface{}) interface{} {
	if strings.Contains(strings.ToLower(fieldName), "secret") {
		return redactedRoutePolicySecret
	}
	switch typedValue := value.(type) {
	case map[string]config.AgentApprovalSignatureKeyConfig:
		return redactedRoutePolicyApprovalSignatureKeys(typedValue)
	default:
		return value
	}
}

func redactedRoutePolicyApprovalSignatureKeys(keys map[string]config.AgentApprovalSignatureKeyConfig) map[string]config.AgentApprovalSignatureKeyConfig {
	redacted := make(map[string]config.AgentApprovalSignatureKeyConfig, len(keys))
	for keyID, key := range keys {
		if key.Secret != "" {
			key.Secret = redactedRoutePolicySecret
		}
		redacted[keyID] = key
	}
	return redacted
}

func extractIdentityProjectionFields(projection config.IdentityProjectionConfig) map[string]interface{} {
	fields := make(map[string]interface{})
	projectionValue := reflect.ValueOf(projection)
	projectionType := reflect.TypeOf(config.IdentityProjectionPreset{})
	for i := 0; i < projectionType.NumField(); i++ {
		fieldName := projectionType.Field(i).Name
		fieldValue := projectionValue.FieldByName(fieldName)
		if fieldValue.IsValid() && !fieldValue.IsZero() {
			fields[fieldName] = fieldValue.Interface()
		}
	}
	return fields
}

func buildRoutePolicyDiff(from RoutePolicyInspection, to RoutePolicyInspection) RoutePolicyDiff {
	graphQLOperationChanged := buildRoutePolicyGraphQLOperationDiff(from, to)
	changed := buildRoutePolicyFieldDiff(from.EffectivePolicy, to.EffectivePolicy, from.FieldSources, to.FieldSources)
	identityProjectionChanged := buildRoutePolicyFieldDiff(from.EffectiveIdentityProjection, to.EffectiveIdentityProjection, from.IdentityProjectionFieldSources, to.IdentityProjectionFieldSources)

	return RoutePolicyDiff{
		From:                                       from,
		To:                                         to,
		ChangedGraphQLOperationFields:              graphQLOperationChanged,
		ChangedGraphQLOperationFieldCount:          len(graphQLOperationChanged),
		ChangedFields:                              changed,
		ChangedFieldCount:                          len(changed),
		ChangedIdentityProjectionFields:            identityProjectionChanged,
		ChangedIdentityProjectionFieldCount:        len(identityProjectionChanged),
		AvailableOnlyOnFrom:                        diffStringSlices(from.AvailablePresets, to.AvailablePresets),
		AvailableOnlyOnTo:                          diffStringSlices(to.AvailablePresets, from.AvailablePresets),
		AvailableGraphQLOperationsOnlyOnFrom:       diffStringSlices(from.AvailableGraphQLOperations, to.AvailableGraphQLOperations),
		AvailableGraphQLOperationsOnlyOnTo:         diffStringSlices(to.AvailableGraphQLOperations, from.AvailableGraphQLOperations),
		AvailableGraphQLOperationPresetsOnlyOnFrom: diffStringSlices(from.AvailableGraphQLOperationPresets, to.AvailableGraphQLOperationPresets),
		AvailableGraphQLOperationPresetsOnlyOnTo:   diffStringSlices(to.AvailableGraphQLOperationPresets, from.AvailableGraphQLOperationPresets),
		AvailableIdentityProjectionOnlyOnFrom:      diffStringSlices(from.AvailableIdentityProjectionPresets, to.AvailableIdentityProjectionPresets),
		AvailableIdentityProjectionOnlyOnTo:        diffStringSlices(to.AvailableIdentityProjectionPresets, from.AvailableIdentityProjectionPresets),
	}
}

func buildRoutePolicyGraphQLOperationDiff(from RoutePolicyInspection, to RoutePolicyInspection) []RoutePolicyDiffEntry {
	changed := make([]RoutePolicyDiffEntry, 0, 2)
	if strings.TrimSpace(from.GraphQLOperation) != strings.TrimSpace(to.GraphQLOperation) {
		entry := RoutePolicyDiffEntry{
			Field:     "GraphQLOperation",
			FromValue: strings.TrimSpace(from.GraphQLOperation),
			ToValue:   strings.TrimSpace(to.GraphQLOperation),
		}
		changed = append(changed, entry)
	}
	fromMatched := routePolicyBoolPointerValue(from.GraphQLOperationMatched)
	toMatched := routePolicyBoolPointerValue(to.GraphQLOperationMatched)
	if !reflect.DeepEqual(fromMatched, toMatched) {
		entry := RoutePolicyDiffEntry{Field: "GraphQLOperationMatched"}
		if fromMatched != nil {
			entry.FromValue = *fromMatched
		}
		if toMatched != nil {
			entry.ToValue = *toMatched
		}
		changed = append(changed, entry)
	}
	return changed
}

func routePolicyBoolPointerValue(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func buildRoutePolicyFieldDiff(fromFields map[string]interface{}, toFields map[string]interface{}, fromSources map[string]string, toSources map[string]string) []RoutePolicyDiffEntry {
	fieldSet := make(map[string]struct{}, len(fromFields)+len(toFields))
	for field := range fromFields {
		fieldSet[field] = struct{}{}
	}
	for field := range toFields {
		fieldSet[field] = struct{}{}
	}
	fieldNames := make([]string, 0, len(fieldSet))
	for field := range fieldSet {
		fieldNames = append(fieldNames, field)
	}
	sort.Strings(fieldNames)

	changed := make([]RoutePolicyDiffEntry, 0)
	for _, field := range fieldNames {
		fromValue, fromOK := fromFields[field]
		toValue, toOK := toFields[field]
		if fromOK && toOK && reflect.DeepEqual(fromValue, toValue) && strings.TrimSpace(fromSources[field]) == strings.TrimSpace(toSources[field]) {
			continue
		}
		entry := RoutePolicyDiffEntry{
			Field:      field,
			FromSource: strings.TrimSpace(fromSources[field]),
			ToSource:   strings.TrimSpace(toSources[field]),
		}
		if fromOK {
			entry.FromValue = fromValue
		}
		if toOK {
			entry.ToValue = toValue
		}
		changed = append(changed, entry)
	}
	return changed
}

func diffStringSlices(left []string, right []string) []string {
	rightSet := make(map[string]struct{}, len(right))
	for _, item := range right {
		rightSet[strings.TrimSpace(item)] = struct{}{}
	}
	diff := make([]string, 0)
	for _, item := range left {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := rightSet[trimmed]; ok {
			continue
		}
		diff = append(diff, trimmed)
	}
	sort.Strings(diff)
	return diff
}

func ParseRoutePolicyHeaderParams(values []string) (http.Header, error) {
	headers := make(http.Header)
	for _, raw := range values {
		name, value, ok := strings.Cut(raw, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("header query parameters must use Name:Value format")
		}
		headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return headers, nil
}
