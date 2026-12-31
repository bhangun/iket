package api

import (
	"net/http"
	"reflect"
	"strings"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func (api *ManagementAPI) getGatewayLimitClassDigestProfile(w http.ResponseWriter, r *http.Request) {
	webhookName := strings.TrimSpace(r.URL.Query().Get("webhook"))
	profileName := strings.TrimSpace(r.URL.Query().Get("profile"))
	if (webhookName == "" && profileName == "") || (webhookName != "" && profileName != "") {
		api.writeManagedError(w, managedRequiredFieldError("exactly one of webhook or profile query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	inspection, ok := inspectLimitClassDigestTarget(cfg, webhookName, profileName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "notification webhook or digest profile not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"inspection": inspection})
}

func (api *ManagementAPI) getGatewayLimitClassDigestAssertionPreset(w http.ResponseWriter, r *http.Request) {
	presetName := strings.TrimSpace(r.URL.Query().Get("preset"))
	if presetName == "" {
		api.writeManagedError(w, managedRequiredFieldError("preset query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	inspection, ok := inspectLimitClassDigestAssertionPreset(cfg, presetName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion preset not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"inspection": inspection})
}

func (api *ManagementAPI) getGatewayLimitClassDigestAssertionGroupPreset(w http.ResponseWriter, r *http.Request) {
	presetName := strings.TrimSpace(r.URL.Query().Get("preset"))
	if presetName == "" {
		api.writeManagedError(w, managedRequiredFieldError("preset query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	inspection, ok := inspectLimitClassDigestAssertionGroupPreset(cfg, presetName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"inspection": inspection})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestAssertionPreset(w http.ResponseWriter, r *http.Request) {
	presetName := strings.TrimSpace(r.URL.Query().Get("preset"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if presetName == "" {
		api.writeManagedError(w, managedRequiredFieldError("preset query parameter is required"), http.StatusBadRequest)
		return
	}
	if kind == "" {
		api.writeManagedError(w, managedRequiredFieldError("kind query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	explanation, ok := explainLimitClassDigestAssertionPreset(cfg, presetName, kind)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion preset or kind not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"explanation": explanation})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestAssertionGroupPreset(w http.ResponseWriter, r *http.Request) {
	presetName := strings.TrimSpace(r.URL.Query().Get("preset"))
	if presetName == "" {
		api.writeManagedError(w, managedRequiredFieldError("preset query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	explanation, ok := explainLimitClassDigestAssertionGroupPreset(cfg, presetName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"explanation": explanation})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestAssertionGroupPresetBundle(w http.ResponseWriter, r *http.Request) {
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	bundleNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["bundle"])
	presetNames, ok := resolveLimitClassDigestAssertionGroupPresetExplainBundlePresets(cfg, bundleNames, r.URL.Query()["preset"])
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested assertion group preset explain bundles or presets were not found", nil), http.StatusNotFound)
		return
	}
	if len(presetNames) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one preset or bundle query parameter is required"), http.StatusBadRequest)
		return
	}
	bundle, ok := explainLimitClassDigestAssertionGroupPresetBundle(cfg, bundleNames, presetNames)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested assertion group presets were not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"bundle": bundle})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionGroupPresetExplanationBundle(w http.ResponseWriter, r *http.Request) {
	fromBundleNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["from_bundle"])
	toBundleNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["to_bundle"])
	explicitFromPresets := r.URL.Query()["from_preset"]
	explicitToPresets := r.URL.Query()["to_preset"]
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromPresets, ok := resolveLimitClassDigestAssertionGroupPresetExplainBundlePresets(cfg, fromBundleNames, explicitFromPresets)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested from_bundle or from_preset entries were not found", nil), http.StatusNotFound)
		return
	}
	toPresets, ok := resolveLimitClassDigestAssertionGroupPresetExplainBundlePresets(cfg, toBundleNames, explicitToPresets)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested to_bundle or to_preset entries were not found", nil), http.StatusNotFound)
		return
	}
	if len(fromPresets) == 0 || len(toPresets) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one from_bundle/from_preset and one to_bundle/to_preset query parameter are required"), http.StatusBadRequest)
		return
	}
	diff, ok := explainLimitClassDigestAssertionGroupPresetBundleDiff(cfg, fromBundleNames, fromPresets, toBundleNames, toPresets)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested assertion group presets were not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"diff": diff})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionPreset(w http.ResponseWriter, r *http.Request) {
	fromPreset := strings.TrimSpace(r.URL.Query().Get("from_preset"))
	toPreset := strings.TrimSpace(r.URL.Query().Get("to_preset"))
	if fromPreset == "" || toPreset == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_preset and to_preset query parameters are required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromInspection, ok := inspectLimitClassDigestAssertionPreset(cfg, fromPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from assertion preset not found", nil), http.StatusNotFound)
		return
	}
	toInspection, ok := inspectLimitClassDigestAssertionPreset(cfg, toPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to assertion preset not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": buildLimitClassDigestAssertionPresetDiff(fromInspection, toInspection),
	})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionGroupPreset(w http.ResponseWriter, r *http.Request) {
	fromPreset := strings.TrimSpace(r.URL.Query().Get("from_preset"))
	toPreset := strings.TrimSpace(r.URL.Query().Get("to_preset"))
	if fromPreset == "" || toPreset == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_preset and to_preset query parameters are required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromInspection, ok := inspectLimitClassDigestAssertionGroupPreset(cfg, fromPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	toInspection, ok := inspectLimitClassDigestAssertionGroupPreset(cfg, toPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	changedFields := map[string]limitClassDigestProfileFieldDiffEntry{}
	if !reflect.DeepEqual(fromInspection.EffectivePreset["groups"], toInspection.EffectivePreset["groups"]) {
		changedFields["groups"] = limitClassDigestProfileFieldDiffEntry{
			FromValue:  fromInspection.EffectivePreset["groups"],
			ToValue:    toInspection.EffectivePreset["groups"],
			FromSource: "effective",
			ToSource:   "effective",
		}
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": map[string]interface{}{
			"from":           fromInspection,
			"to":             toInspection,
			"changed_fields": changedFields,
		},
	})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionGroupPresetExplanation(w http.ResponseWriter, r *http.Request) {
	fromPreset := strings.TrimSpace(r.URL.Query().Get("from_preset"))
	toPreset := strings.TrimSpace(r.URL.Query().Get("to_preset"))
	if fromPreset == "" || toPreset == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_preset and to_preset query parameters are required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromExplanation, ok := explainLimitClassDigestAssertionGroupPreset(cfg, fromPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	toExplanation, ok := explainLimitClassDigestAssertionGroupPreset(cfg, toPreset)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to assertion group preset not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": buildLimitClassDigestAssertionGroupPresetExplanationDiff(fromExplanation, toExplanation),
	})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionPresetExplanation(w http.ResponseWriter, r *http.Request) {
	fromPreset := strings.TrimSpace(r.URL.Query().Get("from_preset"))
	toPreset := strings.TrimSpace(r.URL.Query().Get("to_preset"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if fromPreset == "" || toPreset == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_preset and to_preset query parameters are required"), http.StatusBadRequest)
		return
	}
	if kind == "" {
		api.writeManagedError(w, managedRequiredFieldError("kind query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromExplanation, ok := explainLimitClassDigestAssertionPreset(cfg, fromPreset, kind)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from assertion preset or kind not found", nil), http.StatusNotFound)
		return
	}
	toExplanation, ok := explainLimitClassDigestAssertionPreset(cfg, toPreset, kind)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to assertion preset or kind not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": buildLimitClassDigestAssertionPresetExplanationDiff(fromExplanation, toExplanation),
	})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestAssertionPresetBundle(w http.ResponseWriter, r *http.Request) {
	presetName := strings.TrimSpace(r.URL.Query().Get("preset"))
	if presetName == "" {
		api.writeManagedError(w, managedRequiredFieldError("preset query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	bundleNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["bundle"])
	kinds, ok := resolveLimitClassDigestAssertionExplainKinds(cfg, bundleNames, r.URL.Query()["kind"])
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested assertion explain bundles were not found", nil), http.StatusNotFound)
		return
	}
	if len(kinds) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one kind or bundle query parameter is required"), http.StatusBadRequest)
		return
	}
	bundle, ok := explainLimitClassDigestAssertionPresetKinds(cfg, presetName, kinds)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion preset or one of the requested kinds was not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"bundle": bundle})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestAssertionPresetExplanationBundle(w http.ResponseWriter, r *http.Request) {
	fromPreset := strings.TrimSpace(r.URL.Query().Get("from_preset"))
	toPreset := strings.TrimSpace(r.URL.Query().Get("to_preset"))
	if fromPreset == "" || toPreset == "" {
		api.writeManagedError(w, managedRequiredFieldError("from_preset and to_preset query parameters are required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	diffProfileNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["diff_profile"])
	bundleNames, kinds, allowedChangedKinds, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups, ok := resolveLimitClassDigestAssertionExplainBundleDiffInputs(cfg, diffProfileNames, r.URL.Query()["bundle"], r.URL.Query()["kind"])
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested assertion explain bundles or diff profiles were not found", nil), http.StatusNotFound)
		return
	}
	if len(kinds) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one kind, bundle, or diff_profile query parameter is required"), http.StatusBadRequest)
		return
	}
	diff, ok := explainLimitClassDigestAssertionPresetKindBundleDiff(cfg, fromPreset, toPreset, diffProfileNames, bundleNames, kinds, allowedChangedKinds, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "assertion preset or one of the requested kinds was not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"diff": diff})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestProfile(w http.ResponseWriter, r *http.Request) {
	fromWebhook := strings.TrimSpace(r.URL.Query().Get("from_webhook"))
	fromProfile := strings.TrimSpace(r.URL.Query().Get("from_profile"))
	toWebhook := strings.TrimSpace(r.URL.Query().Get("to_webhook"))
	toProfile := strings.TrimSpace(r.URL.Query().Get("to_profile"))
	if !hasExactlyOneLimitClassDigestTarget(fromWebhook, fromProfile) || !hasExactlyOneLimitClassDigestTarget(toWebhook, toProfile) {
		api.writeManagedError(w, managedRequiredFieldError("supply exactly one of from_webhook/from_profile and exactly one of to_webhook/to_profile"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromInspection, ok := inspectLimitClassDigestTarget(cfg, fromWebhook, fromProfile)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from webhook or digest profile not found", nil), http.StatusNotFound)
		return
	}
	toInspection, ok := inspectLimitClassDigestTarget(cfg, toWebhook, toProfile)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to webhook or digest profile not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": buildLimitClassDigestProfileDiff(fromInspection, toInspection),
	})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestProfile(w http.ResponseWriter, r *http.Request) {
	webhookName := strings.TrimSpace(r.URL.Query().Get("webhook"))
	profileName := strings.TrimSpace(r.URL.Query().Get("profile"))
	fieldName := strings.TrimSpace(r.URL.Query().Get("field"))
	if !hasExactlyOneLimitClassDigestTarget(webhookName, profileName) {
		api.writeManagedError(w, managedRequiredFieldError("exactly one of webhook or profile query parameter is required"), http.StatusBadRequest)
		return
	}
	if fieldName == "" {
		api.writeManagedError(w, managedRequiredFieldError("field query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	explanation, ok := explainLimitClassDigestTargetField(cfg, webhookName, profileName, fieldName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "notification webhook, digest profile, or field not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"explanation": explanation})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestProfileExplanation(w http.ResponseWriter, r *http.Request) {
	fromWebhook := strings.TrimSpace(r.URL.Query().Get("from_webhook"))
	fromProfile := strings.TrimSpace(r.URL.Query().Get("from_profile"))
	toWebhook := strings.TrimSpace(r.URL.Query().Get("to_webhook"))
	toProfile := strings.TrimSpace(r.URL.Query().Get("to_profile"))
	fieldName := strings.TrimSpace(r.URL.Query().Get("field"))
	if !hasExactlyOneLimitClassDigestTarget(fromWebhook, fromProfile) || !hasExactlyOneLimitClassDigestTarget(toWebhook, toProfile) {
		api.writeManagedError(w, managedRequiredFieldError("supply exactly one of from_webhook/from_profile and exactly one of to_webhook/to_profile"), http.StatusBadRequest)
		return
	}
	if fieldName == "" {
		api.writeManagedError(w, managedRequiredFieldError("field query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	fromExplanation, ok := explainLimitClassDigestTargetField(cfg, fromWebhook, fromProfile, fieldName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "from webhook, digest profile, or field not found", nil), http.StatusNotFound)
		return
	}
	toExplanation, ok := explainLimitClassDigestTargetField(cfg, toWebhook, toProfile, fieldName)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "to webhook, digest profile, or field not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{
		"diff": buildLimitClassDigestProfileExplanationDiff(fromExplanation, toExplanation),
	})
}

func (api *ManagementAPI) explainGatewayLimitClassDigestProfileBundle(w http.ResponseWriter, r *http.Request) {
	webhookName := strings.TrimSpace(r.URL.Query().Get("webhook"))
	profileName := strings.TrimSpace(r.URL.Query().Get("profile"))
	if !hasExactlyOneLimitClassDigestTarget(webhookName, profileName) {
		api.writeManagedError(w, managedRequiredFieldError("exactly one of webhook or profile query parameter is required"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	bundleNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["bundle"])
	fields, ok := resolveLimitClassDigestExplainFields(cfg, bundleNames, r.URL.Query()["field"])
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested explain bundles were not found", nil), http.StatusNotFound)
		return
	}
	if len(fields) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one field or bundle query parameter is required"), http.StatusBadRequest)
		return
	}
	bundle, ok := explainLimitClassDigestTargetFields(cfg, webhookName, profileName, bundleNames, fields)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "notification webhook, digest profile, or one of the requested fields was not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"bundle": bundle})
}

func (api *ManagementAPI) diffGatewayLimitClassDigestProfileExplanationBundle(w http.ResponseWriter, r *http.Request) {
	fromWebhook := strings.TrimSpace(r.URL.Query().Get("from_webhook"))
	fromProfile := strings.TrimSpace(r.URL.Query().Get("from_profile"))
	toWebhook := strings.TrimSpace(r.URL.Query().Get("to_webhook"))
	toProfile := strings.TrimSpace(r.URL.Query().Get("to_profile"))
	fromRole := strings.TrimSpace(r.URL.Query().Get("from_role"))
	toRole := strings.TrimSpace(r.URL.Query().Get("to_role"))
	if !hasExactlyOneLimitClassDigestTarget(fromWebhook, fromProfile) || !hasExactlyOneLimitClassDigestTarget(toWebhook, toProfile) {
		api.writeManagedError(w, managedRequiredFieldError("supply exactly one of from_webhook/from_profile and exactly one of to_webhook/to_profile"), http.StatusBadRequest)
		return
	}
	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedConfigError("gateway config unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	diffProfileNames := normalizeLimitClassDigestExplainFields(r.URL.Query()["diff_profile"])
	bundleNames, fields, allowedChangedFields, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups, expectedFromRole, expectedToRole, ok := resolveLimitClassDigestExplainBundleDiffInputs(cfg, diffProfileNames, r.URL.Query()["bundle"], r.URL.Query()["field"])
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "one or more requested explain bundles or diff profiles were not found", nil), http.StatusNotFound)
		return
	}
	if expectedFromRole != "" || expectedToRole != "" {
		if fromRole == "" || toRole == "" {
			api.writeManagedError(w, managedRequiredFieldError("from_role and to_role query parameters are required when using role-aware diff profiles"), http.StatusBadRequest)
			return
		}
		if fromRole != expectedFromRole || toRole != expectedToRole {
			api.writeManagedError(w, managedValidationError("diff profile role mismatch: expected "+expectedFromRole+" -> "+expectedToRole, nil), http.StatusBadRequest)
			return
		}
	}
	if len(fields) == 0 {
		api.writeManagedError(w, managedRequiredFieldError("at least one field or bundle query parameter is required"), http.StatusBadRequest)
		return
	}
	diff, ok := explainLimitClassDigestTargetFieldBundleDiff(cfg, fromWebhook, fromProfile, toWebhook, toProfile, fromRole, toRole, diffProfileNames, bundleNames, fields, allowedChangedFields, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups)
	if !ok {
		api.writeManagedError(w, managedError(coreerrors.CodeRouteNotFound, "notification webhook, digest profile, or one of the requested fields was not found", nil), http.StatusNotFound)
		return
	}
	api.writeJSON(w, map[string]interface{}{"diff": diff})
}
