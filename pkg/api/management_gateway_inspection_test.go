package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func TestGetGatewayBackendsReturnsNotImplementedForPhaseRuntime(t *testing.T) {
	gw, err := newRuntimeManagementTestGatewayWithError(&config.Config{Server: config.ServerConfig{Port: 8080}}, logging.NewLogger(false))
	if err != nil { t.Fatalf("failed to create gateway: %v", err) }
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/backends", nil)
	resp := httptest.NewRecorder()
	api.getGatewayBackends(resp, req)
	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for unsupported phase-runtime capability, got %d: %s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "backend status reporting is not available in the phase-based runtime") {
		t.Fatalf("expected explicit backend-status capability boundary, got %q", resp.Body.String())
	}
}
func TestGetGatewayRoutePolicyReturnsNotImplementedForPhaseRuntime(t *testing.T) {
	gw, err := newRuntimeManagementTestGatewayWithError(&config.Config{Server: config.ServerConfig{Port: 8080}}, logging.NewLogger(false))
	if err != nil { t.Fatalf("failed to create gateway: %v", err) }
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy?path=/ai/chat&method=POST", nil)
	resp := httptest.NewRecorder()
	api.getGatewayRoutePolicy(resp, req)
	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for unsupported phase-runtime capability, got %d: %s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "route policy inspection is not available in the phase-based runtime") {
		t.Fatalf("expected explicit route-policy inspection capability boundary, got %q", resp.Body.String())
	}
}
func TestDiffGatewayRoutePolicyReturnsNotImplementedForPhaseRuntime(t *testing.T) {
	gw, err := newRuntimeManagementTestGatewayWithError(&config.Config{Server: config.ServerConfig{Port: 8080}}, logging.NewLogger(false))
	if err != nil { t.Fatalf("failed to create gateway: %v", err) }
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/route-policy/diff?from_path=/ai/chat&from_method=POST&to_path=/ai/search&to_method=POST", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayRoutePolicy(resp, req)
	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for unsupported phase-runtime capability, got %d: %s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "route policy comparison is not available in the phase-based runtime") {
		t.Fatalf("expected explicit route-policy comparison capability boundary, got %q", resp.Body.String())
	}
}
func TestGetGatewayLimitClassDigestProfileReturnsResolvedInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestHiddenStrategyPolicyPresets: map[string]config.LimitClassDigestHiddenStrategyPolicy{
				"base-hidden":  {MinReasons: 2, PriorityCap: 3},
				"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestTypes:                  []string{"alert"},
					LimitClassDigestMinSeverity:            "warning",
					LimitClassDigestMinBucketClassPriority: 4,
				},
				"overlay": {
					LimitClassDigestTypes: []string{"snooze"},
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
				},
				"strict": {
					LimitClassDigestMinSeverity:                                    "elevated",
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset: "shared-exact",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base", "overlay"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile?webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			WebhookName       string                   `json:"webhook_name"`
			ProfileChain      []string                 `json:"profile_chain"`
			Profile           string                   `json:"profile"`
			AppliedProfiles   []map[string]interface{} `json:"applied_profiles"`
			EffectiveProfile  map[string]interface{}   `json:"effective_profile"`
			FieldSources      map[string]string        `json:"field_sources"`
			AvailableProfiles []string                 `json:"available_profiles"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.WebhookName != "pager" || strings.Join(payload.Inspection.ProfileChain, ",") != "base,overlay" || payload.Inspection.Profile != "strict" {
		t.Fatalf("unexpected inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedProfiles) != 3 {
		t.Fatalf("expected three applied profiles, got %+v", payload.Inspection.AppliedProfiles)
	}
	if payload.Inspection.FieldSources["limitClassDigestTypes"] != "profile_chain:overlay" {
		t.Fatalf("expected limitClassDigestTypes source profile_chain:overlay, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestMinSeverity"] != "profile:strict" {
		t.Fatalf("expected limitClassDigestMinSeverity source profile:strict, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestMaxBucketClasses"] != "webhook" {
		t.Fatalf("expected limitClassDigestMaxBucketClasses source webhook, got %+v", payload.Inspection.FieldSources)
	}
	if payload.Inspection.FieldSources["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"] != "profile:strict" {
		t.Fatalf("expected exact severity policy source profile:strict, got %+v", payload.Inspection.FieldSources)
	}
	types, ok := payload.Inspection.EffectiveProfile["limitClassDigestTypes"].([]interface{})
	if !ok || len(types) != 1 || types[0] != "snooze" {
		t.Fatalf("expected resolved digest types snooze, got %+v", payload.Inspection.EffectiveProfile["limitClassDigestTypes"])
	}
	policy, ok := payload.Inspection.EffectiveProfile["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"].(map[string]interface{})
	if !ok || policy["dominantMode"] != "weighted_score" {
		t.Fatalf("expected resolved exact severity policy from preset, got %+v", payload.Inspection.EffectiveProfile["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"])
	}
	if len(payload.Inspection.AvailableProfiles) != 3 {
		t.Fatalf("expected three available profiles, got %+v", payload.Inspection.AvailableProfiles)
	}
}

func TestInspectGatewayLimitClassDigestAssertionPresetReturnsResolvedChain(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset?preset=prod-strict", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			PresetName     string                   `json:"preset_name"`
			PresetChain    []string                 `json:"preset_chain"`
			AppliedPresets []map[string]interface{} `json:"applied_presets"`
			RuleSources    []string                 `json:"rule_sources"`
			GroupSources   []string                 `json:"group_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.PresetName != "prod-strict" || strings.Join(payload.Inspection.PresetChain, ",") != "base-safety" {
		t.Fatalf("unexpected preset inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if len(payload.Inspection.RuleSources) != 1 || payload.Inspection.RuleSources[0] != "preset:base-safety" {
		t.Fatalf("expected inherited rule source, got %+v", payload.Inspection.RuleSources)
	}
	if len(payload.Inspection.GroupSources) != 1 || payload.Inspection.GroupSources[0] != "preset:prod-strict" {
		t.Fatalf("expected group source from prod-strict, got %+v", payload.Inspection.GroupSources)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetReturnsRulesTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain?preset=prod-strict&kind=rules", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Kind       string        `json:"kind"`
			FinalValue []interface{} `json:"final_value"`
			Stages     []struct {
				Stage   string        `json:"stage"`
				Value   []interface{} `json:"value"`
				Changed bool          `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Kind != "rules" || len(payload.Explanation.FinalValue) != 2 {
		t.Fatalf("unexpected assertion preset explanation: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 2 || payload.Explanation.Stages[0].Stage != "preset:base-safety" || payload.Explanation.Stages[1].Stage != "preset:prod-strict" {
		t.Fatalf("unexpected preset explain stages: %+v", payload.Explanation.Stages)
	}
}

func TestGetGatewayLimitClassDigestAssertionGroupPresetReturnsInspection(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset?preset=strict-groups", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Inspection struct {
			PresetName     string                   `json:"preset_name"`
			PresetChain    []string                 `json:"preset_chain"`
			AppliedPresets []map[string]interface{} `json:"applied_presets"`
			GroupSources   []string                 `json:"group_sources"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Inspection.PresetName != "strict-groups" || strings.Join(payload.Inspection.PresetChain, ",") != "base-groups" {
		t.Fatalf("unexpected assertion group preset inspection identity: %+v", payload.Inspection)
	}
	if len(payload.Inspection.AppliedPresets) != 2 {
		t.Fatalf("expected two applied group presets, got %+v", payload.Inspection.AppliedPresets)
	}
	if len(payload.Inspection.GroupSources) != 2 || payload.Inspection.GroupSources[0] != "preset:base-groups" || payload.Inspection.GroupSources[1] != "preset:strict-groups" {
		t.Fatalf("unexpected group sources: %+v", payload.Inspection.GroupSources)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/diff?from_preset=strict-groups&to_preset=base-groups", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				PresetName string `json:"preset_name"`
			} `json:"from"`
			To struct {
				PresetName string `json:"preset_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.PresetName != "strict-groups" || payload.Diff.To.PresetName != "base-groups" {
		t.Fatalf("unexpected assertion group preset diff identity: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedFields["groups"]; !ok {
		t.Fatalf("expected groups diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetReturnsTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain?preset=strict-groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Kind       string        `json:"kind"`
			FinalValue []interface{} `json:"final_value"`
			Stages     []struct {
				Stage   string        `json:"stage"`
				Value   []interface{} `json:"value"`
				Changed bool          `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Kind != "groups" || len(payload.Explanation.FinalValue) != 2 {
		t.Fatalf("unexpected assertion group preset explanation: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 2 || payload.Explanation.Stages[0].Stage != "preset:base-groups" || payload.Explanation.Stages[1].Stage != "preset:strict-groups" {
		t.Fatalf("unexpected assertion group preset explain stages: %+v", payload.Explanation.Stages)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/diff?from_preset=strict-groups&to_preset=base-groups", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Kind         string `json:"kind"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue []interface{} `json:"from_value"`
				ToValue   []interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Kind != "groups" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected assertion group preset explain diff: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedStages["preset:strict-groups"]; !ok {
		t.Fatalf("expected strict-groups stage diff, got %+v", payload.Diff.ChangedStages)
	}
}

func TestExplainGatewayLimitClassDigestAssertionGroupPresetBundleReturnsMultiplePresets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainBundle{
				"core": {
					Presets: []string{"base-groups", "strict-groups"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle?bundle=core", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionGroupPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Bundles      []string `json:"bundles"`
			Presets      []string `json:"presets"`
			Explanations map[string]struct {
				Kind string `json:"kind"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Bundles) != 1 || payload.Bundle.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion group preset bundle names: %+v", payload.Bundle.Bundles)
	}
	if len(payload.Bundle.Presets) != 2 {
		t.Fatalf("expected two group presets in bundle, got %+v", payload.Bundle.Presets)
	}
	if payload.Bundle.Explanations["base-groups"].Kind != "groups" || payload.Bundle.Explanations["strict-groups"].Kind != "groups" {
		t.Fatalf("unexpected group preset bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestDiffGatewayLimitClassDigestAssertionGroupPresetExplanationBundleReturnsChangedPresets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"base-groups": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"exists"},
					}},
				},
				"strict-groups": {
					PresetChain: []string{"base-groups"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionGroupPresetExplainBundles: map[string]config.LimitClassDigestAssertionGroupPresetExplainBundle{
				"base": {
					Presets: []string{"base-groups"},
				},
				"strict": {
					Presets: []string{"strict-groups"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff?from_bundle=base&to_bundle=strict", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionGroupPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Presets        []string `json:"presets"`
			ChangedPresets []string `json:"changed_presets"`
			PresetDiffs    map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"preset_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Presets) != 2 {
		t.Fatalf("expected two presets in diff, got %+v", payload.Diff.Presets)
	}
	if len(payload.Diff.ChangedPresets) != 2 {
		t.Fatalf("expected two changed presets, got %+v", payload.Diff.ChangedPresets)
	}
	if !payload.Diff.PresetDiffs["base-groups"].FinalChanged || !payload.Diff.PresetDiffs["strict-groups"].FinalChanged {
		t.Fatalf("unexpected group preset bundle diff detail: %+v", payload.Diff.PresetDiffs)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetReturnsChangedFields(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/diff?from_preset=prod-strict&to_preset=base-safety", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPreset(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				PresetName string `json:"preset_name"`
			} `json:"from"`
			To struct {
				PresetName string `json:"preset_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.PresetName != "prod-strict" || payload.Diff.To.PresetName != "base-safety" {
		t.Fatalf("unexpected assertion preset diff identity: %+v", payload.Diff)
	}
	if _, ok := payload.Diff.ChangedFields["groups"]; !ok {
		t.Fatalf("expected groups diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/diff?from_preset=prod-strict&to_preset=base-safety&kind=rules", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Kind         string `json:"kind"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue []interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue []interface{} `json:"from_value"`
				ToValue   []interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Kind != "rules" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected assertion preset explanation diff: %+v", payload.Diff)
	}
	if len(payload.Diff.From.FinalValue) != 2 || len(payload.Diff.To.FinalValue) != 1 {
		t.Fatalf("unexpected final values in assertion preset explanation diff: %+v", payload.Diff)
	}
	stage, ok := payload.Diff.ChangedStages["preset:prod-strict"]
	if !ok {
		t.Fatalf("expected prod-strict changed stage, got %+v", payload.Diff.ChangedStages)
	}
	if len(stage.FromValue) != 1 || len(stage.ToValue) != 0 {
		t.Fatalf("unexpected changed stage values: %+v", stage)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetBundleReturnsKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?preset=prod-strict&kind=rules&kind=groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Inspection struct {
				PresetName string `json:"preset_name"`
			} `json:"inspection"`
			Kinds        []string `json:"kinds"`
			Explanations map[string]struct {
				Kind string `json:"kind"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Bundle.Inspection.PresetName != "prod-strict" {
		t.Fatalf("unexpected preset bundle inspection: %+v", payload.Bundle.Inspection)
	}
	if len(payload.Bundle.Kinds) != 2 || payload.Bundle.Kinds[0] != "rules" || payload.Bundle.Kinds[1] != "groups" {
		t.Fatalf("unexpected preset bundle kinds: %+v", payload.Bundle.Kinds)
	}
	if payload.Bundle.Explanations["rules"].Kind != "rules" || payload.Bundle.Explanations["groups"].Kind != "groups" {
		t.Fatalf("unexpected preset bundle explanations: %+v", payload.Bundle.Explanations)
	}
}

func TestExplainGatewayLimitClassDigestAssertionPresetBundleResolvesNamedBundles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"prod-strict": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle?preset=prod-strict&bundle=core&kind=groups", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestAssertionPresetBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Kinds []string `json:"kinds"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Bundle.Kinds) != 2 || payload.Bundle.Kinds[0] != "rules" || payload.Bundle.Kinds[1] != "groups" {
		t.Fatalf("unexpected named preset bundle kinds: %+v", payload.Bundle.Kinds)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationBundleReturnsChangedKinds(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules", "groups"}},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?from_preset=prod-strict&to_preset=base-safety&bundle=core", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Bundles      []string `json:"bundles"`
			Kinds        []string `json:"kinds"`
			ChangedKinds []string `json:"changed_kinds"`
			KindDiffs    map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"kind_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion preset bundle diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Kinds) != 2 || payload.Diff.Kinds[0] != "rules" || payload.Diff.Kinds[1] != "groups" {
		t.Fatalf("unexpected assertion preset bundle diff kinds: %+v", payload.Diff.Kinds)
	}
	if len(payload.Diff.ChangedKinds) != 1 || payload.Diff.ChangedKinds[0] != "rules" {
		t.Fatalf("unexpected assertion preset bundle diff changed kinds: %+v", payload.Diff.ChangedKinds)
	}
	if !payload.Diff.KindDiffs["rules"].FinalChanged || payload.Diff.KindDiffs["groups"].FinalChanged {
		t.Fatalf("unexpected assertion preset bundle diff detail: %+v", payload.Diff.KindDiffs)
	}
}

func TestDiffGatewayLimitClassDigestAssertionPresetExplanationBundleSupportsDiffProfiles(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestAssertionExplainBundles: map[string]config.LimitClassDigestAssertionExplainBundle{
				"core": {Kinds: []string{"rules", "groups"}},
			},
			LimitClassDigestAssertionGroupPresets: map[string]config.LimitClassDigestAssertionGroupPreset{
				"shared-rules-check": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:not_contains:warning"},
					}},
				},
				"strict-groups-check": {
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"contains:regex:^strict"},
					}},
				},
			},
			LimitClassDigestAssertionExplainDiffProfiles: map[string]config.LimitClassDigestAssertionExplainDiffProfile{
				"preset-audit": {
					Bundles:             []string{"core"},
					AllowedChangedKinds: []string{"rules"},
					ExpectedFromValues: map[string]string{
						"groups": `[{"operator":"allOf","rules":["regex:^strict"]}]`,
					},
					ExpectedToValues: map[string]string{
						"rules": `["exists","not_contains:warning"]`,
					},
					AssertFromRules: map[string][]string{
						"rules": {"contains:not_contains:warning"},
					},
					AssertToRules: map[string][]string{
						"groups": {"contains:regex:^strict"},
					},
					AssertFromGroupPresets: map[string][]string{
						"rules": {"shared-rules-check"},
					},
					AssertToGroupPresets: map[string][]string{
						"groups": {"strict-groups-check"},
					},
					AssertFromGroups: map[string][]config.LimitClassDigestAssertionGroup{
						"rules": {{
							Operator: "allOf",
							Rules:    []string{"exists", "contains:not_contains:warning"},
						}},
					},
					AssertToGroups: map[string][]config.LimitClassDigestAssertionGroup{
						"groups": {{
							Operator: "allOf",
							Rules:    []string{"contains:regex:^strict"},
						}},
					},
				},
			},
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
				"prod-strict": {
					PresetChain: []string{"base-safety"},
					Rules:       []string{"not_contains:warning"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^strict"},
					}},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff?from_preset=prod-strict&to_preset=base-safety&diff_profile=preset-audit", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestAssertionPresetExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles           []string `json:"diff_profiles"`
			Bundles                []string `json:"bundles"`
			Kinds                  []string `json:"kinds"`
			ChangedKinds           []string `json:"changed_kinds"`
			UnexpectedChangedKinds []string `json:"unexpected_changed_kinds"`
			AssertionFailures      []struct {
				Side  string `json:"side"`
				Field string `json:"field"`
				Rule  string `json:"rule"`
			} `json:"assertion_failures"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "preset-audit" {
		t.Fatalf("unexpected assertion preset diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "core" {
		t.Fatalf("unexpected assertion preset diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.Kinds) != 2 {
		t.Fatalf("unexpected assertion preset diff kinds: %+v", payload.Diff.Kinds)
	}
	if len(payload.Diff.ChangedKinds) != 2 {
		t.Fatalf("unexpected assertion preset diff changed kinds: %+v", payload.Diff.ChangedKinds)
	}
	if len(payload.Diff.UnexpectedChangedKinds) != 1 || payload.Diff.UnexpectedChangedKinds[0] != "groups" {
		t.Fatalf("unexpected assertion preset diff unexpected kinds: %+v", payload.Diff.UnexpectedChangedKinds)
	}
	if len(payload.Diff.AssertionFailures) != 5 {
		t.Fatalf("expected five assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
}

func TestDiffGatewayLimitClassDigestProfileSupportsWebhookAndProfileTargets(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestHiddenStrategyPolicyPresets: map[string]config.LimitClassDigestHiddenStrategyPolicy{
				"shared-exact": {
					DominantMode:   "weighted_score",
					PriorityWeight: 7,
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestTypes:                  []string{"alert"},
					LimitClassDigestMinSeverity:            "warning",
					LimitClassDigestMinBucketClassPriority: 4,
				},
				"strict": {
					LimitClassDigestTypes:       []string{"snooze"},
					LimitClassDigestMinSeverity: "critical",
					LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset: "shared-exact",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/diff?from_webhook=pager&to_profile=base", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			From struct {
				TargetType  string `json:"target_type"`
				WebhookName string `json:"webhook_name"`
			} `json:"from"`
			To struct {
				TargetType  string `json:"target_type"`
				ProfileName string `json:"profile_name"`
			} `json:"to"`
			ChangedFields map[string]struct {
				FromValue  interface{} `json:"from_value"`
				ToValue    interface{} `json:"to_value"`
				FromSource string      `json:"from_source"`
				ToSource   string      `json:"to_source"`
			} `json:"changed_fields"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.From.TargetType != "webhook" || payload.Diff.From.WebhookName != "pager" {
		t.Fatalf("unexpected from inspection: %+v", payload.Diff.From)
	}
	if payload.Diff.To.TargetType != "profile" || payload.Diff.To.ProfileName != "base" {
		t.Fatalf("unexpected to inspection: %+v", payload.Diff.To)
	}
	if payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"].FromSource != "webhook" {
		t.Fatalf("expected webhook source for max bucket classes, got %+v", payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"])
	}
	if payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"].ToValue != nil {
		t.Fatalf("expected nil profile-side max bucket classes, got %+v", payload.Diff.ChangedFields["limitClassDigestMaxBucketClasses"])
	}
	if payload.Diff.ChangedFields["limitClassDigestMinSeverity"].FromSource != "profile:strict" || payload.Diff.ChangedFields["limitClassDigestMinSeverity"].ToSource != "profile:base" {
		t.Fatalf("expected strict vs base source attribution, got %+v", payload.Diff.ChangedFields["limitClassDigestMinSeverity"])
	}
	if _, ok := payload.Diff.ChangedFields["limitClassDigestTruncatedReasonBucketExactSeverityPolicy"]; !ok {
		t.Fatalf("expected exact severity policy diff, got %+v", payload.Diff.ChangedFields)
	}
}

func TestExplainGatewayLimitClassDigestProfileReturnsFieldTrace(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain?webhook=pager&field=limitClassDigestMinSeverity", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestProfile(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Explanation struct {
			Field       string      `json:"field"`
			FinalValue  interface{} `json:"final_value"`
			FinalSource string      `json:"final_source"`
			Stages      []struct {
				Stage   string      `json:"stage"`
				Source  string      `json:"source"`
				Value   interface{} `json:"value"`
				Changed bool        `json:"changed"`
			} `json:"stages"`
		} `json:"explanation"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Explanation.Field != "limitClassDigestMinSeverity" || payload.Explanation.FinalValue != "critical" || payload.Explanation.FinalSource != "webhook" {
		t.Fatalf("unexpected explanation identity: %+v", payload.Explanation)
	}
	if len(payload.Explanation.Stages) != 3 {
		t.Fatalf("expected three explanation stages, got %+v", payload.Explanation.Stages)
	}
	if payload.Explanation.Stages[0].Stage != "profile_chain:base" || payload.Explanation.Stages[0].Value != "warning" {
		t.Fatalf("unexpected first stage: %+v", payload.Explanation.Stages[0])
	}
	if payload.Explanation.Stages[1].Stage != "profile:strict" || payload.Explanation.Stages[1].Value != "elevated" {
		t.Fatalf("unexpected second stage: %+v", payload.Explanation.Stages[1])
	}
	if payload.Explanation.Stages[2].Stage != "webhook" || payload.Explanation.Stages[2].Value != "critical" {
		t.Fatalf("unexpected third stage: %+v", payload.Explanation.Stages[2])
	}
}

func TestDiffGatewayLimitClassDigestProfileExplanationReturnsStageDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/diff?from_webhook=pager&to_profile=base&field=limitClassDigestMinSeverity", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanation(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			Field        string `json:"field"`
			FinalChanged bool   `json:"final_changed"`
			From         struct {
				FinalValue interface{} `json:"final_value"`
			} `json:"from"`
			To struct {
				FinalValue interface{} `json:"final_value"`
			} `json:"to"`
			ChangedStages map[string]struct {
				FromValue interface{} `json:"from_value"`
				ToValue   interface{} `json:"to_value"`
			} `json:"changed_stages"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Diff.Field != "limitClassDigestMinSeverity" || !payload.Diff.FinalChanged {
		t.Fatalf("unexpected explanation diff summary: %+v", payload.Diff)
	}
	if payload.Diff.From.FinalValue != "critical" || payload.Diff.To.FinalValue != "warning" {
		t.Fatalf("unexpected final values: %+v", payload.Diff)
	}
	if stage := payload.Diff.ChangedStages["profile:strict"]; stage.FromValue != "elevated" || stage.ToValue != nil {
		t.Fatalf("unexpected strict stage diff: %+v", stage)
	}
	if stage := payload.Diff.ChangedStages["webhook"]; stage.FromValue != "critical" || stage.ToValue != nil {
		t.Fatalf("unexpected webhook stage diff: %+v", stage)
	}
}

func TestExplainGatewayLimitClassDigestProfileBundleReturnsMultipleFieldTraces(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity"},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity: "warning",
					LimitClassDigestTypes:       []string{"alert"},
				},
				"strict": {
					LimitClassDigestMinSeverity: "elevated",
					LimitClassDigestTypes:       []string{"snooze"},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestProfile:      "strict",
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle?webhook=pager&bundle=ops-core&field=limitClassDigestTypes", nil)
	resp := httptest.NewRecorder()
	api.explainGatewayLimitClassDigestProfileBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Bundle struct {
			Inspection struct {
				WebhookName string `json:"webhook_name"`
			} `json:"inspection"`
			Bundles      []string `json:"bundles"`
			Fields       []string `json:"fields"`
			Explanations map[string]struct {
				Field      string      `json:"field"`
				FinalValue interface{} `json:"final_value"`
			} `json:"explanations"`
		} `json:"bundle"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Bundle.Inspection.WebhookName != "pager" {
		t.Fatalf("unexpected inspection webhook: %+v", payload.Bundle.Inspection)
	}
	if len(payload.Bundle.Bundles) != 1 || payload.Bundle.Bundles[0] != "ops-core" {
		t.Fatalf("unexpected bundle list: %+v", payload.Bundle.Bundles)
	}
	if len(payload.Bundle.Fields) != 2 || payload.Bundle.Fields[0] != "limitClassDigestMinSeverity" || payload.Bundle.Fields[1] != "limitClassDigestTypes" {
		t.Fatalf("unexpected field list: %+v", payload.Bundle.Fields)
	}
	if payload.Bundle.Explanations["limitClassDigestMinSeverity"].FinalValue != "critical" {
		t.Fatalf("unexpected min severity explanation: %+v", payload.Bundle.Explanations["limitClassDigestMinSeverity"])
	}
	types, ok := payload.Bundle.Explanations["limitClassDigestTypes"].FinalValue.([]interface{})
	if !ok || len(types) != 1 || types[0] != "snooze" {
		t.Fatalf("unexpected types explanation: %+v", payload.Bundle.Explanations["limitClassDigestTypes"])
	}
}

func TestDiffGatewayLimitClassDigestProfileExplainBundleReturnsFieldDiffs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity", "limitClassDigestTypes", "limitClassDigestMaxBucketClasses"},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					FromRole:             "baseline",
					ToRole:               "pager",
					Bundles:              []string{"ops-core"},
					AllowedChangedFields: []string{"limitClassDigestMinSeverity"},
					ExpectedFromValues: map[string]string{
						"limitClassDigestMinSeverity": `"critical"`,
					},
					ExpectedToValues: map[string]string{
						"limitClassDigestTypes": `["snooze"]`,
					},
					AssertFromRules: map[string][]string{
						"limitClassDigestTypes": {"contains:vip-only"},
					},
					AssertToRules: map[string][]string{
						"limitClassDigestMaxBucketClasses": {"lte:0"},
					},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {
					LimitClassDigestMinSeverity:      "warning",
					LimitClassDigestTypes:            []string{"alert"},
					LimitClassDigestMaxBucketClasses: 3,
				},
				"strict": {
					LimitClassDigestMinSeverity:      "elevated",
					LimitClassDigestTypes:            []string{"snooze"},
					LimitClassDigestMaxBucketClasses: 1,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                             "pager",
				URL:                              "https://example.com/pager",
				Events:                           []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain:     []string{"base"},
				LimitClassDigestProfile:          "strict",
				LimitClassDigestMinSeverity:      "critical",
				LimitClassDigestTypes:            []string{"alert"},
				LimitClassDigestMaxBucketClasses: 2,
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?from_webhook=pager&to_profile=base&diff_profile=pager-audit&from_role=baseline&to_role=pager", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Diff struct {
			DiffProfiles            []string `json:"diff_profiles"`
			Bundles                 []string `json:"bundles"`
			Fields                  []string `json:"fields"`
			ChangedFields           []string `json:"changed_fields"`
			UnexpectedChangedFields []string `json:"unexpected_changed_fields"`
			AssertionFailures       []struct {
				Side     string      `json:"side"`
				Field    string      `json:"field"`
				Rule     string      `json:"rule"`
				Expected interface{} `json:"expected"`
				Actual   interface{} `json:"actual"`
			} `json:"assertion_failures"`
			FieldDiffs map[string]struct {
				FinalChanged bool `json:"final_changed"`
			} `json:"field_diffs"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(payload.Diff.Bundles) != 1 || payload.Diff.Bundles[0] != "ops-core" {
		t.Fatalf("unexpected diff bundles: %+v", payload.Diff.Bundles)
	}
	if len(payload.Diff.DiffProfiles) != 1 || payload.Diff.DiffProfiles[0] != "pager-audit" {
		t.Fatalf("unexpected diff profiles: %+v", payload.Diff.DiffProfiles)
	}
	if len(payload.Diff.Fields) != 3 || payload.Diff.Fields[0] != "limitClassDigestMinSeverity" || payload.Diff.Fields[1] != "limitClassDigestTypes" || payload.Diff.Fields[2] != "limitClassDigestMaxBucketClasses" {
		t.Fatalf("unexpected diff fields: %+v", payload.Diff.Fields)
	}
	if len(payload.Diff.ChangedFields) != 3 {
		t.Fatalf("expected three changed fields, got %+v", payload.Diff.ChangedFields)
	}
	if len(payload.Diff.UnexpectedChangedFields) != 2 || payload.Diff.UnexpectedChangedFields[0] != "limitClassDigestTypes" || payload.Diff.UnexpectedChangedFields[1] != "limitClassDigestMaxBucketClasses" {
		t.Fatalf("expected unexpected change on limitClassDigestTypes, got %+v", payload.Diff.UnexpectedChangedFields)
	}
	if len(payload.Diff.AssertionFailures) != 3 {
		t.Fatalf("expected three assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	var foundFromContains, foundToExact, foundToLTE bool
	for _, failure := range payload.Diff.AssertionFailures {
		if failure.Side == "from" && failure.Field == "limitClassDigestTypes" && failure.Rule == "contains:vip-only" {
			foundFromContains = true
		}
		if failure.Side == "to" && failure.Field == "limitClassDigestTypes" && failure.Rule == "" {
			foundToExact = true
		}
		if failure.Side == "to" && failure.Field == "limitClassDigestMaxBucketClasses" && failure.Rule == "lte:0" {
			foundToLTE = true
		}
	}
	if !foundFromContains || !foundToExact || !foundToLTE {
		t.Fatalf("expected contains, exact, and lte assertion failures, got %+v", payload.Diff.AssertionFailures)
	}
	if !payload.Diff.FieldDiffs["limitClassDigestMinSeverity"].FinalChanged || !payload.Diff.FieldDiffs["limitClassDigestTypes"].FinalChanged || !payload.Diff.FieldDiffs["limitClassDigestMaxBucketClasses"].FinalChanged {
		t.Fatalf("expected final changes for all fields, got %+v", payload.Diff.FieldDiffs)
	}
}

func TestDiffGatewayLimitClassDigestProfileExplainBundleRejectsRoleMismatch(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitClassDigestExplainBundles: map[string]config.LimitClassDigestExplainBundle{
				"ops-core": {
					Fields: []string{"limitClassDigestMinSeverity"},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					FromRole: "baseline",
					ToRole:   "pager",
					Bundles:  []string{"ops-core"},
				},
			},
			LimitClassDigestProfiles: map[string]config.LimitAlertRecipientProfile{
				"base": {LimitClassDigestMinSeverity: "warning"},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				Name:                         "pager",
				URL:                          "https://example.com/pager",
				Events:                       []string{"gateway.limit_class_alert_digest"},
				LimitClassDigestProfileChain: []string{"base"},
				LimitClassDigestMinSeverity:  "critical",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-digest-profile/explain/bundle/diff?from_webhook=pager&to_profile=base&diff_profile=pager-audit&from_role=pager&to_role=baseline", nil)
	resp := httptest.NewRecorder()
	api.diffGatewayLimitClassDigestProfileExplanationBundle(resp, req)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.Code, resp.Body.String())
	}
}

func TestEvaluateLimitClassDigestAssertionRuleSupportsRegexExistsAndNotContains(t *testing.T) {
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("exists", "critical"); !passed || expected != "exists" || actual != "critical" {
		t.Fatalf("expected exists rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("exists", ""); passed {
		t.Fatalf("expected exists rule to fail on empty string")
	}
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("regex:^crit", "critical"); !passed || expected != "^crit" || actual != "critical" {
		t.Fatalf("expected regex rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("regex:^crit", "warning"); passed {
		t.Fatalf("expected regex rule to fail on non-matching string")
	}
	if expected, actual, passed := evaluateLimitClassDigestAssertionRule("not_contains:alert", []interface{}{"snooze", "vip"}); !passed || expected != "alert" || !reflect.DeepEqual(actual, []interface{}{"snooze", "vip"}) {
		t.Fatalf("expected not_contains rule to pass, got expected=%v actual=%v passed=%v", expected, actual, passed)
	}
	if _, _, passed := evaluateLimitClassDigestAssertionRule("not_contains:alert", []interface{}{"alert", "vip"}); passed {
		t.Fatalf("expected not_contains rule to fail when value is present")
	}
}

func TestEvaluateLimitClassDigestAssertionGroupSupportsAllOfAndAnyOf(t *testing.T) {
	allOf := config.LimitClassDigestAssertionGroup{
		Operator: "allOf",
		Rules:    []string{"exists", "regex:^crit"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(allOf, "critical"); !result.Passed {
		t.Fatalf("expected allOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(allOf, "warning"); result.Passed || result.Expected != "allOf(exists,regex:^crit)" {
		t.Fatalf("expected allOf group to fail with formatted expectation, got %+v", result)
	}

	anyOf := config.LimitClassDigestAssertionGroup{
		Operator: "anyOf",
		Rules:    []string{"contains:vip", "contains:gold"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(anyOf, []interface{}{"gold", "standard"}); !result.Passed {
		t.Fatalf("expected anyOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(anyOf, []interface{}{"silver", "standard"}); result.Passed || result.Expected != "anyOf(contains:vip,contains:gold)" {
		t.Fatalf("expected anyOf group to fail with formatted expectation, got %+v", result)
	}

	noneOf := config.LimitClassDigestAssertionGroup{
		Operator: "noneOf",
		Rules:    []string{"contains:blocked", "regex:^deny"},
	}
	if result := evaluateLimitClassDigestAssertionGroup(noneOf, "allowed-value"); !result.Passed {
		t.Fatalf("expected noneOf group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(noneOf, "deny-this"); result.Passed || result.Expected != "noneOf(contains:blocked,regex:^deny)" {
		t.Fatalf("expected noneOf group to fail with formatted expectation, got %+v", result)
	}

	nested := config.LimitClassDigestAssertionGroup{
		Operator: "allOf",
		Rules:    []string{"exists"},
		Groups: []config.LimitClassDigestAssertionGroup{
			{
				Operator: "anyOf",
				Rules:    []string{"regex:^crit", "contains:vip"},
			},
		},
	}
	if result := evaluateLimitClassDigestAssertionGroup(nested, "critical"); !result.Passed {
		t.Fatalf("expected nested group to pass, got %+v", result)
	}
	if result := evaluateLimitClassDigestAssertionGroup(nested, "standard"); result.Passed || result.Expected != "allOf(exists,anyOf(regex:^crit,contains:vip))" {
		t.Fatalf("expected nested group to fail with formatted expectation, got %+v", result)
	}
}

func TestResolveLimitClassDigestExplainBundleDiffInputsMergesAssertionPresets(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			LimitClassDigestAssertionPresets: map[string]config.LimitClassDigestAssertionPreset{
				"base-safety": {
					Rules: []string{"exists"},
				},
				"strict-severity": {
					PresetChain: []string{"base-safety"},
					Groups: []config.LimitClassDigestAssertionGroup{{
						Operator: "allOf",
						Rules:    []string{"regex:^crit"},
					}},
				},
			},
			LimitClassDigestExplainDiffProfiles: map[string]config.LimitClassDigestExplainDiffProfile{
				"pager-audit": {
					AssertFromPresets: map[string][]string{
						"limitClassDigestMinSeverity": {"strict-severity"},
					},
					AssertFromRules: map[string][]string{
						"limitClassDigestMinSeverity": {"not_contains:warning"},
					},
				},
			},
		},
	}

	_, _, _, _, _, fromRules, _, fromGroups, _, _, _, ok := resolveLimitClassDigestExplainBundleDiffInputs(cfg, []string{"pager-audit"}, nil, nil)
	if !ok {
		t.Fatalf("expected resolveLimitClassDigestExplainBundleDiffInputs to succeed")
	}
	if got := fromRules["limitClassDigestMinSeverity"]; len(got) != 2 || got[0] != "exists" || got[1] != "not_contains:warning" {
		t.Fatalf("expected preset and inline rules to merge for limitClassDigestMinSeverity, got %+v", got)
	}
	if got := fromGroups["limitClassDigestMinSeverity"]; len(got) != 1 || got[0].Operator != "allOf" || len(got[0].Rules) != 1 || got[0].Rules[0] != "regex:^crit" {
		t.Fatalf("expected preset groups to merge for limitClassDigestMinSeverity, got %+v", got)
	}
}
