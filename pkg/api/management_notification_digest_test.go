package api

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func TestShapeLimitClassDigestPayloadForReceiverHonorsExactSeverities(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)
	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSeverities: []string{"warning", "critical"},
	}, payload)
	data := shaped.Data

	snoozes, ok := data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", data["snoozes"])
	}
	if len(snoozes) != 2 {
		t.Fatalf("expected warning and critical snoozes to remain detailed, got %d (%v)", len(snoozes), snoozes)
	}
	gotSeverities := make([]string, 0, len(snoozes))
	for _, item := range snoozes {
		entry, _ := item.(map[string]interface{})
		gotSeverities = append(gotSeverities, normalizeSLABreachTier(fmt.Sprint(entry["severity"])))
	}
	sort.Strings(gotSeverities)
	if strings.Join(gotSeverities, ",") != "critical,warning" {
		t.Fatalf("expected detailed severities critical and warning, got %v", gotSeverities)
	}
	if intValue(data["excluded_class_snooze_count"]) != 1 {
		t.Fatalf("expected one excluded snooze, got %+v", data["excluded_class_snooze_count"])
	}
	if receiverSeverities, ok := data["receiver_detailed_severities"].([]string); ok {
		sort.Strings(receiverSeverities)
		if strings.Join(receiverSeverities, ",") != "critical,warning" {
			t.Fatalf("expected receiver severities critical and warning, got %v", receiverSeverities)
		}
	} else {
		t.Fatalf("expected receiver_detailed_severities []string, got %T", data["receiver_detailed_severities"])
	}
}

func TestEffectiveNotificationWebhookLimitAlertProfileInheritsDefaults(t *testing.T) {
	profileSeverities := []string{"critical"}
	profiles := map[string]config.LimitAlertRecipientProfile{
		"ops": {
			MinLimitAlertSeverity:                  "elevated",
			MinLimitAlertBucketClassPriority:       7,
			LimitClassDigestMinSeverity:            "warning",
			LimitClassDigestTypes:                  []string{"snooze"},
			LimitClassDigestSeverities:             profileSeverities,
			LimitClassDigestMinBucketClassPriority: 5,
			LimitClassDigestMaxBucketClasses:       2,
			LimitAlertTypes:                        []string{"concurrency_queue_full"},
			LimitAlertKeyTypes:                     []string{"jwt_sub"},
			LimitAlertBucketClasses:                []string{"vip-jwt"},
			LimitAlertBucketIDRegex:                "^vip-",
			LimitAlertCooldown:                     "10m",
			LimitClassSnoozeExpiryCooldown:         "5m",
			LimitClassSnoozeExpiryWithin:           "15m",
			LimitClassSnoozeExpiryStages:           []string{"critical"},
			LimitClassSnoozeEventTypes:             []string{"expiring"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		},
	}
	webhook := effectiveNotificationWebhookLimitAlertProfile(config.NotificationWebhook{
		LimitAlertProfile:     "ops",
		MinLimitAlertSeverity: "critical",
		LimitAlertTypes:       []string{"rate_limit"},
	}, profiles)

	if webhook.MinLimitAlertSeverity != "critical" {
		t.Fatalf("expected explicit min severity to win, got %q", webhook.MinLimitAlertSeverity)
	}
	if strings.Join(webhook.LimitAlertTypes, ",") != "rate_limit" {
		t.Fatalf("expected explicit alert types to win, got %v", webhook.LimitAlertTypes)
	}
	if webhook.MinLimitAlertBucketClassPriority != 7 || webhook.LimitClassDigestMaxBucketClasses != 2 {
		t.Fatalf("expected integer profile defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" || strings.Join(webhook.LimitClassDigestSeverities, ",") != "critical" {
		t.Fatalf("expected digest profile slices to inherit, got types=%v severities=%v", webhook.LimitClassDigestTypes, webhook.LimitClassDigestSeverities)
	}
	if webhook.LimitAlertCooldown != "10m" || webhook.LimitClassSnoozeExpiryWithin != "15m" {
		t.Fatalf("expected cooldown/window profile defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected hidden strategy policy preset chain to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected hidden strategy policy preset to inherit, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}

	profileSeverities[0] = "warning"
	if strings.Join(webhook.LimitClassDigestSeverities, ",") != "critical" {
		t.Fatalf("expected inherited slices to be cloned, got %v", webhook.LimitClassDigestSeverities)
	}
}

func TestEffectiveNotificationWebhookLimitClassDigestProfileInheritsDefaults(t *testing.T) {
	profiles := map[string]config.LimitAlertRecipientProfile{
		"shared-digest": {
			LimitClassDigestTypes:                                               []string{"snooze"},
			LimitClassDigestSummaryOnlyTypes:                                    []string{"alert"},
			LimitClassDigestMinSeverity:                                         "elevated",
			LimitClassDigestMinBucketClassPriority:                              8,
			LimitClassDigestTruncatedReasonBucketMode:                           "detailed",
			LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:            []string{"max_reasons", "exact_severity"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		},
	}

	webhook := effectiveNotificationWebhookLimitClassDigestProfile(config.NotificationWebhook{
		LimitClassDigestProfile:          "shared-digest",
		LimitClassDigestMinSeverity:      "critical",
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
	}, profiles)

	if webhook.LimitClassDigestMinSeverity != "critical" {
		t.Fatalf("expected explicit digest min severity to win, got %q", webhook.LimitClassDigestMinSeverity)
	}
	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" {
		t.Fatalf("expected digest types to inherit, got %v", webhook.LimitClassDigestTypes)
	}
	if strings.Join(webhook.LimitClassDigestSummaryOnlyTypes, ",") != "snooze" {
		t.Fatalf("expected explicit summary-only types to win, got %v", webhook.LimitClassDigestSummaryOnlyTypes)
	}
	if webhook.LimitClassDigestMinBucketClassPriority != 8 || webhook.LimitClassDigestTruncatedReasonBucketMode != "detailed" {
		t.Fatalf("expected digest defaults to inherit, got %+v", webhook)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder, ",") != "max_reasons,exact_severity" {
		t.Fatalf("expected nested strategy order to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected digest preset chain to inherit, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected digest preset name to inherit, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}
}

func TestEffectiveNotificationWebhookLimitClassDigestProfileChainLayersDefaults(t *testing.T) {
	profiles := map[string]config.LimitAlertRecipientProfile{
		"base": {
			LimitClassDigestTypes:                     []string{"alert"},
			LimitClassDigestMinSeverity:               "warning",
			LimitClassDigestMinBucketClassPriority:    4,
			LimitClassDigestOverflowReasons:           []string{"low_count"},
			LimitClassDigestTruncatedReasonBucketMode: "summary",
		},
		"overlay": {
			LimitClassDigestMinSeverity:                                         "elevated",
			LimitClassDigestOverflowReasons:                                     []string{"low_priority"},
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-hidden"},
		},
		"strict": {
			LimitClassDigestTypes:                  []string{"snooze"},
			LimitClassDigestMinBucketClassPriority: 9,
		},
	}

	webhook := effectiveNotificationWebhookLimitClassDigestProfile(config.NotificationWebhook{
		LimitClassDigestProfileChain: []string{"base", "overlay"},
		LimitClassDigestProfile:      "strict",
		LimitClassDigestMinSeverity:  "critical",
	}, profiles)

	if strings.Join(webhook.LimitClassDigestTypes, ",") != "snooze" {
		t.Fatalf("expected single digest profile to override chain types, got %v", webhook.LimitClassDigestTypes)
	}
	if webhook.LimitClassDigestMinSeverity != "critical" {
		t.Fatalf("expected explicit digest min severity to win, got %q", webhook.LimitClassDigestMinSeverity)
	}
	if webhook.LimitClassDigestMinBucketClassPriority != 9 {
		t.Fatalf("expected single digest profile to override chain priority, got %d", webhook.LimitClassDigestMinBucketClassPriority)
	}
	if strings.Join(webhook.LimitClassDigestOverflowReasons, ",") != "low_priority" {
		t.Fatalf("expected later chain digest profile to override overflow reasons, got %v", webhook.LimitClassDigestOverflowReasons)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMode != "summary" {
		t.Fatalf("expected base chain digest profile to fill missing truncated mode, got %q", webhook.LimitClassDigestTruncatedReasonBucketMode)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset != "shared-exact" {
		t.Fatalf("expected overlay digest profile to supply preset, got %q", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset)
	}
	if strings.Join(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, ",") != "base-hidden" {
		t.Fatalf("expected overlay digest profile to supply preset chain, got %v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain)
	}
}

func TestResolveNotificationWebhookHiddenStrategyPolicyPresetsAppliesPresetWhenPolicyUnset(t *testing.T) {
	webhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(config.NotificationWebhook{
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-exact"},
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain:   []string{"base-min"},
		LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset:        "shared-min",
		LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain:    []string{"base-max"},
		LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset:         "shared-max",
	}, map[string]config.LimitClassDigestHiddenStrategyPolicy{
		"base-exact":   {MinReasons: 2, PriorityCap: 3},
		"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
		"base-min":     {MinItems: 3, PriorityWeight: 2},
		"shared-min":   {DominantMode: "most_hidden_items", ReasonCap: 5},
		"base-max":     {ItemWeight: 11},
		"shared-max":   {DominantMode: "order_first", ItemCap: 13},
	})

	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityWeight != 7 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityCap != 3 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.MinReasons != 2 {
		t.Fatalf("expected exact severity preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.ReasonCap != 5 || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.MinItems != 3 || webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy.PriorityWeight != 2 {
		t.Fatalf("expected min severity preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy)
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy == nil || webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy.ItemCap != 13 || webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy.ItemWeight != 11 {
		t.Fatalf("expected max reasons preset to resolve, got %+v", webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy)
	}
}

func TestResolveNotificationWebhookHiddenStrategyPolicyPresetsKeepsExplicitPolicy(t *testing.T) {
	webhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(config.NotificationWebhook{
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: []string{"base-exact"},
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      "shared-exact",
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:            &config.LimitClassDigestHiddenStrategyPolicy{DominantMode: "order_first", PriorityWeight: 41},
	}, map[string]config.LimitClassDigestHiddenStrategyPolicy{
		"base-exact":   {PriorityCap: 3},
		"shared-exact": {DominantMode: "weighted_score", PriorityWeight: 7},
	})

	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy == nil {
		t.Fatal("expected exact severity policy to remain set")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityWeight != 41 || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.DominantMode != "order_first" || webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy.PriorityCap != 3 {
		t.Fatalf("expected explicit exact severity policy to win over preset, got %+v", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy)
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsDigestTypes(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	alertPayload := managementWebhookEvent{
		Event: "gateway.limit_class_alert_digest",
		Data: map[string]interface{}{
			"alerts": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}
	snoozePayload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}

	webhook := config.NotificationWebhook{
		LimitClassDigestTypes:       []string{"alert"},
		LimitClassDigestMinSeverity: "critical",
	}

	shapedAlert := api.shapeLimitClassDigestPayloadForReceiver(webhook, alertPayload)
	alerts, ok := shapedAlert.Data["alerts"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped alerts slice, got %T", shapedAlert.Data["alerts"])
	}
	if len(alerts) != 1 {
		t.Fatalf("expected alert digest shaping to keep only one alert, got %d", len(alerts))
	}
	if digestTypes, ok := shapedAlert.Data["receiver_detailed_digest_types"].([]string); !ok || len(digestTypes) != 1 || digestTypes[0] != "alert" {
		t.Fatalf("expected receiver_detailed_digest_types to show alert-only shaping, got %v", shapedAlert.Data["receiver_detailed_digest_types"])
	}

	shapedSnooze := api.shapeLimitClassDigestPayloadForReceiver(webhook, snoozePayload)
	if !reflect.DeepEqual(shapedSnooze, snoozePayload) {
		t.Fatalf("expected snooze digest payload to remain unshaped when webhook only targets alert digests")
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryOnlyDigestTypes(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	alertPayload := managementWebhookEvent{
		Event: "gateway.limit_class_alert_digest",
		Data: map[string]interface{}{
			"alerts": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}
	snoozePayload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
			},
		},
	}

	webhook := config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
	}

	shapedAlert := api.shapeLimitClassDigestPayloadForReceiver(webhook, alertPayload)
	if !reflect.DeepEqual(shapedAlert, alertPayload) {
		t.Fatalf("expected alert digest payload to remain unchanged when only snooze digests are summary-only")
	}

	shapedSnooze := api.shapeLimitClassDigestPayloadForReceiver(webhook, snoozePayload)
	snoozes, ok := shapedSnooze.Data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", shapedSnooze.Data["snoozes"])
	}
	if len(snoozes) != 0 {
		t.Fatalf("expected summary-only snooze digest to keep no detailed snoozes, got %d", len(snoozes))
	}
	if intValue(shapedSnooze.Data["excluded_class_snooze_count"]) != 2 {
		t.Fatalf("expected summary-only snooze digest to exclude both snoozes, got %v", shapedSnooze.Data["excluded_class_snooze_count"])
	}
	if summaryTypes, ok := shapedSnooze.Data["receiver_summary_only_digest_types"].([]string); !ok || len(summaryTypes) != 1 || summaryTypes[0] != "snooze" {
		t.Fatalf("expected receiver_summary_only_digest_types to contain snooze, got %v", shapedSnooze.Data["receiver_summary_only_digest_types"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryBudget(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:        []string{"snooze"},
		LimitClassDigestMaxSummaryBucketClasses: 1,
	}, payload)

	snoozes, ok := shaped.Data["snoozes"].([]interface{})
	if !ok {
		t.Fatalf("expected shaped snoozes slice, got %T", shaped.Data["snoozes"])
	}
	if len(snoozes) != 0 {
		t.Fatalf("expected summary-only snooze digest to keep no detailed snoozes, got %d", len(snoozes))
	}
	var firstRow map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		if len(rows) != 1 {
			t.Fatalf("expected summary budget to keep one summary class detailed, got %d", len(rows))
		}
		firstRow, _ = rows[0].(map[string]interface{})
	case []map[string]interface{}:
		if len(rows) != 1 {
			t.Fatalf("expected summary budget to keep one summary class detailed, got %d", len(rows))
		}
		firstRow = rows[0]
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected top-priority class to stay in summary list, got %v", firstRow["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two overflow summary classes, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two overflow snooze rows, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_max_summary_bucket_classes"]) != 1 {
		t.Fatalf("expected receiver summary budget metadata to be 1, got %v", shaped.Data["receiver_detailed_max_summary_bucket_classes"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummaryPriorityFloor(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected summary priority floor to keep one summary class, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected top-priority class to remain above summary priority floor, got %v", excludedRows[0]["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two lower-priority summary classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two lower-priority snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_bucket_class_priority"]) != 8 {
		t.Fatalf("expected receiver summary priority floor metadata to be 8, got %v", shaped.Data["receiver_detailed_min_summary_bucket_class_priority"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummarySeverityFloor(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "elevated", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:   []string{"snooze"},
		LimitClassDigestMinSummarySeverity: "critical",
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected summary severity floor to keep one summary class, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected critical class to remain above summary severity floor, got %v", excludedRows[0]["bucket_class"])
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["severity"])) != "critical" {
		t.Fatalf("expected retained summary row severity to be critical, got %v", excludedRows[0]["severity"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two lower-severity summary classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 2 {
		t.Fatalf("expected two lower-severity snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_min_summary_severity"])) != "critical" {
		t.Fatalf("expected receiver summary severity floor metadata to be critical, got %v", shaped.Data["receiver_detailed_min_summary_severity"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsSummarySortMode(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "elevated", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
		LimitClassDigestSummarySortMode:  "severity_first",
	}, payload)

	var excludedRows []map[string]interface{}
	switch rows := shaped.Data["excluded_class_snoozes_by_class"].(type) {
	case []interface{}:
		excludedRows = make([]map[string]interface{}, 0, len(rows))
		for _, row := range rows {
			entry, _ := row.(map[string]interface{})
			excludedRows = append(excludedRows, entry)
		}
	case []map[string]interface{}:
		excludedRows = rows
	default:
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 3 {
		t.Fatalf("expected three summary rows, got %d", len(excludedRows))
	}
	if strings.TrimSpace(fmt.Sprint(excludedRows[0]["bucket_class"])) != "gold-jwt" {
		t.Fatalf("expected severity_first summary ordering to rank critical class first, got %v", excludedRows[0]["bucket_class"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_summary_sort_mode"])) != "severity_first" {
		t.Fatalf("expected receiver summary sort mode metadata to be severity_first, got %v", shaped.Data["receiver_detailed_summary_sort_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsCountFirstSummarySortFallbacks(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "warning", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes: []string{"snooze"},
		LimitClassDigestSummarySortMode:  "count_first",
	}, payload)

	excludedRows, ok := shaped.Data["excluded_class_snoozes_by_class"].([]interface{})
	if !ok {
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 2 {
		t.Fatalf("expected two summary rows, got %d", len(excludedRows))
	}
	firstRow, _ := excludedRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected count_first tie to fall back to priority before severity, got %v", firstRow["bucket_class"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsMinSummaryCount(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority":       "priority_floor",
			"low_count":          "count_floor",
			"max_summary_budget": "digest_quota",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": []string{"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:        []string{"count_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:         1,
		LimitClassDigestTruncatedReasonBucketLabel: "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:  "detailed",
	}, payload)

	excludedRows, ok := shaped.Data["excluded_class_snoozes_by_class"].([]interface{})
	if !ok {
		t.Fatalf("expected excluded_class_snoozes_by_class summary slice, got %T", shaped.Data["excluded_class_snoozes_by_class"])
	}
	if len(excludedRows) != 1 {
		t.Fatalf("expected min summary count to keep one grouped class, got %d", len(excludedRows))
	}
	firstRow, _ := excludedRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(firstRow["bucket_class"])) != "vip-jwt" {
		t.Fatalf("expected only class meeting min summary count to remain visible, got %v", firstRow["bucket_class"])
	}
	if intValue(shaped.Data["excluded_other_bucket_class_count"]) != 2 {
		t.Fatalf("expected two low-count classes to roll into overflow, got %v", shaped.Data["excluded_other_bucket_class_count"])
	}
	if intValue(shaped.Data["excluded_other_snooze_count"]) != 3 {
		t.Fatalf("expected three overflow snoozes to roll into overflow, got %v", shaped.Data["excluded_other_snooze_count"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_count"]) != 2 {
		t.Fatalf("expected receiver min summary count metadata to be 2, got %v", shaped.Data["receiver_detailed_min_summary_count"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_other_bucket_label"])) != "other_low_count" {
		t.Fatalf("expected receiver other bucket label metadata to be preserved, got %v", shaped.Data["receiver_detailed_other_bucket_label"])
	}
	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["label"])) != "other_low_count" {
		t.Fatalf("expected custom other bucket label, got %v", otherBucket["label"])
	}
	if intValue(otherBucket["bucket_class_count"]) != 2 {
		t.Fatalf("expected two other bucket classes, got %v", otherBucket["bucket_class_count"])
	}
	if intValue(otherBucket["snooze_count"]) != 3 {
		t.Fatalf("expected three other bucket snoozes, got %v", otherBucket["snooze_count"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected grouped dominant overflow reason, got %v", otherBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(otherBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected raw dominant overflow reason to remain low_priority, got %v", otherBucket["dominant_raw_reason"])
	}
	if intValue(otherBucket["hidden_reason_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden reasons, got %v", otherBucket["hidden_reason_count"])
	}
	if intValue(otherBucket["hidden_bucket_class_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden overflow classes, got %v", otherBucket["hidden_bucket_class_count"])
	}
	if intValue(otherBucket["hidden_snooze_count"]) != 0 {
		t.Fatalf("expected grouped visible overflow reasons to leave no hidden overflow snoozes, got %v", otherBucket["hidden_snooze_count"])
	}
	reasonRows, ok := otherBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected structured overflow reasons, got %T", otherBucket["reasons"])
	}
	if len(reasonRows) != 1 {
		t.Fatalf("expected overflow reason cap to keep one grouped row visible, got %d", len(reasonRows))
	}
	reasonRow, _ := reasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(reasonRow["reason"])) != "count_floor" {
		t.Fatalf("expected custom overflow order to surface count_floor first, got %v", reasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(reasonRow["raw_reason"])) != "low_count" {
		t.Fatalf("expected first ordered raw overflow reason to be low_count, got %v", reasonRow["raw_reason"])
	}
	rawReasons, ok := reasonRow["raw_reasons"].([]string)
	if !ok {
		t.Fatalf("expected grouped raw_reasons slice, got %T", reasonRow["raw_reasons"])
	}
	if len(rawReasons) != 1 || strings.TrimSpace(rawReasons[0]) != "low_count" {
		t.Fatalf("expected first ordered raw_reasons to include only low_count, got %v", rawReasons)
	}
	if intValue(reasonRow["bucket_class_count"]) != 1 {
		t.Fatalf("expected count_floor reason to include one class, got %v", reasonRow["bucket_class_count"])
	}
	if intValue(reasonRow["snooze_count"]) != 1 {
		t.Fatalf("expected count_floor reason to include one snooze, got %v", reasonRow["snooze_count"])
	}
	if intValue(otherBucket["truncated_reason_count"]) != 1 {
		t.Fatalf("expected one truncated overflow reason row, got %v", otherBucket["truncated_reason_count"])
	}
	if intValue(otherBucket["truncated_bucket_class_count"]) != 1 {
		t.Fatalf("expected one truncated overflow class, got %v", otherBucket["truncated_bucket_class_count"])
	}
	if intValue(otherBucket["truncated_snooze_count"]) != 2 {
		t.Fatalf("expected two truncated overflow snoozes, got %v", otherBucket["truncated_snooze_count"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["label"])) != "suppressed_categories" {
		t.Fatalf("expected truncated reason bucket label, got %v", truncatedBucket["label"])
	}
	if intValue(truncatedBucket["reason_count"]) != 1 {
		t.Fatalf("expected truncated reason bucket to summarize one hidden reason row, got %v", truncatedBucket["reason_count"])
	}
	if intValue(truncatedBucket["bucket_class_count"]) != 1 {
		t.Fatalf("expected truncated reason bucket to summarize one class, got %v", truncatedBucket["bucket_class_count"])
	}
	if intValue(truncatedBucket["snooze_count"]) != 2 {
		t.Fatalf("expected truncated reason bucket to summarize two snoozes, got %v", truncatedBucket["snooze_count"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected one truncated reason detail row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected truncated detailed reason to retain grouped label, got %v", truncatedReasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected truncated bucket dominant grouped reason, got %v", truncatedBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected truncated bucket dominant raw reason, got %v", truncatedBucket["dominant_raw_reason"])
	}
	if intValue(shaped.Data["receiver_detailed_min_summary_bucket_class_priority"]) != 8 {
		t.Fatalf("expected receiver min summary priority metadata to be 8, got %v", shaped.Data["receiver_detailed_min_summary_bucket_class_priority"])
	}
	receiverReasons, ok := shaped.Data["receiver_detailed_overflow_reasons"].([]string)
	if !ok {
		t.Fatalf("expected receiver overflow reasons metadata slice, got %T", shaped.Data["receiver_detailed_overflow_reasons"])
	}
	if len(receiverReasons) != 2 || strings.TrimSpace(receiverReasons[0]) != "low_priority" || strings.TrimSpace(receiverReasons[1]) != "low_count" {
		t.Fatalf("expected receiver overflow reasons metadata to keep low_priority and low_count, got %v", receiverReasons)
	}
	receiverReasonLabels, ok := shaped.Data["receiver_detailed_overflow_reason_labels"].(map[string]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason label metadata map, got %T", shaped.Data["receiver_detailed_overflow_reason_labels"])
	}
	if strings.TrimSpace(receiverReasonLabels["low_priority"]) != "priority_floor" {
		t.Fatalf("expected receiver low_priority overflow reason label metadata, got %v", receiverReasonLabels["low_priority"])
	}
	receiverReasonGroups, ok := shaped.Data["receiver_detailed_overflow_reason_groups"].(map[string][]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason groups metadata map, got %T", shaped.Data["receiver_detailed_overflow_reason_groups"])
	}
	groupedReasons, ok := receiverReasonGroups["policy_filtered"]
	if !ok || len(groupedReasons) != 1 || strings.TrimSpace(groupedReasons[0]) != "low_priority" {
		t.Fatalf("expected receiver overflow reason group metadata for policy_filtered, got %v", receiverReasonGroups)
	}
	receiverReasonOrder, ok := shaped.Data["receiver_detailed_overflow_reason_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver overflow reason order metadata slice, got %T", shaped.Data["receiver_detailed_overflow_reason_order"])
	}
	if len(receiverReasonOrder) != 2 || strings.TrimSpace(receiverReasonOrder[0]) != "count_floor" || strings.TrimSpace(receiverReasonOrder[1]) != "policy_filtered" {
		t.Fatalf("expected receiver overflow reason order metadata to preserve explicit order, got %v", receiverReasonOrder)
	}
	if intValue(shaped.Data["receiver_detailed_max_overflow_reasons"]) != 1 {
		t.Fatalf("expected receiver overflow reason cap metadata to be 1, got %v", shaped.Data["receiver_detailed_max_overflow_reasons"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_label"])) != "suppressed_categories" {
		t.Fatalf("expected receiver truncated reason bucket label metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_label"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])) != "detailed" {
		t.Fatalf("expected receiver truncated reason bucket mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketMaxReasons(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": []string{"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:                              []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:                               1,
		LimitClassDigestTruncatedReasonBucketLabel:                       "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:                        "detailed",
		LimitClassDigestTruncatedReasonBucketMinSeverity:                 "critical",
		LimitClassDigestTruncatedReasonBucketSeverities:                  []string{"critical"},
		LimitClassDigestTruncatedReasonBucketMaxReasons:                  1,
		LimitClassDigestTruncatedReasonBucketReasonOrder:                 []string{"policy_filtered", "severity_floor"},
		LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:         []string{"max_reasons", "exact_severity", "min_severity"},
		LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode:  "order_first",
		LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:         &config.LimitClassDigestHiddenStrategyPolicy{DominantMode: "weighted_score", MinReasons: 1, MinItems: 2, PriorityCap: 2, ReasonCap: 3, ItemCap: 5, PriorityWeight: 41, ReasonWeight: 43, ItemWeight: 47},
		LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap:    2,
		LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap:      3,
		LimitClassDigestTruncatedReasonBucketExactSeverityItemCap:        5,
		LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight: 7,
		LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight:   11,
		LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight:     13,
		LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode:   "most_hidden_reasons",
		LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap:      7,
		LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap:        11,
		LimitClassDigestTruncatedReasonBucketMinSeverityItemCap:          13,
		LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight:   17,
		LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight:     19,
		LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight:       23,
		LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode:     "most_hidden_items",
		LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap:       17,
		LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap:         19,
		LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap:           23,
		LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight:    29,
		LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight:      31,
		LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight:        37,
		LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode:      "weighted_score",
		LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons:    1,
		LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems:      1,
		LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons:     1,
		LimitClassDigestTruncatedReasonBucketExactSeverityMinItems:       1,
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	if intValue(otherBucket["truncated_reason_count"]) != 2 {
		t.Fatalf("expected two truncated overflow reason rows before nested cap, got %v", otherBucket["truncated_reason_count"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected nested truncation cap to keep one detailed row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected nested truncation cap to honor nested reason order and keep policy_filtered first, got %v", truncatedReasonRow["reason"])
	}
	if intValue(truncatedBucket["hidden_reason_count"]) != 1 {
		t.Fatalf("expected one nested hidden reason after truncated bucket cap, got %v", truncatedBucket["hidden_reason_count"])
	}
	if intValue(truncatedBucket["hidden_bucket_class_count"]) != 1 {
		t.Fatalf("expected one nested hidden class after truncated bucket cap, got %v", truncatedBucket["hidden_bucket_class_count"])
	}
	if intValue(truncatedBucket["hidden_snooze_count"]) != 2 {
		t.Fatalf("expected two nested hidden snoozes after truncated bucket cap, got %v", truncatedBucket["hidden_snooze_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_reason_count"]) != 1 {
		t.Fatalf("expected one nested hidden reason from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_reason_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_bucket_class_count"]) != 1 {
		t.Fatalf("expected one nested hidden class from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_bucket_class_count"])
	}
	if intValue(truncatedBucket["hidden_by_exact_severity_snooze_count"]) != 2 {
		t.Fatalf("expected two nested hidden snoozes from exact severity selection, got %v", truncatedBucket["hidden_by_exact_severity_snooze_count"])
	}
	if intValue(truncatedBucket["hidden_by_min_severity_reason_count"]) != 0 {
		t.Fatalf("expected no nested hidden reasons from min severity after exact severity filtering, got %v", truncatedBucket["hidden_by_min_severity_reason_count"])
	}
	if intValue(truncatedBucket["hidden_by_max_reasons_reason_count"]) != 0 {
		t.Fatalf("expected no nested hidden reasons from max reason cap after exact severity filtering, got %v", truncatedBucket["hidden_by_max_reasons_reason_count"])
	}
	hiddenStrategies, ok := truncatedBucket["active_hidden_reason_strategies"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected nested hidden reason strategy metadata map, got %T", truncatedBucket["active_hidden_reason_strategies"])
	}
	exactSeverityStrategy, ok := hiddenStrategies["exact_severity"].(map[string]interface{})
	if !ok || exactSeverityStrategy["active"] != true {
		t.Fatalf("expected exact severity hidden strategy metadata to be active, got %v", hiddenStrategies["exact_severity"])
	}
	if strings.TrimSpace(fmt.Sprint(exactSeverityStrategy["dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected exact severity hidden strategy dominant mode metadata, got %v", exactSeverityStrategy["dominant_mode"])
	}
	exactContributions, ok := exactSeverityStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(exactContributions["priority_weight"]) != 41 || intValue(exactContributions["reason_weight"]) != 43 || intValue(exactContributions["item_weight"]) != 47 || intValue(exactContributions["priority_cap"]) != 2 || intValue(exactContributions["reason_cap"]) != 3 || intValue(exactContributions["item_cap"]) != 5 {
		t.Fatalf("expected exact severity strategy to preserve per-strategy weights and caps, got %v", exactSeverityStrategy["score_contributions"])
	}
	minSeverityStrategy, ok := hiddenStrategies["min_severity"].(map[string]interface{})
	if !ok || strings.TrimSpace(fmt.Sprint(minSeverityStrategy["min_severity"])) != "critical" {
		t.Fatalf("expected min severity hidden strategy metadata to preserve critical floor, got %v", hiddenStrategies["min_severity"])
	}
	if strings.TrimSpace(fmt.Sprint(minSeverityStrategy["dominant_mode"])) != "most_hidden_items" {
		t.Fatalf("expected min severity hidden strategy dominant mode metadata, got %v", minSeverityStrategy["dominant_mode"])
	}
	minContributions, ok := minSeverityStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(minContributions["priority_weight"]) != 17 || intValue(minContributions["reason_weight"]) != 19 || intValue(minContributions["item_weight"]) != 23 || intValue(minContributions["priority_cap"]) != 7 || intValue(minContributions["reason_cap"]) != 11 || intValue(minContributions["item_cap"]) != 13 {
		t.Fatalf("expected min severity strategy to preserve per-strategy weights and caps, got %v", minSeverityStrategy["score_contributions"])
	}
	maxReasonsStrategy, ok := hiddenStrategies["max_reasons"].(map[string]interface{})
	if !ok || intValue(maxReasonsStrategy["max_reasons"]) != 1 {
		t.Fatalf("expected max reasons hidden strategy metadata to preserve nested cap, got %v", hiddenStrategies["max_reasons"])
	}
	if strings.TrimSpace(fmt.Sprint(maxReasonsStrategy["dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected max reasons hidden strategy dominant mode metadata, got %v", maxReasonsStrategy["dominant_mode"])
	}
	maxContributions, ok := maxReasonsStrategy["score_contributions"].(map[string]interface{})
	if !ok || intValue(maxContributions["priority_weight"]) != 29 || intValue(maxContributions["reason_weight"]) != 31 || intValue(maxContributions["item_weight"]) != 37 || intValue(maxContributions["priority_cap"]) != 17 || intValue(maxContributions["reason_cap"]) != 19 || intValue(maxContributions["item_cap"]) != 23 {
		t.Fatalf("expected max reasons strategy to preserve per-strategy weights and caps, got %v", maxReasonsStrategy["score_contributions"])
	}
	if intValue(maxReasonsStrategy["priority"]) != 1 || maxReasonsStrategy["affected"] != false {
		t.Fatalf("expected max reasons hidden strategy metadata to preserve explicit priority and unaffected status, got %v", hiddenStrategies["max_reasons"])
	}
	if maxReasonsStrategy["eligible_for_dominance"] != false {
		t.Fatalf("expected max reasons strategy to be ineligible when it hid nothing, got %v", maxReasonsStrategy["eligible_for_dominance"])
	}
	if intValue(exactSeverityStrategy["priority"]) != 2 || exactSeverityStrategy["affected"] != true || intValue(exactSeverityStrategy["hidden_reason_count"]) != 1 {
		t.Fatalf("expected exact severity hidden strategy metadata to preserve priority and hidden counts, got %v", hiddenStrategies["exact_severity"])
	}
	if exactSeverityStrategy["eligible_for_dominance"] != true {
		t.Fatalf("expected exact severity strategy to be eligible once it meets thresholds, got %v", exactSeverityStrategy["eligible_for_dominance"])
	}
	exactEligibility, ok := exactSeverityStrategy["eligibility_thresholds"].(map[string]interface{})
	if !ok || intValue(exactEligibility["min_reasons"]) != 1 || intValue(exactEligibility["min_items"]) != 2 {
		t.Fatalf("expected exact severity strategy to expose eligibility thresholds, got %v", exactSeverityStrategy["eligibility_thresholds"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_hidden_reason_strategy"])) != "exact_severity" {
		t.Fatalf("expected dominant hidden strategy to prefer the first strategy that actually hid rows, got %v", truncatedBucket["dominant_hidden_reason_strategy"])
	}
	hiddenStrategyOrder, ok := truncatedBucket["hidden_reason_strategy_order"].([]string)
	if !ok {
		t.Fatalf("expected hidden reason strategy order slice, got %T", truncatedBucket["hidden_reason_strategy_order"])
	}
	if len(hiddenStrategyOrder) != 3 || strings.TrimSpace(hiddenStrategyOrder[0]) != "max_reasons" || strings.TrimSpace(hiddenStrategyOrder[1]) != "exact_severity" || strings.TrimSpace(hiddenStrategyOrder[2]) != "min_severity" {
		t.Fatalf("expected hidden reason strategy order to preserve explicit receiver order, got %v", hiddenStrategyOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])) != "detailed" {
		t.Fatalf("expected receiver truncated reason bucket mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons"]) != 1 {
		t.Fatalf("expected receiver truncated reason bucket max reasons metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons"])
	}
	nestedReasonOrder, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_reason_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver truncated reason bucket reason order metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_reason_order"])
	}
	if len(nestedReasonOrder) != 2 || strings.TrimSpace(nestedReasonOrder[0]) != "policy_filtered" || strings.TrimSpace(nestedReasonOrder[1]) != "severity_floor" {
		t.Fatalf("expected receiver truncated reason bucket reason order metadata to preserve explicit nested order, got %v", nestedReasonOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity"])) != "critical" {
		t.Fatalf("expected receiver truncated reason bucket min severity metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity"])
	}
	nestedSeverities, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_severities"].([]string)
	if !ok {
		t.Fatalf("expected receiver truncated reason bucket severities metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_severities"])
	}
	if len(nestedSeverities) != 1 || strings.TrimSpace(nestedSeverities[0]) != "critical" {
		t.Fatalf("expected receiver truncated reason bucket severities metadata to preserve explicit selection, got %v", nestedSeverities)
	}
	receiverHiddenStrategyOrder, ok := shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_order"].([]string)
	if !ok {
		t.Fatalf("expected receiver hidden strategy order metadata slice, got %T", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_order"])
	}
	if len(receiverHiddenStrategyOrder) != 3 || strings.TrimSpace(receiverHiddenStrategyOrder[0]) != "max_reasons" || strings.TrimSpace(receiverHiddenStrategyOrder[1]) != "exact_severity" || strings.TrimSpace(receiverHiddenStrategyOrder[2]) != "min_severity" {
		t.Fatalf("expected receiver hidden strategy order metadata to preserve explicit selection, got %v", receiverHiddenStrategyOrder)
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_dominant_mode"])) != "order_first" {
		t.Fatalf("expected receiver hidden strategy dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_cap"]) != 2 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_cap"]) != 3 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_cap"]) != 5 {
		t.Fatalf("expected receiver exact severity cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_weight"]) != 41 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_weight"]) != 43 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_weight"]) != 47 {
		t.Fatalf("expected receiver exact severity weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected receiver exact severity dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_exact_severity_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_cap"]) != 7 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_cap"]) != 11 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_cap"]) != 13 {
		t.Fatalf("expected receiver min severity cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_weight"]) != 17 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_weight"]) != 19 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_weight"]) != 23 {
		t.Fatalf("expected receiver min severity weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_dominant_mode"])) != "most_hidden_items" {
		t.Fatalf("expected receiver min severity dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_min_severity_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_cap"]) != 17 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_cap"]) != 19 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_cap"]) != 23 {
		t.Fatalf("expected receiver max reasons cap metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_cap"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_cap"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_weight"]) != 29 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_weight"]) != 31 ||
		intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_weight"]) != 37 {
		t.Fatalf("expected receiver max reasons weight metadata, got %v/%v/%v",
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_priority_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_reason_weight"],
			shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_item_weight"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_dominant_mode"])) != "weighted_score" {
		t.Fatalf("expected receiver max reasons dominant mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_max_reasons_dominant_mode"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_reasons"]) != 1 {
		t.Fatalf("expected receiver hidden strategy min reasons metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_reasons"])
	}
	if intValue(shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_items"]) != 1 {
		t.Fatalf("expected receiver hidden strategy min items metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_hidden_strategy_min_items"])
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameSupportsImpactModes(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "order_first", priority: 1, hiddenCount: 1, hiddenItems: 1, eligible: true},
		{name: "max_reasons", mode: "most_hidden_reasons", priority: 2, hiddenCount: 2, hiddenItems: 5, eligible: true},
		{name: "min_severity", mode: "most_hidden_items", priority: 3, hiddenCount: 1, hiddenItems: 3, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "exact_severity" {
		t.Fatalf("expected per-strategy dominant mode selection to preserve order_first precedence for the first strategy, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameSupportsWeightedScore(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "weighted_score", priority: 1, hiddenCount: 1, hiddenItems: 1, score: 3, eligible: true},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: true},
		{name: "min_severity", mode: "weighted_score", priority: 3, hiddenCount: 1, hiddenItems: 3, score: 5, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "max_reasons" {
		t.Fatalf("expected weighted_score dominant strategy to prefer highest computed score, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameIgnoresIneligibleStrategies(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "weighted_score", priority: 1, hiddenCount: 10, hiddenItems: 10, score: 100, eligible: false},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: true},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "max_reasons" {
		t.Fatalf("expected dominant strategy to ignore ineligible higher-score candidates, got %q", dominant)
	}
}

func TestLimitClassDigestDominantHiddenStrategyNameReturnsEmptyWhenNoStrategyEligible(t *testing.T) {
	strategies := []limitClassDigestHiddenStrategySummary{
		{name: "exact_severity", mode: "order_first", priority: 1, hiddenCount: 1, hiddenItems: 1, score: 3, eligible: false},
		{name: "max_reasons", mode: "weighted_score", priority: 2, hiddenCount: 2, hiddenItems: 5, score: 9, eligible: false},
	}

	if dominant := limitClassDigestDominantHiddenStrategyName(strategies); dominant != "" {
		t.Fatalf("expected no dominant strategy when none are eligible, got %q", dominant)
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsCaps(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketHiddenStrategyPriorityCap:    2,
		truncatedReasonBucketHiddenStrategyReasonCap:      1,
		truncatedReasonBucketHiddenStrategyItemCap:        4,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "max_reasons", 1, 3, 10)
	if score != 27 {
		t.Fatalf("expected capped weighted score to be 27, got %d", score)
	}
	if stringValue(contributions["strategy"]) != "max_reasons" {
		t.Fatalf("expected strategy contribution to be recorded, got %v", contributions["strategy"])
	}
	if intValue(contributions["priority_capped_value"]) != 2 {
		t.Fatalf("expected capped priority contribution to be 2, got %v", contributions["priority_capped_value"])
	}
	if intValue(contributions["reason_capped_value"]) != 1 {
		t.Fatalf("expected capped reason contribution to be 1, got %v", contributions["reason_capped_value"])
	}
	if intValue(contributions["item_capped_value"]) != 4 {
		t.Fatalf("expected capped item contribution to be 4, got %v", contributions["item_capped_value"])
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsPerStrategyWeights(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketExactSeverityPriorityWeight:  7,
		truncatedReasonBucketExactSeverityReasonWeight:    11,
		truncatedReasonBucketExactSeverityItemWeight:      13,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "exact_severity", 1, 2, 3)
	if score != 82 {
		t.Fatalf("expected per-strategy weighted score to be 82, got %d", score)
	}
	if intValue(contributions["priority_weight"]) != 7 || intValue(contributions["reason_weight"]) != 11 || intValue(contributions["item_weight"]) != 13 {
		t.Fatalf("expected per-strategy weights in contributions, got %v", contributions)
	}
}

func TestLimitClassDigestHiddenStrategyScoreHonorsPerStrategyCaps(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyPriorityWeight: 2,
		truncatedReasonBucketHiddenStrategyReasonWeight:   3,
		truncatedReasonBucketHiddenStrategyItemWeight:     5,
		truncatedReasonBucketHiddenStrategyPriorityCap:    10,
		truncatedReasonBucketHiddenStrategyReasonCap:      10,
		truncatedReasonBucketHiddenStrategyItemCap:        10,
		truncatedReasonBucketExactSeverityPriorityCap:     1,
		truncatedReasonBucketExactSeverityReasonCap:       2,
		truncatedReasonBucketExactSeverityItemCap:         3,
		truncatedReasonBucketHiddenStrategyOrder:          []string{"exact_severity", "min_severity", "max_reasons"},
	}

	score, contributions := limitClassDigestHiddenStrategyScore(shape, "exact_severity", 1, 5, 7)
	if score != 23 {
		t.Fatalf("expected per-strategy capped score to be 23, got %d", score)
	}
	if intValue(contributions["priority_cap"]) != 1 || intValue(contributions["reason_cap"]) != 2 || intValue(contributions["item_cap"]) != 3 {
		t.Fatalf("expected per-strategy caps in contributions, got %v", contributions)
	}
	if intValue(contributions["priority_capped_value"]) != 1 || intValue(contributions["reason_capped_value"]) != 2 || intValue(contributions["item_capped_value"]) != 3 {
		t.Fatalf("expected capped values to honor per-strategy caps, got %v", contributions)
	}
}

func TestLimitClassDigestHiddenStrategyEligibilityHonorsThresholds(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyMinReasons: 2,
		truncatedReasonBucketHiddenStrategyMinItems:   3,
	}

	if limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 1, 5) {
		t.Fatalf("expected strategy with too few hidden reasons to be ineligible")
	}
	if limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 3, 2) {
		t.Fatalf("expected strategy with too few hidden items to be ineligible")
	}
	if !limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 2, 3) {
		t.Fatalf("expected strategy meeting both thresholds to be eligible")
	}
}

func TestLimitClassDigestHiddenStrategyEligibilitySupportsPerStrategyOverrides(t *testing.T) {
	shape := limitClassDigestReceiverShape{
		truncatedReasonBucketHiddenStrategyMinReasons: 3,
		truncatedReasonBucketHiddenStrategyMinItems:   4,
		truncatedReasonBucketExactSeverityMinReasons:  1,
		truncatedReasonBucketExactSeverityMinItems:    2,
	}

	thresholds := limitClassDigestHiddenStrategyEligibilityThresholds(shape, "exact_severity")
	if intValue(thresholds["min_reasons"]) != 1 || intValue(thresholds["min_items"]) != 2 {
		t.Fatalf("expected exact severity thresholds to override shared defaults, got %v", thresholds)
	}
	if !limitClassDigestHiddenStrategyEligible(shape, "exact_severity", 1, 2) {
		t.Fatalf("expected exact severity override thresholds to make the strategy eligible")
	}
	if limitClassDigestHiddenStrategyEligible(shape, "min_severity", 1, 2) {
		t.Fatalf("expected min severity to continue using shared thresholds when it has no override")
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketSortMode(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": {"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:             []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:              1,
		LimitClassDigestTruncatedReasonBucketLabel:      "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:       "detailed",
		LimitClassDigestTruncatedReasonBucketSortMode:   "severity_first",
		LimitClassDigestTruncatedReasonBucketMaxReasons: 1,
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	truncatedReasonRows, ok := truncatedBucket["reasons"].([]interface{})
	if !ok {
		t.Fatalf("expected detailed truncated reason rows, got %T", truncatedBucket["reasons"])
	}
	if len(truncatedReasonRows) != 1 {
		t.Fatalf("expected severity-first nested cap to keep one detailed row, got %d", len(truncatedReasonRows))
	}
	truncatedReasonRow, _ := truncatedReasonRows[0].(map[string]interface{})
	if strings.TrimSpace(fmt.Sprint(truncatedReasonRow["reason"])) != "policy_filtered" {
		t.Fatalf("expected severity-first nested sort to keep critical policy_filtered first, got %v", truncatedReasonRow["reason"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_sort_mode"])) != "severity_first" {
		t.Fatalf("expected receiver truncated reason bucket sort mode metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_sort_mode"])
	}
}

func TestShapeLimitClassDigestPayloadForReceiverHonorsTruncatedReasonBucketDominantReasonStrategy(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":      {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt":     {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 9},
				"silver-jwt":   {KeyType: "jwt_sub", BucketRegex: "^silver-", Priority: 9},
				"standard-jwt": {KeyType: "jwt_sub", BucketRegex: "^standard-", Priority: 5},
			},
		},
	}
	api := NewManagementAPI(mustTestGateway(t, cfg), logging.NewLogger(false), nil)

	payload := managementWebhookEvent{
		Event: "gateway.limit_class_snooze_expiring_digest",
		Data: map[string]interface{}{
			"snoozes": []interface{}{
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "vip-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "gold-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "warning", "bucket_class": "silver-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
				map[string]interface{}{"severity": "critical", "bucket_class": "standard-jwt"},
			},
		},
	}

	shaped := api.shapeLimitClassDigestPayloadForReceiver(config.NotificationWebhook{
		LimitClassDigestSummaryOnlyTypes:              []string{"snooze"},
		LimitClassDigestMinSummaryBucketClassPriority: 8,
		LimitClassDigestMinSummarySeverity:            "critical",
		LimitClassDigestMinSummaryCount:               2,
		LimitClassDigestOtherBucketLabel:              "other_low_count",
		LimitClassDigestOverflowReasons:               []string{"low_priority", "low_count", "low_severity"},
		LimitClassDigestOverflowReasonLabels: map[string]string{
			"low_priority": "priority_floor",
			"low_count":    "count_floor",
			"low_severity": "severity_floor",
		},
		LimitClassDigestOverflowReasonGroups: map[string][]string{
			"policy_filtered": {"low_priority"},
		},
		LimitClassDigestOverflowReasonOrder:                         []string{"count_floor", "severity_floor", "policy_filtered"},
		LimitClassDigestMaxOverflowReasons:                          1,
		LimitClassDigestTruncatedReasonBucketLabel:                  "suppressed_categories",
		LimitClassDigestTruncatedReasonBucketMode:                   "detailed",
		LimitClassDigestTruncatedReasonBucketMaxReasons:             2,
		LimitClassDigestTruncatedReasonBucketDominantReasonStrategy: "severity_first",
	}, payload)

	otherBucket, ok := shaped.Data["excluded_other_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected excluded_other_bucket metadata map, got %T", shaped.Data["excluded_other_bucket"])
	}
	truncatedBucket, ok := otherBucket["truncated_reason_bucket"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected structured truncated reason bucket, got %T", otherBucket["truncated_reason_bucket"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_reason"])) != "policy_filtered" {
		t.Fatalf("expected severity-first dominant reason strategy to choose policy_filtered, got %v", truncatedBucket["dominant_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(truncatedBucket["dominant_raw_reason"])) != "low_priority" {
		t.Fatalf("expected severity-first dominant raw reason strategy to choose low_priority, got %v", truncatedBucket["dominant_raw_reason"])
	}
	if strings.TrimSpace(fmt.Sprint(shaped.Data["receiver_detailed_truncated_reason_bucket_dominant_reason_strategy"])) != "severity_first" {
		t.Fatalf("expected receiver truncated reason bucket dominant reason strategy metadata, got %v", shaped.Data["receiver_detailed_truncated_reason_bucket_dominant_reason_strategy"])
	}
}
